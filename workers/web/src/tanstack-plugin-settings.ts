import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens } from "./imports";
import { importClauses, kindAt, literalOf, type Kinds, type Tokens } from "./tanstack-route-source";

/** What the TanStack plugin in a config module gets. */
export interface PluginSettings {
  /** Whether the config calls the plugin. Without a call, a setting can belong to anything else. */
  isCalled: boolean;
  isStart: boolean;
  /** Null for a value that is no string literal, and undefined for one that the plugin does not get. */
  stringOf: (name: string) => string | null | undefined;
  /** Whether the plugin gets the property. */
  has: (name: string) => boolean;
}

const OPENERS: Kinds = new Set([SyntaxKind.OpenBraceToken, SyntaxKind.OpenParenToken, SyntaxKind.OpenBracketToken]);
const CLOSERS: Kinds = new Set([SyntaxKind.CloseBraceToken, SyntaxKind.CloseParenToken, SyntaxKind.CloseBracketToken]);
/** A string before another token is a part of an expression. */
const STRING_ENDS: Kinds = new Set([SyntaxKind.CommaToken, SyntaxKind.CloseBraceToken, SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword]);
/** `tanstackStart`, `tanstackRouter`, and names of earlier versions such as `TanStackRouterVite`. */
const PLUGIN_NAME = /^tanstack(?:start(?:vite)?(?:plugin)?|router(?:generator)?(?:vite|rspack|webpack|esbuild)?)$/iu;
/** The modules whose default export is the plugin. */
const PLUGIN_MODULE = /^@tanstack\/router-plugin\//u;
/** The tokens after the name of a default import. */
const DEFAULT_IMPORT_ENDS: Kinds = new Set([SyntaxKind.FromKeyword, SyntaxKind.CommaToken]);
/** The objects in the options that hold more settings. */
const NESTED_OPTIONS = ["router", "tsr"];
const isStartCall = ({ name }: PluginCall): boolean => /start/iu.test(name);

/** The tokens between the parentheses of a call. */
function argumentTokens(tokens: Tokens, openIndex: number): Tokens {
  const inner = tokens.slice(openIndex + 1);
  let depth = 0;
  const end = inner.findIndex(({ kind }) => {
    if (OPENERS.has(kind)) depth += 1;
    else if (CLOSERS.has(kind)) depth -= 1;
    return depth < 0;
  });
  return inner.slice(0, end < 0 ? inner.length : end);
}

/** The names behind `import { tanstackStart as start }` and `import router from "@tanstack/router-plugin/vite"`. */
function importAliases(tokens: Tokens): ReadonlyMap<string, string> {
  const names = tokens.map(({ text }, index) => ({ text, index })).filter(({ text, index }) => PLUGIN_NAME.test(text) && kindAt(tokens, index + 1) === SyntaxKind.AsKeyword);
  const defaults = importClauses(tokens).filter(({ start, end }) => DEFAULT_IMPORT_ENDS.has(kindAt(tokens, start + 1)) && PLUGIN_MODULE.test(tokens[end]?.value ?? ""));
  return new Map([
    ...names.map(({ text, index }) => [tokens[index + 2]?.text ?? "", text] as const),
    ...defaults.map(({ start }) => [tokens[start]!.text, "tanstackRouter"] as const),
  ]);
}

interface PluginCall {
  name: string;
  /** The index of the first token in `options`. */
  start: number;
  options: Tokens;
}

function pluginCalls(tokens: Tokens): PluginCall[] {
  const aliases = importAliases(tokens);
  return tokens
    .map(({ text }, index) => ({ name: aliases.get(text) ?? text, index }))
    .filter(({ name, index }) => PLUGIN_NAME.test(name) && kindAt(tokens, index + 1) === SyntaxKind.OpenParenToken)
    .map(({ name, index }) => ({ name, start: index + 2, options: argumentTokens(tokens, index + 1) }));
}

const isNamed = (tokens: Tokens, index: number, name: string): boolean => [name, `"${name}"`, `'${name}'`].includes(tokens[index]!.text);

/** The indexes behind the colons of a property. */
function valueIndexes(tokens: Tokens, name: string): number[] {
  return tokens.flatMap((_, index) => (isNamed(tokens, index, name) && kindAt(tokens, index + 1) === SyntaxKind.ColonToken ? [index + 2] : []));
}

function stringAt(tokens: Tokens, index: number): string | null {
  const string = literalOf(tokens[index]);
  return string && STRING_ENDS.has(kindAt(tokens, index + 1)) ? string.value : null;
}

/** Whether `{ name }` states a property. */
function hasShorthand(tokens: Tokens, name: string): boolean {
  return tokens.some(({ text }, index) => (
    text === name && STRING_ENDS.has(kindAt(tokens, index + 1)) && [SyntaxKind.OpenBraceToken, SyntaxKind.CommaToken].includes(kindAt(tokens, index - 1)!)
  ));
}

function hasProperty(tokens: Tokens, name: string): boolean {
  return valueIndexes(tokens, name).length > 0 || hasShorthand(tokens, name);
}

const hasObject = (tokens: Tokens, name: string): boolean => (
  valueIndexes(tokens, name).some((index) => kindAt(tokens, index) === SyntaxKind.OpenBraceToken)
);

/** Whether `{ router }` or `{ router: options }` names an object of the file. */
function hasNamedObject(tokens: Tokens, name: string): boolean {
  return hasShorthand(tokens, name) || valueIndexes(tokens, name).some((index) => kindAt(tokens, index) !== SyntaxKind.OpenBraceToken);
}

/** The index of the bracket that opens around a token. */
function enclosingIndex(tokens: Tokens, index: number): number {
  let depth = 0;
  return tokens.slice(0, index).findLastIndex(({ kind }) => {
    if (CLOSERS.has(kind)) depth += 1;
    else if (OPENERS.has(kind)) depth -= 1;
    return depth < 0;
  });
}

/** Whether a spread adds settings, unlike one in a list or in an object that holds none. */
function addsSettings(options: Tokens, spreadIndex: number): boolean {
  const opener = enclosingIndex(options, spreadIndex);
  return opener === 0 || NESTED_OPTIONS.some((name) => valueIndexes(options, name).includes(opener));
}

/** The indexes of the spreads that add settings. */
function settingSpreads(options: Tokens): number[] {
  return options.flatMap(({ kind }, index) => (kind === SyntaxKind.DotDotDotToken && addsSettings(options, index) ? [index] : []));
}

/** Whether a call states all its options in place, unlike `tanstackRouter(options)` and `tanstackRouter({ ...options })`. */
function isInPlace({ options }: PluginCall): boolean {
  if (options.length === 0) return true;
  return kindAt(options, 0) === SyntaxKind.OpenBraceToken
    && settingSpreads(options).length === 0
    && !NESTED_OPTIONS.some((name) => hasNamedObject(options, name));
}

/** Whether the options come from another module, as in `tanstackRouter(options)` and `tanstackRouter({ ...options })`. */
function hasImportedOptions(tokens: Tokens, options: Tokens): boolean {
  const indexes = [0, ...settingSpreads(options).map((index) => index + 1), ...NESTED_OPTIONS.flatMap((name) => valueIndexes(options, name))];
  const names = new Set(indexes.map((index) => options[index]?.text));
  return importClauses(tokens).some(({ start, end }) => tokens.slice(start, end).some(({ text }) => names.has(text) && text !== "{"));
}

/** The tokens that can state an options object: neither an import nor the options of a call. */
function otherTokens(tokens: Tokens, calls: readonly PluginCall[]): Tokens {
  const excluded = [...importClauses(tokens), ...calls.map(({ start, options }) => ({ start, end: start + options.length }))];
  return tokens.filter((_, index) => !excluded.some(({ start, end }) => index >= start && index < end));
}

/** The values of a property. That of `{ name }` is null, and `name: string` in a type is none. */
function stringsOf(tokens: Tokens, name: string): Array<string | null> {
  return [...(hasShorthand(tokens, name) ? [null] : []), ...valueIndexes(tokens, name).filter((index) => kindAt(tokens, index) !== SyntaxKind.StringKeyword).map((index) => stringAt(tokens, index))];
}

/**
 * Reads the settings of the plugin from the tokens of a config module. The options that the call states come first. When
 * it names other objects, a property anywhere in the file counts too, unless the file has different values for it. Options
 * from another module are not read.
 */
export function readPluginSettings(source: string): PluginSettings {
  const tokens = scanTypeScriptSyntaxTokens(source);
  // The settings of one router belong together, so those of a second one are left out. Start brings its own router.
  const allCalls = pluginCalls(tokens);
  const calls = allCalls.toSorted((left, right) => Number(isStartCall(right)) - Number(isStartCall(left))).slice(0, 1);
  const options = calls.flatMap((call) => call.options);
  const isComplete = calls.length > 0 && calls.every((call) => isInPlace(call) || hasImportedOptions(tokens, call.options));
  const lastSpread = settingSpreads(options).at(-1) ?? -1;
  const others = isComplete ? [] : otherTokens(tokens, allCalls);
  return {
    isCalled: calls.length > 0,
    isStart: calls.some(isStartCall),
    has: (name) => hasProperty(options, name) || hasObject(others, name),
    stringOf: (name) => {
      const stated = stringsOf(options, name);
      // Only a spread behind the property can replace its value.
      const isFinal = stated.length > 0 && valueIndexes(options, name).every((index) => index > lastSpread);
      const [value, ...different] = new Set([...stated, ...(isFinal ? [] : stringsOf(others, name))]);
      return different.length > 0 ? null : value;
    },
  };
}
