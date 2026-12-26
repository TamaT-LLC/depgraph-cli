import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens } from "./imports";
import { declarationIndexOf, importClauses, indexAfter, kindAt, literalOf, type Kinds, type Tokens } from "./tanstack-route-source";

/** What the TanStack plugin in a config module gets. */
export interface PluginSettings {
  /** Whether the config calls the plugin. Without a call, a setting can belong to anything else. */
  isCalled: boolean;
  isStart: boolean;
  /** Whether a part of the options comes from another module, which is not read. */
  hasImported: boolean;
  /** Null for a value that is no string literal, and undefined for one that the plugin does not get. */
  stringOf: (name: string) => string | null | undefined;
  /** Whether the plugin gets the property. */
  has: (name: string) => boolean;
}

const CHOICE_OPERATORS: Kinds = new Set([SyntaxKind.QuestionToken, SyntaxKind.ColonToken, SyntaxKind.AmpersandAmpersandToken]);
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

/** The name of an object that is stated elsewhere. That of the result of a call is empty. */
function sourceName(tokens: Tokens, index: number): string {
  return kindAt(tokens, index + 1) === SyntaxKind.OpenParenToken ? "" : tokens[index]?.text ?? "";
}

/** The indexes of the values that `(isTest && options)` and `(isTest ? options : {})` choose from. */
function choices(tokens: Tokens, openIndex: number): number[] {
  if (kindAt(tokens, openIndex) !== SyntaxKind.OpenParenToken) return [openIndex];
  return tokens.flatMap(({ kind }, index) => (CHOICE_OPERATORS.has(kind) && enclosingIndex(tokens, index) === openIndex ? [index + 1] : []));
}

/** The names of the objects that options take their settings from: `options`, `{ ...options }` and `{ router: options }`. */
function optionSources(options: Tokens): string[] {
  if (options.length === 0) return [];
  const nested = NESTED_OPTIONS.filter((name) => hasShorthand(options, name));
  const indexes = [0, ...settingSpreads(options).map((index) => index + 1), ...NESTED_OPTIONS.flatMap((name) => valueIndexes(options, name))];
  const values = indexes.flatMap((index) => choices(options, index));
  // An object in the options, also in `...(isTest ? { ... } : {})`, is a part of them.
  return [...nested, ...values.map((index) => sourceName(options, index))].filter((name) => name !== "{");
}

/** The tokens of the object in `const name = { ... }`. */
function declaredObject(tokens: Tokens, name: string): Tokens | null {
  const declaration = declarationIndexOf(tokens, name);
  if (declaration === null) return null;
  const start = indexAfter(tokens, declaration, SyntaxKind.EqualsToken);
  return kindAt(tokens, start) === SyntaxKind.OpenBraceToken ? tokens.slice(start, start + 2 + argumentTokens(tokens, start).length) : null;
}

interface NamedObjects {
  objects: Tokens[];
  hasImported: boolean;
  /** Whether a name is neither an object of the file nor an import. */
  hasUnknown: boolean;
}

/** Follows the names in the options to the objects that the file states. */
function namedObjects(tokens: Tokens, options: Tokens): NamedObjects {
  const objects = new Map<string, Tokens | null>();
  const names = new Set(optionSources(options));
  // The loop also visits the names that it adds.
  for (const name of names) {
    const object = declaredObject(tokens, name);
    objects.set(name, object);
    for (const source of optionSources(object ?? [])) names.add(source);
  }
  const imported = new Set(importClauses(tokens).flatMap(({ start, end }) => tokens.slice(start, end).map(({ text }) => text)));
  const unread = [...names].filter((name) => objects.get(name) === null);
  return {
    objects: [...objects.values()].filter((object) => object !== null),
    hasImported: unread.some((name) => imported.has(name)),
    hasUnknown: unread.some((name) => !imported.has(name)),
  };
}

/** Whether a spread behind a property, in the same object or one around it, can replace its value. */
function isReplaceable(options: Tokens, name: string): boolean {
  const spreads = settingSpreads(options);
  return valueIndexes(options, name).some((property) => (
    spreads.some((spread) => spread > property && enclosingIndex(options, spread) <= enclosingIndex(options, property))
  ));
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
 * Reads the settings of the plugin from the tokens of a config module. The options that the call states come first, and
 * then the objects that they name. A property anywhere in the file counts only when a name leads to no object, or when
 * the file has no call. Different values for one setting make it unknown.
 */
export function readPluginSettings(source: string): PluginSettings {
  const tokens = scanTypeScriptSyntaxTokens(source);
  const allCalls = pluginCalls(tokens);
  // The settings of one router belong together, so those of a second one are left out. Start brings its own router.
  const calls = allCalls.toSorted((left, right) => Number(isStartCall(right)) - Number(isStartCall(left))).slice(0, 1);
  const options = calls.flatMap((call) => call.options);
  const { objects, hasImported, hasUnknown } = namedObjects(tokens, options);
  const others = calls.length === 0 || hasUnknown ? otherTokens(tokens, allCalls) : objects.flat();
  return {
    isCalled: calls.length > 0,
    isStart: calls.some(isStartCall),
    hasImported,
    has: (name) => hasProperty(options, name) || hasObject(others, name),
    stringOf: (name) => {
      const stated = stringsOf(options, name);
      const isFinal = stated.length > 0 && !isReplaceable(options, name);
      const [value, ...different] = new Set([...stated, ...(isFinal ? [] : stringsOf(others, name))]);
      return different.length > 0 ? null : value;
    },
  };
}
