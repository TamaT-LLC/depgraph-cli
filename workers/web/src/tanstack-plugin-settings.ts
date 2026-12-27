import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens } from "./imports";
import { declarationIndexOf, importClauses, indexAfter, kindAt, literalOf, type Kinds, type Tokens } from "./tanstack-route-source";

/** What the TanStack plugin in a config module gets. */
export interface PluginSettings {
  /** Whether the config calls the plugin. Without a call, a setting can belong to anything else. */
  isCalled: boolean;
  isStart: boolean;
  /** Whether a part of the options is not read, because it comes from another module or only running the config can tell it. */
  hasUnread: boolean;
  /** Null for a value that is no string literal, and undefined for one that the plugin does not get. */
  stringOf: (name: string) => string | null | undefined;
  /** Whether the call gives the property to the plugin. */
  has: (name: string) => boolean;
}

/** What can follow the name of an object without changing it. */
const NAME_ENDS: Kinds = new Set([undefined, SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword]);
const OPENERS: Kinds = new Set([SyntaxKind.OpenBraceToken, SyntaxKind.OpenParenToken, SyntaxKind.OpenBracketToken]);
const CLOSERS: Kinds = new Set([SyntaxKind.CloseBraceToken, SyntaxKind.CloseParenToken, SyntaxKind.CloseBracketToken]);
/** A string before another token is a part of an expression. */
const STRING_ENDS: Kinds = new Set([SyntaxKind.CommaToken, SyntaxKind.CloseBraceToken, SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword]);
/** `tanstackStart`, `tanstackRouter`, and names of earlier versions such as `TanStackRouterVite`. */
const PLUGIN_NAME = /^tanstack(?:start(?:vite)?(?:plugin)?|router(?:generator)?(?:vite|rspack|webpack|esbuild)?)$/iu;
/** The modules whose default export is the plugin. */
const PLUGIN_MODULE = /^@tanstack\/router-plugin\//u;
const PROPERTY_STARTS: Kinds = new Set([SyntaxKind.OpenBraceToken, SyntaxKind.CommaToken]);
const PROPERTY_NAME_ENDS: Kinds = new Set([SyntaxKind.ColonToken, SyntaxKind.CommaToken, SyntaxKind.CloseBraceToken]);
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
  options: Tokens;
}

function pluginCalls(tokens: Tokens): PluginCall[] {
  const aliases = importAliases(tokens);
  return tokens
    .map(({ text }, index) => ({ name: aliases.get(text) ?? text, index }))
    .filter(({ name, index }) => PLUGIN_NAME.test(name) && kindAt(tokens, index + 1) === SyntaxKind.OpenParenToken)
    .map(({ name, index }) => ({ name, options: argumentTokens(tokens, index + 1) }));
}

const isNamed = (tokens: Tokens, index: number, name: string): boolean => [name, `"${name}"`, `'${name}'`].includes(tokens[index]!.text);

/** The index of the bracket that opens around a token. */
function enclosingIndex(tokens: Tokens, index: number): number {
  let depth = 0;
  return tokens.slice(0, index).findLastIndex(({ kind }) => {
    if (CLOSERS.has(kind)) depth += 1;
    else if (OPENERS.has(kind)) depth -= 1;
    return depth < 0;
  });
}

/** The indexes of the names in `{ name: value }` and `{ name }`. `name: string` in a type states no value. */
function propertyIndexes(tokens: Tokens, name: string): number[] {
  return tokens
    .flatMap((_, index) => (isNamed(tokens, index, name) && PROPERTY_STARTS.has(kindAt(tokens, index - 1)) && PROPERTY_NAME_ENDS.has(kindAt(tokens, index + 1)) ? [index] : []))
    .filter((index) => kindAt(tokens, index + 2) !== SyntaxKind.StringKeyword && kindAt(tokens, enclosingIndex(tokens, index)) === SyntaxKind.OpenBraceToken);
}

const isShorthand = (tokens: Tokens, property: number): boolean => kindAt(tokens, property + 1) !== SyntaxKind.ColonToken;

/** The string that a property states. That of `{ name }` is null. */
function stringOfProperty(tokens: Tokens, property: number): string | null {
  const string = literalOf(tokens[property + 2]);
  return !isShorthand(tokens, property) && string && STRING_ENDS.has(kindAt(tokens, property + 3)) ? string.value : null;
}

/** The properties of an options object that hold more settings. */
function nestedOptions(object: Tokens): number[] {
  return NESTED_OPTIONS.flatMap((name) => propertyIndexes(object, name)).filter((index) => enclosingIndex(object, index) === 0);
}

/** Whether a token is right in an options object or in one of its nested ones, and not in a call, a condition or another object. */
function isInSettings(object: Tokens, index: number): boolean {
  const opener = enclosingIndex(object, index);
  return kindAt(object, 0) === SyntaxKind.OpenBraceToken && (opener === 0 || nestedOptions(object).some((property) => property + 2 === opener));
}

const settingIndexes = (object: Tokens, name: string): number[] => propertyIndexes(object, name).filter((index) => isInSettings(object, index));

/** The indexes of the spreads that add settings, unlike one in a list or in an object that holds none. */
function settingSpreads(object: Tokens): number[] {
  return object.flatMap(({ kind }, index) => (kind === SyntaxKind.DotDotDotToken && isInSettings(object, index) ? [index] : []));
}

/** The tokens up to the comma or the bracket that ends an expression. */
function expressionTokens(tokens: Tokens, start: number): Tokens {
  const inner = argumentTokens(tokens, start - 1);
  const end = inner.findIndex(({ kind }, index) => kind === SyntaxKind.CommaToken && enclosingIndex(inner, index) < 0);
  return end < 0 ? inner : inner.slice(0, end);
}

/** The expressions that options take their settings from: `options`, `{ ...options }`, `{ router: options }` and `{ router }`. */
function optionSources(options: Tokens): Tokens[] {
  if (options.length === 0) return [];
  const nested = nestedOptions(options).map((property) => (isShorthand(options, property) ? property : property + 2));
  return [0, ...settingSpreads(options).map((index) => index + 1), ...nested]
    .filter((index) => kindAt(options, index) !== SyntaxKind.OpenBraceToken)
    .map((index) => expressionTokens(options, index));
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
  /** Whether an expression is more than the name of an object in the file, such as an import, a call or a condition. */
  hasUnread: boolean;
}

/** The object behind an expression that is only its name. */
function sourceObject(tokens: Tokens, source: Tokens): Array<[string, Tokens]> {
  const [name] = NAME_ENDS.has(kindAt(source, 1)) ? source : [];
  const object = name ? declaredObject(tokens, name.text) : null;
  return object ? [[name!.text, object]] : [];
}

/** Follows the names in the options to the objects that the file states. Any other expression can also give something else. */
function namedObjects(tokens: Tokens, options: Tokens): NamedObjects {
  const objects = new Map<string, Tokens>();
  const sources = optionSources(options);
  // The loop also visits the sources that it adds.
  for (const source of sources) {
    const added = sourceObject(tokens, source).filter(([name]) => !objects.has(name));
    for (const [name, object] of added) objects.set(name, object);
    sources.push(...added.flatMap(([, object]) => optionSources(object)));
  }
  return { objects: [...objects.values()], hasUnread: sources.some((source) => sourceObject(tokens, source).length === 0) };
}

/** Whether a spread behind a property, in the same object or one around it, can replace its value. */
function isReplaceable(options: Tokens, name: string): boolean {
  const spreads = settingSpreads(options);
  return settingIndexes(options, name).some((property) => (
    spreads.some((spread) => spread > property && enclosingIndex(options, spread) <= enclosingIndex(options, property))
  ));
}

/** The tokens outside of the import clauses, whose names state no property. */
function tokensWithoutImports(tokens: Tokens): Tokens {
  const clauses = importClauses(tokens);
  return tokens.filter((_, index) => !clauses.some(({ start, end }) => index >= start && index < end));
}

/** The settings of a config that does not call the plugin. A property anywhere in the file counts. */
function uncalledSettings(tokens: Tokens): PluginSettings {
  const others = tokensWithoutImports(tokens);
  return {
    isCalled: false,
    isStart: false,
    hasUnread: false,
    has: () => false,
    stringOf: (name) => onlyValue(propertyIndexes(others, name).map((index) => stringOfProperty(others, index))),
  };
}

/** Null for different values, and undefined for none. */
function onlyValue(values: ReadonlyArray<string | null>): string | null | undefined {
  const [value, ...different] = new Set(values);
  return different.length > 0 ? null : value;
}

function calledSettings(tokens: Tokens, call: PluginCall): PluginSettings {
  const { options } = call;
  const { objects, hasUnread } = namedObjects(tokens, options);
  const statedBy = (object: Tokens, name: string): Array<string | null> => settingIndexes(object, name).map((index) => stringOfProperty(object, index));
  return {
    isCalled: true,
    isStart: isStartCall(call),
    hasUnread,
    has: (name) => [options, ...objects].some((object) => settingIndexes(object, name).length > 0),
    stringOf: (name) => {
      const stated = statedBy(options, name);
      const isFinal = stated.length > 0 && !isReplaceable(options, name);
      return onlyValue([...stated, ...(isFinal ? [] : objects.flatMap((object) => statedBy(object, name)))]);
    },
  };
}

/**
 * Reads the settings of the plugin from the tokens of a config module: the options that the call states, and the objects
 * that they name. Different values for one setting make it unknown.
 */
export function readPluginSettings(source: string): PluginSettings {
  const tokens = scanTypeScriptSyntaxTokens(source);
  // The settings of one router belong together, so those of a second one are left out. Start brings its own router.
  const [call] = pluginCalls(tokens).toSorted((left, right) => Number(isStartCall(right)) - Number(isStartCall(left)));
  return call ? calledSettings(tokens, call) : uncalledSettings(tokens);
}
