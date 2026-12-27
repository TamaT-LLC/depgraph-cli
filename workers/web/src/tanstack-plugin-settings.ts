import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens, type TypeScriptSyntaxToken } from "./imports";
import { declarationIndexOf, importClauses, indexAfter, kindAt, literalOf, type Kinds, type Tokens } from "./tanstack-route-source";

/** What the TanStack plugin in a config module gets. */
export interface PluginSettings {
  /** Whether the config calls the plugin. Without a call, a setting can belong to anything else. */
  isCalled: boolean;
  isStart: boolean;
  /** Whether the options are the result of a function. The plugin then does not read `tsr.config.json`. */
  isFunction: boolean;
  /** Whether a part of the options is not read, because it comes from another module or only running the config can tell it. */
  hasUnread: boolean;
  /** Null for a value that is no string literal, and undefined for one that the plugin does not get. */
  stringOf: (name: string) => string | null | undefined;
  /** Whether the options, or the config without a call, state the property. */
  has: (name: string) => boolean;
}

const CASTS: Kinds = new Set([SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword]);
const CLOSER_OF: ReadonlyMap<SyntaxKind | undefined, SyntaxKind> = new Map([
  [SyntaxKind.OpenBraceToken, SyntaxKind.CloseBraceToken],
  [SyntaxKind.OpenParenToken, SyntaxKind.CloseParenToken],
  [SyntaxKind.OpenBracketToken, SyntaxKind.CloseBracketToken],
]);
const OPENERS: Kinds = new Set(CLOSER_OF.keys());
const CLOSERS: Kinds = new Set(CLOSER_OF.values());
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

function hasMatchingBrackets(tokens: Tokens): boolean {
  const closers: Array<SyntaxKind | undefined> = [];
  const isMatched = tokens.every(({ kind }) => {
    if (OPENERS.has(kind)) closers.push(CLOSER_OF.get(kind));
    return !CLOSERS.has(kind) || closers.pop() === kind;
  });
  return isMatched && closers.length === 0;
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
  /** Whether the brackets do not match, because the scanner can misread a regular expression such as `/\(/`. */
  isMisread: boolean;
}

function pluginCalls(tokens: Tokens): PluginCall[] {
  const aliases = importAliases(tokens);
  return tokens
    .map(({ text }, index) => ({ name: aliases.get(text) ?? text, index }))
    .filter(({ name, index }) => PLUGIN_NAME.test(name) && kindAt(tokens, index + 1) === SyntaxKind.OpenParenToken)
    .map(({ name, index }) => {
      const options = argumentTokens(tokens, index + 1);
      return { name, options, isMisread: !hasMatchingBrackets(tokens.slice(index + 1, index + 3 + options.length)) };
    });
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
    .filter((index) => kindAt(tokens, index + 2) !== SyntaxKind.StringKeyword);
}

const isShorthand = (tokens: Tokens, property: number): boolean => kindAt(tokens, property + 1) !== SyntaxKind.ColonToken;

/** The string that a property states. That of `{ name }` is null. */
function stringOfProperty(tokens: Tokens, property: number): string | null {
  const string = literalOf(tokens[property + 2]);
  return !isShorthand(tokens, property) && string && STRING_ENDS.has(kindAt(tokens, property + 3)) ? string.value : null;
}

/** The parts between the commas of an argument list or of the inside of an object. */
function commaParts(tokens: Tokens): Tokens[] {
  let depth = 0;
  const depths = tokens.map(({ kind }) => {
    depth += Number(OPENERS.has(kind)) - Number(CLOSERS.has(kind));
    return depth;
  });
  const commas = tokens.flatMap(({ kind }, index) => (depths[index] === 0 && kind === SyntaxKind.CommaToken ? [index] : []));
  return [-1, ...commas].map((comma, position) => tokens.slice(comma + 1, commas[position])).filter(({ length }) => length > 0);
}

/** Whether the brackets that open an expression also end it. */
const isEnclosed = (expression: Tokens): boolean => argumentTokens(expression, 0).length + 2 === expression.length;

/** An expression without the casts and the `!` behind it. */
function withoutCasts(expression: Tokens): Tokens {
  const cast = expression.findIndex(({ kind }, index) => CASTS.has(kind) && enclosingIndex(expression, index) < 0);
  const uncast = cast < 0 ? expression : expression.slice(0, cast);
  return kindAt(uncast, uncast.length - 1) === SyntaxKind.ExclamationToken ? uncast.slice(0, -1) : uncast;
}

/** An expression without its casts and the parentheses around it. */
function plainExpression(expression: Tokens): Tokens {
  const plain = withoutCasts(expression);
  return kindAt(plain, 0) === SyntaxKind.OpenParenToken && isEnclosed(plain) ? plainExpression(plain.slice(1, -1)) : plain;
}

const isFunction = (argument: Tokens): boolean => (
  [SyntaxKind.OpenParenToken, SyntaxKind.CloseParenToken, SyntaxKind.EqualsGreaterThanToken].every((kind, index) => kindAt(argument, index) === kind)
);

/** The result of `() => options`, which the plugin of Router takes in place of `options`. */
function functionResult(argument: Tokens): Tokens {
  // Braces after the arrow are a function body.
  return isFunction(argument) && kindAt(argument, 3) !== SyntaxKind.OpenBraceToken ? argument.slice(3) : argument;
}

/** The tokens of the object in `const name = { ... }`. */
function declaredObject(tokens: Tokens, name: string): Tokens | null {
  const declaration = declarationIndexOf(tokens, name);
  if (declaration === null) return null;
  const start = indexAfter(tokens, declaration, SyntaxKind.EqualsToken);
  return kindAt(tokens, start) === SyntaxKind.OpenBraceToken ? tokens.slice(start, start + 2 + argumentTokens(tokens, start).length) : null;
}

/** The object that an expression names. Null when the scanner misread it. */
function namedObject(tokens: Tokens, name: string): Tokens | null {
  const object = declaredObject(tokens, name);
  return object && hasMatchingBrackets(object) ? object : null;
}

/** The object that an expression states or names. Null for any other one, such as an import, a call or a condition. */
function objectOf(tokens: Tokens, expression: Tokens): Tokens | null {
  if (kindAt(expression, 0) === SyntaxKind.OpenBraceToken) return isEnclosed(expression) ? expression : null;
  return expression.length === 1 ? namedObject(tokens, expression[0]!.text) : null;
}

/** The value of `{ name: value }`, and the name itself in `{ name }`. Null for other members, such as a method. */
function valueOfMember(member: Tokens): Tokens | null {
  if (kindAt(member, 1) === SyntaxKind.ColonToken) return member.slice(2);
  return member.length === 1 ? member : null;
}

const textOf = (token: TypeScriptSyntaxToken): string => literalOf(token)?.value ?? token.text;

/** What an expression says about one setting. */
interface SettingReading {
  /** Null for a value that is no string literal, and undefined for none. */
  value: string | null | undefined;
  /** Whether a part of the expression is no object of the file. */
  hasUnread: boolean;
  /** Whether such a part shows the setting, as in `isPreview ? { name: value } : {}`. */
  isPossible: boolean;
}

const NO_READING: SettingReading = { value: undefined, hasUnread: false, isPossible: false };
/** Objects that nest or name each other deeper than this are not read. */
const MAX_OBJECT_DEPTH = 64;

/** The value of the later part, or else that of the earlier one, which a later part that only shows the setting hides. */
function lastValue(earlier: SettingReading, later: SettingReading): SettingReading["value"] {
  if (later.value !== undefined || earlier.value === undefined) return later.value;
  return later.isPossible ? null : earlier.value;
}

/** What two parts of an object say together. */
function bothReadings(earlier: SettingReading, later: SettingReading): SettingReading {
  return {
    value: lastValue(earlier, later),
    hasUnread: earlier.hasUnread || later.hasUnread,
    isPossible: earlier.isPossible || later.isPossible,
  };
}

/** Whether an expression or an object that it leads to shows a setting. */
function showsSetting(tokens: Tokens, expression: Tokens, name: string): boolean {
  const names = new Set<string>();
  const shown = [expression];
  // The loop also visits the objects that it adds.
  for (const part of shown) {
    const added = [...new Set(part.map(({ text }) => text))].filter((text) => !names.has(text));
    for (const text of added) names.add(text);
    shown.push(...added.flatMap((text) => [declaredObject(tokens, text) ?? []]));
  }
  return shown.some((part) => propertyIndexes(part, name).length > 0);
}

function stringOf(expression: Tokens): string | null {
  return expression.length === 1 ? literalOf(expression[0])?.value ?? null : null;
}

/** Reads one setting from the options of a call, as running them would do. */
function readSetting(tokens: Tokens, options: Tokens, name: string): SettingReading {
  const readings = new Map<number, SettingReading>();
  const readObject = (object: Tokens, depth: number): SettingReading => {
    const { start } = object[0]!;
    // An object that names itself adds nothing.
    const reading = readings.get(start) ?? NO_READING;
    if (readings.has(start)) return reading;
    readings.set(start, reading);
    const read = commaParts(argumentTokens(object, 0)).map((member) => readMember(member, depth)).reduce(bothReadings, NO_READING);
    readings.set(start, read);
    return read;
  };
  const readExpression = (source: Tokens, depth: number): SettingReading => {
    const object = depth < MAX_OBJECT_DEPTH ? objectOf(tokens, plainExpression(source)) : null;
    return object ? readObject(object, depth + 1) : { value: undefined, hasUnread: true, isPossible: showsSetting(tokens, source, name) };
  };
  const readProperty = (property: string, value: Tokens, depth: number): SettingReading => {
    if (property === name) return { ...NO_READING, value: stringOf(plainExpression(value)) };
    return NESTED_OPTIONS.includes(property) ? readExpression(value, depth) : NO_READING;
  };
  const readMember = (member: Tokens, depth: number): SettingReading => {
    if (kindAt(member, 0) === SyntaxKind.DotDotDotToken) return readExpression(member.slice(1), depth);
    const value = valueOfMember(member);
    return value ? readProperty(textOf(member[0]!), value, depth) : NO_READING;
  };
  const [argument] = commaParts(options);
  return argument ? readExpression(functionResult(argument), 0) : NO_READING;
}

/** The tokens outside of the import clauses, whose names state no property. */
function tokensWithoutImports(tokens: Tokens): Tokens {
  const clauses = importClauses(tokens);
  return tokens.filter((_, index) => !clauses.some(({ start, end }) => index >= start && index < end));
}

/** The settings of tokens whose structure is not known. A property anywhere in them counts. */
function looseSettings(tokens: Tokens): PluginSettings {
  const others = tokensWithoutImports(tokens);
  return {
    isCalled: false,
    isStart: false,
    isFunction: false,
    hasUnread: false,
    has: (name) => propertyIndexes(others, name).length > 0,
    stringOf: (name) => onlyValue(propertyIndexes(others, name).map((index) => stringOfProperty(others, index))),
  };
}

/** Null for different values, and undefined for none. */
function onlyValue(values: ReadonlyArray<string | null>): string | null | undefined {
  const [value, ...different] = new Set(values);
  return different.length > 0 ? null : value;
}

function calledSettings(tokens: Tokens, call: PluginCall): PluginSettings {
  const read = (name: string): SettingReading => readSetting(tokens, call.options, name);
  const facts = { isCalled: true, isStart: isStartCall(call), isFunction: isFunction(call.options) };
  if (call.isMisread) return { ...looseSettings(call.options), ...facts };
  return {
    ...facts,
    hasUnread: read("").hasUnread,
    has: (name) => read(name).value !== undefined,
    stringOf: (name) => read(name).value,
  };
}

/**
 * Reads the settings of the plugin from the tokens of a config module: the options that the call states, and the objects
 * that they name. Without a call, different values for one setting make it unknown.
 */
export function readPluginSettings(source: string): PluginSettings {
  const tokens = scanTypeScriptSyntaxTokens(source);
  // The settings of one router belong together, so those of a second one are left out. Start brings its own router.
  const [call] = pluginCalls(tokens).toSorted((left, right) => Number(isStartCall(right)) - Number(isStartCall(left)));
  return call ? calledSettings(tokens, call) : looseSettings(tokens);
}
