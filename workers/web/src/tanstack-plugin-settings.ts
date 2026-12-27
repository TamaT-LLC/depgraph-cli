import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens, type TypeScriptSyntaxToken } from "./imports";
import { declarationIndexOf, importClauses, indexAfter, kindAt, literalOf, PROPERTY_SEPARATORS, type Kinds, type Tokens } from "./tanstack-route-source";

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

/** The tokens that take a part of the object before them, or choose another value. */
const OBJECT_CONTINUATIONS: Kinds = new Set([
  SyntaxKind.OpenBracketToken, SyntaxKind.DotToken, SyntaxKind.QuestionDotToken, SyntaxKind.QuestionToken,
  SyntaxKind.BarBarToken, SyntaxKind.AmpersandAmpersandToken, SyntaxKind.QuestionQuestionToken,
]);
/** The tokens after the parameters of an arrow function. */
const PARAMETER_ENDS: Kinds = new Set([SyntaxKind.EqualsGreaterThanToken, SyntaxKind.ColonToken]);
const FUNCTION_STARTS: Kinds = new Set([SyntaxKind.FunctionKeyword, SyntaxKind.AsyncKeyword]);
const ARROW: Kinds = new Set([SyntaxKind.EqualsGreaterThanToken]);
const CASTS: Kinds = new Set([SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword]);
const COMMA: Kinds = new Set([SyntaxKind.CommaToken]);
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

/** The indexes of the names in `{ name: value }` and `{ name }`. `name: string` in a type states no value. */
function propertyIndexes(tokens: Tokens, name: string): number[] {
  return tokens
    .flatMap((_, index) => (isNamed(tokens, index, name) && PROPERTY_SEPARATORS.has(kindAt(tokens, index - 1)) && PROPERTY_NAME_ENDS.has(kindAt(tokens, index + 1)) ? [index] : []))
    .filter((index) => kindAt(tokens, index + 2) !== SyntaxKind.StringKeyword);
}

/** The string that a property states. That of `{ name }` is null. */
function stringOfProperty(tokens: Tokens, property: number): string | null {
  const string = literalOf(tokens[property + 2]);
  return kindAt(tokens, property + 1) === SyntaxKind.ColonToken && string && STRING_ENDS.has(kindAt(tokens, property + 3)) ? string.value : null;
}

/** The indexes of the tokens of some kinds that have no brackets around them. */
function outerIndexes(tokens: Tokens, kinds: Kinds): number[] {
  let depth = 0;
  return tokens.flatMap(({ kind }, index) => {
    depth += Number(OPENERS.has(kind)) - Number(CLOSERS.has(kind));
    return depth === 0 && kinds.has(kind) ? [index] : [];
  });
}

/** The parts between the commas of an argument list or of the inside of an object. */
function commaParts(tokens: Tokens): Tokens[] {
  const commas = outerIndexes(tokens, COMMA);
  return [-1, ...commas].map((comma, position) => tokens.slice(comma + 1, commas[position])).filter(({ length }) => length > 0);
}

/** Whether the brackets that open an expression also end it. */
const isEnclosed = (expression: Tokens): boolean => argumentTokens(expression, 0).length + 2 === expression.length;

/** The index behind `<Options>` in front of an expression. */
function indexAfterAssertion(expression: Tokens): number {
  if (kindAt(expression, 0) !== SyntaxKind.LessThanToken) return 0;
  return expression.findIndex(({ kind }, index) => kind === SyntaxKind.GreaterThanToken && kindAt(expression, index + 1) !== kind) + 1;
}

/** An expression without the casts around it and the `!` behind it. */
function withoutCasts(expression: Tokens): Tokens {
  const uncast = expression.slice(indexAfterAssertion(expression), outerIndexes(expression, CASTS)[0]);
  return kindAt(uncast, uncast.length - 1) === SyntaxKind.ExclamationToken ? uncast.slice(0, -1) : uncast;
}

/** An expression without its casts and the parentheses around it. */
function plainExpression(expression: Tokens): Tokens {
  const plain = withoutCasts(expression);
  return kindAt(plain, 0) === SyntaxKind.OpenParenToken && isEnclosed(plain) ? plainExpression(plain.slice(1, -1)) : plain;
}

/** Whether an expression starts with `function`, `async` or the parameters of an arrow function. */
function startsFunction(expression: Tokens): boolean {
  if (kindAt(expression, 0) !== SyntaxKind.OpenParenToken) return FUNCTION_STARTS.has(kindAt(expression, 0));
  return PARAMETER_ENDS.has(kindAt(expression, argumentTokens(expression, 0).length + 2));
}

/** Whether an expression is a function or the name of one in the file. */
function isFunction(tokens: Tokens, expression: Tokens): boolean {
  if (expression.length !== 1) return startsFunction(expression);
  const { text } = expression[0]!;
  const declaration = declarationIndexOf(tokens, text);
  if (declaration !== null) return startsFunction(tokens.slice(indexAfter(tokens, declaration, SyntaxKind.EqualsToken)));
  return tokens.some(({ kind }, index) => kind === SyntaxKind.FunctionKeyword && tokens[index + 1]?.text === text);
}

/** The result of `() => options`, which the plugin of Router takes in place of `options`. */
function functionResult(argument: Tokens): Tokens {
  const [arrow] = startsFunction(argument) ? outerIndexes(argument, ARROW) : [];
  // Braces after the arrow are a function body.
  return arrow === undefined || kindAt(argument, arrow + 1) === SyntaxKind.OpenBraceToken ? argument : argument.slice(arrow + 1);
}

/** The tokens of the object in `const name = { ... }`. */
function declaredObject(tokens: Tokens, name: string): Tokens | null {
  const declaration = declarationIndexOf(tokens, name);
  if (declaration === null) return null;
  const start = indexAfter(tokens, declaration, SyntaxKind.EqualsToken);
  if (kindAt(tokens, start) !== SyntaxKind.OpenBraceToken) return null;
  const end = start + 2 + argumentTokens(tokens, start).length;
  return OBJECT_CONTINUATIONS.has(kindAt(tokens, end)) ? null : tokens.slice(start, end);
}

type ObjectLookup = (name: string) => Tokens | null;

/** Finds the objects that a file declares, and searches the file only once for each name. */
function objectLookup(tokens: Tokens): ObjectLookup {
  const objects = new Map<string, Tokens | null>();
  return (name) => {
    const object = objects.get(name) ?? (objects.has(name) ? null : declaredObject(tokens, name));
    objects.set(name, object);
    return object;
  };
}

/** The object that an expression names. Null when the scanner misread it. */
function namedObject(lookup: ObjectLookup, name: string): Tokens | null {
  const object = lookup(name);
  return object && hasMatchingBrackets(object) ? object : null;
}

/** The object that an expression states or names. Null for any other one, such as an import, a call or a condition. */
function objectOf(lookup: ObjectLookup, expression: Tokens): Tokens | null {
  if (kindAt(expression, 0) === SyntaxKind.OpenBraceToken) return isEnclosed(expression) ? expression : null;
  return expression.length === 1 ? namedObject(lookup, expression[0]!.text) : null;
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
function showsSetting(lookup: ObjectLookup, expression: Tokens, name: string): boolean {
  const names = new Set(expression.map(({ text }) => text));
  const shown = [expression];
  // The loop also visits the names that it adds.
  for (const text of names) {
    const object = lookup(text) ?? [];
    shown.push(object);
    for (const token of object) names.add(token.text);
  }
  return shown.some((part) => propertyIndexes(part, name).length > 0);
}

function stringOf(expression: Tokens): string | null {
  return expression.length === 1 ? literalOf(expression[0])?.value ?? null : null;
}

/** Reads one setting from the options of a call, as running them would do. */
function readSetting(lookup: ObjectLookup, options: Tokens, name: string): SettingReading {
  const readings = new Map<number, SettingReading>();
  const readObject = (object: Tokens, depth: number): SettingReading => {
    const { start } = object[0]!;
    const known = readings.get(start);
    if (known) return known;
    // An object that names itself adds nothing.
    readings.set(start, NO_READING);
    const read = commaParts(argumentTokens(object, 0)).map((member) => readMember(member, depth)).reduce(bothReadings, NO_READING);
    readings.set(start, read);
    return read;
  };
  const readExpression = (source: Tokens, depth: number): SettingReading => {
    const object = depth < MAX_OBJECT_DEPTH ? objectOf(lookup, plainExpression(source)) : null;
    return object ? readObject(object, depth + 1) : { value: undefined, hasUnread: true, isPossible: showsSetting(lookup, source, name) };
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
  return argument ? readExpression(functionResult(plainExpression(argument)), 0) : NO_READING;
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
  const lookup = objectLookup(tokens);
  const read = (name: string): SettingReading => readSetting(lookup, call.options, name);
  const facts = { isCalled: true, isStart: isStartCall(call), isFunction: isFunction(tokens, plainExpression(commaParts(call.options)[0] ?? [])) };
  if (call.isMisread) return { ...looseSettings(call.options), ...facts, hasUnread: true };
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
