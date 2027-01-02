import { SyntaxKind } from "typescript/unstable/ast";
import {
  ALTERNATIVES,
  AND,
  argumentTokens,
  commaParts,
  functionBody,
  hasMatchingBrackets,
  indexAfterAssertion,
  isDynamicMember,
  isInParentheses,
  MAX_DEPTH,
  MEMBER_ACCESS,
  namedFunction,
  objectAtStart,
  outerIndexes,
  plainExpression,
  QUESTION,
  resolvedValue,
  returnedValue,
  startsFunction,
  textOf,
  valueLookup,
  valueOfMember,
  withPlainKey,
  type ValueLookup,
} from "./config-expressions";
import { scanTypeScriptSyntaxTokens } from "./imports";
import { declarationIndexOf, importClauses, kindAt, literalOf, PROPERTY_SEPARATORS, type Kinds, type Tokens } from "./tanstack-route-source";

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
/** The options of Start itself. It takes any other setting from the nested objects. */
const START_OPTIONS: ReadonlySet<string> = new Set(["srcDirectory", "tsr"]);
const isStartCall = ({ name }: PluginCall): boolean => /start/iu.test(name);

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

/** Whether a property can start at an index. The scanner can read a quote in a regular expression as a string that hides the comma. */
const canStartProperty = (tokens: Tokens, index: number): boolean => (
  PROPERTY_SEPARATORS.has(kindAt(tokens, index - 1)) || tokens[index - 1]?.unterminated === true
);

/** The indexes of the names in `{ name: value }` and `{ name }`. `name: string` in a type states no value. */
function propertyIndexes(tokens: Tokens, name: string): number[] {
  return tokens
    .flatMap((_, index) => (isNamed(tokens, index, name) && canStartProperty(tokens, index) && PROPERTY_NAME_ENDS.has(kindAt(tokens, index + 1)) ? [index] : []))
    .filter((index) => kindAt(tokens, index + 2) !== SyntaxKind.StringKeyword);
}

/** The string that a property states. That of `{ name }` is null. */
function stringOfProperty(tokens: Tokens, property: number): string | null {
  const string = literalOf(tokens[property + 2]);
  return kindAt(tokens, property + 1) === SyntaxKind.ColonToken && string && STRING_ENDS.has(kindAt(tokens, property + 3)) ? string.value : null;
}

/** The result of `() => options`, which the plugin of Router takes in place of `options`. Another argument is the options. */
function functionResult(argument: Tokens): Tokens {
  if (!startsFunction(argument)) return argument;
  const body = functionBody(argument);
  const result = returnedValue(body);
  // Other braces are a body with more statements.
  return result === body && kindAt(body, 0) === SyntaxKind.OpenBraceToken ? argument : result;
}

/** What an expression says about one setting. */
interface SettingReading {
  /** Whether the expression sets the property, or the object that would hold it. */
  isStated: boolean;
  /** Null for a value that is no string literal, and undefined for none. */
  value: string | null | undefined;
  /** Whether a part of the expression is no object of the file. */
  hasUnread: boolean;
  /** Whether such a part shows the setting, as in `isPreview ? { name: value } : {}`. */
  isPossible: boolean;
}

const NO_READING: SettingReading = { isStated: false, value: undefined, hasUnread: false, isPossible: false };

/** The value of the later part, or else that of the earlier one, which a later part that only shows the setting hides. */
function lastValue(earlier: SettingReading, later: SettingReading): SettingReading["value"] {
  if (later.isStated || earlier.value === undefined) return later.value;
  return later.isPossible ? null : earlier.value;
}

/** What two parts of an object say together. */
function bothReadings(earlier: SettingReading, later: SettingReading): SettingReading {
  return {
    isStated: earlier.isStated || later.isStated,
    value: lastValue(earlier, later),
    hasUnread: earlier.hasUnread || later.hasUnread,
    isPossible: earlier.isPossible || later.isPossible,
  };
}

/** The names of the variables that an expression can use. The name of a property is none. */
function referencedNames(expression: Tokens): string[] {
  return expression.flatMap(({ text }, index) => {
    const isKey = PROPERTY_SEPARATORS.has(kindAt(expression, index - 1)) && kindAt(expression, index + 1) === SyntaxKind.ColonToken;
    return isKey || MEMBER_ACCESS.has(kindAt(expression, index - 1)) ? [] : [text];
  });
}

/** The part of `test && options` and `test ? options : others` behind the condition, which itself adds nothing. */
function withoutCondition(expression: Tokens): Tokens {
  const inner = isInParentheses(expression) ? expression.slice(1, -1) : expression;
  const hasAlternatives = outerIndexes(inner, ALTERNATIVES).length > 0;
  const [end = -1] = hasAlternatives ? outerIndexes(inner, QUESTION) : outerIndexes(inner, AND).slice(-1);
  return inner.slice(end + 1);
}

/** Whether an expression or a variable that it leads to shows one of some settings. */
function showsSetting(lookup: ValueLookup, expression: Tokens, settings: ReadonlyArray<string | null>): boolean {
  const names = new Set(referencedNames(expression));
  const shown = [expression];
  // The loop also visits the names that it adds.
  for (const text of names) {
    const value = withoutCondition(lookup(text) ?? []);
    shown.push(value);
    for (const reference of referencedNames(value)) names.add(reference);
  }
  return shown.some((part) => settings.some((name) => name !== null && propertyIndexes(part, name).length > 0));
}

function stringOf(expression: Tokens): string | null {
  return expression.length === 1 ? literalOf(expression[0])?.value ?? null : null;
}

/** What misread tokens say about a setting. */
function looseReading(tokens: Tokens, name: string): SettingReading {
  const value = looseSettings(tokens).stringOf(name);
  return { isStated: value !== undefined, value, hasUnread: true, isPossible: false };
}

/** Reads one setting from the options of a call, as running them would do. `holder` is the option whose object holds it. */
function readSetting(lookup: ValueLookup, options: Tokens, name: string, holder: string | null, startDepth = 0): SettingReading {
  const readings = new Map<number, SettingReading>();
  const readObject = (object: Tokens, depth: number): SettingReading => {
    const { start } = object[0]!;
    const known = readings.get(start);
    if (known) return known;
    // An object that names itself adds nothing.
    readings.set(start, NO_READING);
    const read = commaParts(argumentTokens(object, 0)).map((member) => readMember(withPlainKey(member), depth)).reduce(bothReadings, NO_READING);
    readings.set(start, read);
    return read;
  };
  const readExpression = (source: Tokens, depth: number): SettingReading => {
    const value = depth < MAX_DEPTH ? resolvedValue(lookup, source) : [];
    if (!hasMatchingBrackets(value)) return looseReading(value, name);
    const object = objectAtStart(value);
    return object ? readObject(object, depth + 1) : { ...NO_READING, hasUnread: true, isPossible: showsSetting(lookup, withoutCondition(source), [name, holder]) };
  };
  const readProperty = (property: string, value: Tokens, depth: number): SettingReading => {
    if (property === holder) return { ...readSetting(lookup, value, name, null, depth), isStated: true };
    return property === name && holder === null ? { ...NO_READING, isStated: true, value: stringOf(plainExpression(value)) } : NO_READING;
  };
  const readMember = (member: Tokens, depth: number): SettingReading => {
    if (kindAt(member, 0) === SyntaxKind.DotDotDotToken) return readExpression(member.slice(1), depth);
    if (isDynamicMember(member)) return { ...NO_READING, hasUnread: true };
    const value = valueOfMember(member);
    return value ? readProperty(textOf(member[0]!), value, depth) : NO_READING;
  };
  return readExpression(options, startDepth);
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
  const lookup = valueLookup(tokens);
  const argument = plainExpression(commaParts(call.options.slice(indexAfterAssertion(call.options)))[0] ?? []);
  const variable = resolvedValue(lookup, argument);
  const value = namedFunction(tokens, variable) ?? variable;
  const facts = { isCalled: true, isStart: isStartCall(call), isFunction: startsFunction(value) };
  if (call.isMisread) return { ...looseSettings(call.options), ...facts, hasUnread: true };
  const options = functionResult(value);
  const holdersOf = (name: string): Array<string | null> => (facts.isStart && !START_OPTIONS.has(name) ? NESTED_OPTIONS : [null, ...NESTED_OPTIONS]);
  const read = (name: string): SettingReading[] => (
    options.length === 0 ? [] : holdersOf(name).map((holder) => readSetting(lookup, options, name, holder))
  );
  return {
    ...facts,
    hasUnread: read("srcDirectory").some(({ hasUnread }) => hasUnread),
    has: (name) => read(name).some(({ isStated, value }) => isStated && value !== undefined),
    stringOf: (name) => onlyValue(read(name).map(({ value }) => value).filter((value) => value !== undefined)),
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
