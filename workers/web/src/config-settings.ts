import { SyntaxKind } from "typescript/unstable/ast";
import {
  AND,
  argumentTokens,
  commaParts,
  functionBody,
  hasMatchingBrackets,
  isDynamicMember,
  isEnclosed,
  MAX_DEPTH,
  MEMBER_ACCESS,
  namedFunction,
  objectAtStart,
  outerIndexes,
  plainExpression,
  startsFunction,
  startsStatement,
  textOf,
  valueEnd,
  valueLookup,
  valueOfMember,
  withPlainKey,
  type ValueLookup,
} from "./config-expressions";
import { scanTypeScriptSyntaxTokens } from "./imports";
import { kindAt, literalOf, type Kinds, type Tokens } from "./tanstack-route-source";

/** What a config module says about one setting. */
export type ConfigSetting =
  | { kind: "absent" }
  /** The config sets it, or can set it, but only running the config gives the value. */
  | { kind: "unread" }
  | { kind: "string"; value: string }
  | { kind: "strings"; value: readonly string[] }
  /** A value such as `false`, which a tool takes as its default or as a switch. */
  | { kind: "constant"; value: boolean | null | undefined };

export interface ConfigSettings {
  settingOf: (name: string) => ConfigSetting;
  /** Whether a part of the config is not in the file, such as an imported object. It can hold any setting. */
  hasUnreadPart: boolean;
}

/** What an expression says about one setting. */
interface Reading {
  setting: ConfigSetting;
  hasUnreadPart: boolean;
}

interface ConfigModule {
  tokens: Tokens;
  lookup: ValueLookup;
  name: string;
}

const ABSENT: ConfigSetting = { kind: "absent" };
const UNREAD: ConfigSetting = { kind: "unread" };
const NOTHING: Reading = { setting: ABSENT, hasUnreadPart: false };
const ELSEWHERE: Reading = { setting: ABSENT, hasUnreadPart: true };

const EQUALS: Kinds = new Set([SyntaxKind.EqualsToken]);
const CONDITION_PARTS: Kinds = new Set([SyntaxKind.QuestionToken, SyntaxKind.ColonToken]);
const FALLBACKS: Kinds = new Set([SyntaxKind.BarBarToken, SyntaxKind.QuestionQuestionToken]);
const CALL_OPENERS: Kinds = new Set([SyntaxKind.OpenParenToken]);
const OPEN_BRACES: Kinds = new Set([SyntaxKind.OpenBraceToken]);
const VARIABLE_KEYWORDS: Kinds = new Set([SyntaxKind.ConstKeyword, SyntaxKind.LetKeyword, SyntaxKind.VarKeyword]);
/** The tokens before a name that is no variable of its own, as in `config.name` and `const name`. */
const NAME_PREFIXES: Kinds = new Set([...MEMBER_ACCESS, ...VARIABLE_KEYWORDS]);
const FUNCTION_NAMES: Kinds = new Set([SyntaxKind.Identifier, SyntaxKind.FunctionKeyword]);
const STATEMENT_SEPARATORS: Kinds = new Set([SyntaxKind.SemicolonToken, SyntaxKind.CloseBraceToken, SyntaxKind.OpenBraceToken]);
const GUARDS: Kinds = new Set([SyntaxKind.IfKeyword, SyntaxKind.ElseKeyword, SyntaxKind.ForKeyword, SyntaxKind.WhileKeyword]);
const CONSTANTS: ReadonlyMap<string, boolean | null | undefined> = new Map([["true", true], ["false", false], ["null", null], ["undefined", undefined]]);

const isSameSetting = (left: ConfigSetting, right: ConfigSetting): boolean => JSON.stringify(left) === JSON.stringify(right);

/** What a later part of an object leaves of an earlier one. */
function followedBy(earlier: Reading, later: Reading): Reading {
  return {
    setting: later.setting.kind === "absent" ? earlier.setting : later.setting,
    hasUnreadPart: earlier.hasUnreadPart || later.hasUnreadPart,
  };
}

/** What is known when one of some expressions gives the config, and only running it tells which one. */
function oneOf(readings: readonly Reading[]): Reading {
  const [first = ELSEWHERE, ...others] = readings;
  return {
    setting: others.every(({ setting }) => isSameSetting(first.setting, setting)) ? first.setting : UNREAD,
    hasUnreadPart: readings.length === 0 || readings.some(({ hasUnreadPart }) => hasUnreadPart),
  };
}

/** The results of `test ? a : b`. Null when the condition is not at the outside of the expression. */
function conditionResults(expression: Tokens): Tokens[] | null {
  const [question, ...parts] = outerIndexes(expression, CONDITION_PARTS);
  if (kindAt(expression, question ?? -1) !== SyntaxKind.QuestionToken) return null;
  // The `:` of a condition inside of the first result comes before the own one.
  let depth = 1;
  const colon = parts.find((index) => {
    depth += kindAt(expression, index) === SyntaxKind.QuestionToken ? 1 : -1;
    return depth === 0;
  });
  return colon === undefined ? null : [expression.slice(question! + 1, colon), expression.slice(colon + 1)];
}

/** The values that `a || b` can have. That of `test && a` can also be one without settings. */
function operatorResults(expression: Tokens): Tokens[] | null {
  const [fallback] = outerIndexes(expression, FALLBACKS);
  if (fallback !== undefined) return [expression.slice(0, fallback), expression.slice(fallback + 1)];
  const last = outerIndexes(expression, AND).at(-1);
  return last === undefined ? null : [[], expression.slice(last + 1)];
}

/** The index of the parenthesis that one at an index closes. */
function openerOf(tokens: Tokens, closer: number): number {
  return tokens.findIndex(({ kind }, index) => kind === SyntaxKind.OpenParenToken && index + argumentTokens(tokens, index).length + 1 === closer);
}

/** Whether a brace opens the body of a function or a method. */
function opensFunction(tokens: Tokens, brace: number): boolean {
  if (kindAt(tokens, brace - 1) === SyntaxKind.EqualsGreaterThanToken) return true;
  if (kindAt(tokens, brace - 1) !== SyntaxKind.CloseParenToken) return false;
  return FUNCTION_NAMES.has(kindAt(tokens, openerOf(tokens, brace - 1) - 1));
}

/** The body of a function without those of the functions in it. */
function withoutInnerFunctions(body: Tokens): Tokens {
  const inner = body.findIndex(({ kind }, index) => index > 0 && kind === SyntaxKind.OpenBraceToken && opensFunction(body, index));
  if (inner < 0) return body;
  return [...body.slice(0, inner), ...withoutInnerFunctions(body.slice(inner + 2 + argumentTokens(body, inner).length))];
}

/** The expressions that a function can return. */
function returnedExpressions(expression: Tokens): Tokens[] {
  const rest = functionBody(expression);
  if (kindAt(rest, 0) !== SyntaxKind.OpenBraceToken) return [rest.slice(0, valueEnd(rest))];
  const body = rest.slice(0, argumentTokens(rest, 0).length + 2);
  const statements = withoutInnerFunctions(body);
  return statements.flatMap(({ kind }, index) => {
    if (kind !== SyntaxKind.ReturnKeyword) return [];
    const { start } = statements[index]!;
    // The whole body has the functions in the returned expression too.
    return [valueBehind(body, body.findIndex((token) => token.start === start))];
  });
}

/** The value behind a token such as `=` or `return`. */
function valueBehind(tokens: Tokens, index: number): Tokens {
  const rest = argumentTokens(tokens, index);
  return rest.slice(0, valueEnd(rest));
}

/** The arguments of the last call in `plugin(options)(config)`. Null when the expression is no call. */
function lastArguments(expression: Tokens): Tokens[] | null {
  const opener = outerIndexes(expression, null).findLast((index) => kindAt(expression, index) === SyntaxKind.CloseParenToken);
  if (opener !== expression.length - 1) return null;
  const start = expression.findIndex(({ kind }, index) => CALL_OPENERS.has(kind) && isEnclosed(expression.slice(index)));
  return start <= 0 ? null : commaParts(argumentTokens(expression, start));
}

/** How many braces are open in front of a token. */
function braceDepth(tokens: Tokens, index: number): number {
  return tokens.slice(0, index).reduce((depth, { kind }) => (
    depth + Number(OPEN_BRACES.has(kind)) - Number(kind === SyntaxKind.CloseBraceToken)
  ), 0);
}

interface Assignment {
  /** The name of the property that gets the value, and null when the variable itself gets it. */
  property: string | null;
  index: number;
  value: Tokens;
}

/** The index of the `=` behind `name`, `name.property` or `name["property"]`. */
function equalsIndex(tokens: Tokens, index: number): number | undefined {
  return [index + 1, index + 3, index + 4].find((position) => EQUALS.has(kindAt(tokens, position)) && isTarget(tokens.slice(index + 1, position)));
}

/** What `name = value`, `name.property = value` and `name["property"] = value` assign. */
function assignmentsTo(tokens: Tokens, name: string): Assignment[] {
  const isVariable = (index: number): boolean => tokens[index]!.text === name && !NAME_PREFIXES.has(kindAt(tokens, index - 1));
  return tokens.flatMap((_, index) => {
    const equals = isVariable(index) ? equalsIndex(tokens, index) : undefined;
    if (equals === undefined) return [];
    const property = equals === index + 1 ? null : textOf(tokens[index + 2]!);
    return [{ property, index, value: valueBehind(tokens, equals) }];
  });
}

/** Whether tokens behind a name are nothing, `.property` or `["property"]`. */
function isTarget(tokens: Tokens): boolean {
  if (tokens.length === 2) return kindAt(tokens, 0) === SyntaxKind.DotToken;
  return tokens.length === 0 || (kindAt(tokens, 0) === SyntaxKind.OpenBracketToken && literalOf(tokens[1]) !== null);
}

/** Whether a statement without braces belongs to the `if`, `else` or loop in front of it. */
function isGuarded(tokens: Tokens, index: number): boolean {
  const before = index - 1;
  return GUARDS.has(kindAt(tokens, kindAt(tokens, before) === SyntaxKind.CloseParenToken ? openerOf(tokens, before) - 1 : before));
}

/** Whether an assignment runs whenever the declaration of its variable does. */
function isCertainAssignment(tokens: Tokens, name: string, { index }: Assignment): boolean {
  const declaration = tokens.findIndex(({ text }, position) => text === name && VARIABLE_KEYWORDS.has(kindAt(tokens, position - 1)));
  const isStatement = STATEMENT_SEPARATORS.has(kindAt(tokens, index - 1)) || (startsStatement(tokens, index) && !isGuarded(tokens, index));
  return isStatement && braceDepth(tokens, declaration) === braceDepth(tokens, index);
}

/** The expressions that can be the value of a variable. None when the file does not declare it. */
function valuesOf({ tokens, lookup }: ConfigModule, name: string): Tokens[] {
  const declared = lookup(name);
  const assigned = assignmentsTo(tokens, name)
    .filter(({ property, value }) => property === null && !value.some(({ text }) => text === name))
    .map(({ value }) => value);
  return declared ? [declared, ...assigned] : assigned;
}

function constantOf(expression: Tokens): ConfigSetting | null {
  const [token] = expression;
  const isConstant = expression.length === 1 && CONSTANTS.has(token!.text) && literalOf(token) === null;
  return isConstant ? { kind: "constant", value: CONSTANTS.get(token!.text) } : null;
}

/** The strings of a list, whose elements can be variables or other lists. Null when an element has another value. */
function readStrings(module: ConfigModule, list: Tokens, depth: number): string[] | null {
  const elements = commaParts(argumentTokens(list, 0)).map((element) => (
    kindAt(element, 0) === SyntaxKind.DotDotDotToken
      ? { expected: "strings", setting: readValue(module, element.slice(1), depth) }
      : { expected: "string", setting: readValue(module, element, depth) }
  ));
  const values = elements.map(({ expected, setting }) => (setting.kind === expected && "value" in setting ? setting.value : null));
  return values.includes(null) ? null : values.flat() as string[];
}

function readList(module: ConfigModule, list: Tokens, depth: number): ConfigSetting {
  const value = isEnclosed(list) ? readStrings(module, list, depth) : null;
  return value ? { kind: "strings", value } : UNREAD;
}

function readVariable(module: ConfigModule, name: string, depth: number): ConfigSetting {
  const [first = UNREAD, ...others] = valuesOf(module, name).map((value) => readValue(module, value, depth));
  return others.every((other) => isSameSetting(first, other)) ? first : UNREAD;
}

/** The setting that one token states: a string or a constant. Null for a variable. */
function literalSetting(expression: Tokens): ConfigSetting | null {
  const literal = literalOf(expression[0]);
  return literal ? { kind: "string", value: literal.value } : constantOf(expression);
}

function readToken(module: ConfigModule, expression: Tokens, depth: number): ConfigSetting {
  if (expression.length !== 1) return UNREAD;
  return literalSetting(expression) ?? readVariable(module, expression[0]!.text, depth);
}

/** Reads the value of the setting itself. */
function readValue(module: ConfigModule, source: Tokens, depth: number): ConfigSetting {
  const expression = depth < MAX_DEPTH ? plainExpression(source) : [];
  const isList = kindAt(expression, 0) === SyntaxKind.OpenBracketToken;
  return isList ? readList(module, expression, depth + 1) : readToken(module, expression, depth + 1);
}

function readProperty(module: ConfigModule, member: Tokens, depth: number): Reading {
  const value = textOf(member[0]!) === module.name ? valueOfMember(member) : null;
  return value ? { setting: readValue(module, value, depth), hasUnreadPart: false } : NOTHING;
}

function readMember(module: ConfigModule, member: Tokens, depth: number): Reading {
  if (kindAt(member, 0) === SyntaxKind.DotDotDotToken) return readConfig(module, member.slice(1), depth);
  return isDynamicMember(member) ? ELSEWHERE : readProperty(module, member, depth);
}

/** Reads the config that a variable holds, with the properties that it gets later. */
function readConfigVariable(module: ConfigModule, name: string, depth: number): Reading {
  const values = valuesOf(module, name);
  const assigned = assignmentsTo(module.tokens, name)
    .filter(({ property }) => property === module.name)
    .map((assignment): Reading => ({
      setting: isCertainAssignment(module.tokens, name, assignment) ? readValue(module, assignment.value, depth) : UNREAD,
      hasUnreadPart: false,
    }));
  return [oneOf(values.map((value) => readConfig(module, value, depth))), ...assigned].reduce(followedBy);
}

/** Reads the config out of the arguments of a function that gives it back, such as `defineConfig` or a plugin. */
function readArguments(module: ConfigModule, parts: readonly Tokens[], depth: number): Reading {
  const readings = parts.map((part) => readConfig(module, part, depth));
  const stated = readings.filter(({ setting }) => setting.kind !== "absent");
  return stated.length > 0 ? oneOf(stated) : readings[0] ?? ELSEWHERE;
}

/** The expressions of which one gives the value: the results of a condition or of a function. Null for other expressions. */
function possibleResults({ tokens }: ConfigModule, expression: Tokens): Tokens[] | null {
  const called = namedFunction(tokens, expression) ?? expression;
  if (startsFunction(called)) return returnedExpressions(called);
  return conditionResults(expression) ?? operatorResults(expression);
}

/** Reads an expression without alternatives. */
function readSingleConfig(module: ConfigModule, expression: Tokens, depth: number): Reading {
  const object = objectAtStart(expression);
  if (object) return commaParts(argumentTokens(object, 0)).map((member) => readMember(module, withPlainKey(member), depth)).reduce(followedBy, NOTHING);
  if (expression.length === 1) return readConfigVariable(module, expression[0]!.text, depth);
  const parts = lastArguments(expression);
  return parts ? readArguments(module, parts, depth) : ELSEWHERE;
}

const hasNoSettings = (expression: Tokens): boolean => expression.length === 0 || constantOf(expression) !== null;

/** Reads what an expression that gives a config, or a part of one, says about the setting. */
function readConfig(module: ConfigModule, source: Tokens, startDepth: number): Reading {
  const depth = startDepth + 1;
  if (depth >= MAX_DEPTH) return ELSEWHERE;
  const expression = plainExpression(source.slice(Number(kindAt(source, 0) === SyntaxKind.AwaitKeyword)));
  if (hasNoSettings(expression)) return NOTHING;
  const results = possibleResults(module, expression);
  return results ? oneOf(results.map((result) => readConfig(module, result, depth))) : readSingleConfig(module, expression, depth);
}

/** The tokens in front of the config that a module exports. */
const CONFIG_EXPORTS = [["export", "default"], ["export", "="], ["module", ".", "exports", "="]];

/** The index of the last token in front of the config that the module exports. */
function exportIndex(tokens: Tokens): number {
  return tokens.findIndex((_, index) => CONFIG_EXPORTS.some((words) => (
    words.every((word, position) => tokens[index + 1 - words.length + position]?.text === word)
  )));
}

/** The expression that the module exports as its config. Null when the file does not show it. */
function exportedConfig(tokens: Tokens): Tokens | null {
  const index = exportIndex(tokens);
  if (index >= 0) return startsFunction(tokens.slice(index + 1)) ? argumentTokens(tokens, index) : valueBehind(tokens, index);
  const listed = tokens.findIndex(({ text }, position) => text === "default" && kindAt(tokens, position - 1) === SyntaxKind.AsKeyword);
  return listed < 0 ? null : tokens.slice(listed - 2, listed - 1);
}

/** What a file without a readable structure says: a setting that it names has an unknown value. */
function settingsByName(tokens: Tokens): ConfigSettings {
  return {
    settingOf: (name) => (tokens.some((token) => textOf(token) === name) ? UNREAD : ABSENT),
    hasUnreadPart: tokens.length > 0,
  };
}

/** Reads the settings that the tokens of a config module state, without running it. */
export function readConfigSettings(source: string): ConfigSettings {
  const tokens = scanTypeScriptSyntaxTokens(source);
  const config = exportedConfig(tokens);
  if (!config || !hasMatchingBrackets(tokens)) return settingsByName(tokens);
  const lookup = valueLookup(tokens);
  const read = (name: string): Reading => readConfig({ tokens, lookup, name }, config, 0);
  return { settingOf: (name) => read(name).setting, hasUnreadPart: read("").hasUnreadPart };
}
