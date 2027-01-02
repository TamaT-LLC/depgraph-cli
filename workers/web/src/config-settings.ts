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
import { DECLARATION_KEYWORDS, declarationIndexOf, enclosingIndexes, kindAt, literalOf, type Kinds, type Tokens } from "./tanstack-route-source";

/** What a config module says about one setting. */
export type ConfigSetting =
  | { kind: "absent" }
  /** The config sets it, or can set it, but only running the config gives the value. */
  | { kind: "unread" }
  | { kind: "string"; value: string }
  | { kind: "strings"; value: readonly string[] }
  /** A value such as `false`, which a tool takes as its default or as a switch. */
  | { kind: "constant"; value: boolean | null | undefined };

/** What an expression says about one setting. */
export interface SettingReading {
  setting: ConfigSetting;
  /** Whether a part of the config that is not in the file, such as an imported object, can set it too. */
  canBeSetElsewhere: boolean;
}

/** Reads one setting of the config by its name. */
export type ConfigReader = (name: string) => SettingReading;

interface ConfigModule {
  tokens: Tokens;
  lookup: ValueLookup;
  updatesOf: (name: string) => readonly Update[];
  /** The setting to read. */
  name: string;
  /** The variables around the expression, which can name themselves. */
  resolving: ReadonlySet<string>;
  /** Objects that name each other can double the work at every step, so the whole search has a limit. */
  work: { left: number };
}

const ABSENT: ConfigSetting = { kind: "absent" };
const UNREAD: ConfigSetting = { kind: "unread" };
const NOTHING: SettingReading = { setting: ABSENT, canBeSetElsewhere: false };
const ELSEWHERE: SettingReading = { setting: ABSENT, canBeSetElsewhere: true };

const MAX_READS = 2_000;
/** `module.exports` as one name. Assignments fill it like a variable. */
const MODULE_EXPORTS = "module.exports";
/** The tokens before a name that is no variable of its own, as in `config.name` and `const name`, and before the one of a parameter. */
const NAME_PREFIXES: Kinds = new Set([...MEMBER_ACCESS, ...DECLARATION_KEYWORDS, SyntaxKind.OpenParenToken, SyntaxKind.OpenBracketToken, SyntaxKind.CommaToken]);
/** The tokens before the brace of an object or a pattern. A block has other ones. */
const OBJECT_PREFIXES: Kinds = new Set([...DECLARATION_KEYWORDS, SyntaxKind.OpenParenToken, SyntaxKind.OpenBracketToken, SyntaxKind.CommaToken, SyntaxKind.ColonToken, SyntaxKind.EqualsToken]);
const ASSIGNMENTS: Kinds = new Set([SyntaxKind.EqualsToken, SyntaxKind.BarBarEqualsToken, SyntaxKind.AmpersandAmpersandEqualsToken, SyntaxKind.QuestionQuestionEqualsToken, SyntaxKind.PlusEqualsToken]);
const CONDITION_PARTS: Kinds = new Set([SyntaxKind.QuestionToken, SyntaxKind.ColonToken]);
const FALLBACKS: Kinds = new Set([SyntaxKind.BarBarToken, SyntaxKind.QuestionQuestionToken]);
/** The words in front of parentheses whose statement runs only sometimes. */
const GUARDS: Kinds = new Set([SyntaxKind.IfKeyword, SyntaxKind.ElseKeyword, SyntaxKind.ForKeyword, SyntaxKind.WhileKeyword]);
/** The words in front of parentheses and a block that is no function. */
const BLOCK_WORDS: Kinds = new Set([...GUARDS, SyntaxKind.SwitchKeyword, SyntaxKind.CatchKeyword, SyntaxKind.WithKeyword]);
const STATEMENT_SEPARATORS: Kinds = new Set([undefined, SyntaxKind.SemicolonToken, SyntaxKind.CloseBraceToken, SyntaxKind.OpenBraceToken]);
/** The tokens that no return type has, apart from objects, which are not read. */
const NO_TYPE: Kinds = new Set([...STATEMENT_SEPARATORS, SyntaxKind.EqualsToken, SyntaxKind.CommaToken]);
const CONSTANTS: ReadonlyMap<string, boolean | null | undefined> = new Map([["true", true], ["false", false], ["null", null], ["undefined", undefined]]);

const isSameSetting = (left: ConfigSetting, right: ConfigSetting): boolean => JSON.stringify(left) === JSON.stringify(right);

const certain = (setting: ConfigSetting): SettingReading => ({ setting, canBeSetElsewhere: false });

/** What a later part of an object leaves of an earlier one. */
function followedBy(earlier: SettingReading, later: SettingReading): SettingReading {
  if (later.setting.kind !== "absent") return later;
  return { setting: earlier.setting, canBeSetElsewhere: earlier.canBeSetElsewhere || later.canBeSetElsewhere };
}

/** What is known when one of some expressions gives the config, and only running it tells which one. */
function oneOf(readings: readonly SettingReading[]): SettingReading {
  const [first = ELSEWHERE, ...others] = readings;
  return {
    setting: others.every(({ setting }) => isSameSetting(first.setting, setting)) ? first.setting : UNREAD,
    canBeSetElsewhere: [first, ...others].some(({ canBeSetElsewhere }) => canBeSetElsewhere),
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

/** The index of the bracket that one at an index closes. */
const openerOf = (tokens: Tokens, closer: number): number => enclosingIndexes(tokens, closer)[0] ?? -1;

const isReturnType = (type: Tokens): boolean => type.length > 0 && !type.some(({ kind }) => NO_TYPE.has(kind));

/** The index of the parenthesis behind the parameters of the function whose body can start at a brace. */
function parametersEnd(tokens: Tokens, brace: number): number | null {
  if (kindAt(tokens, brace - 1) === SyntaxKind.CloseParenToken) return brace - 1;
  // A return type is between the two.
  const end = tokens.slice(0, brace).findLastIndex(({ kind }, index) => kind === SyntaxKind.CloseParenToken && kindAt(tokens, index + 1) === SyntaxKind.ColonToken);
  return end < 0 || !isReturnType(tokens.slice(end + 2, brace)) ? null : end;
}

/** Whether a brace opens the body of a function or a method. */
function opensFunction(tokens: Tokens, brace: number): boolean {
  if (kindAt(tokens, brace - 1) === SyntaxKind.EqualsGreaterThanToken) return true;
  const end = parametersEnd(tokens, brace);
  return end !== null && !BLOCK_WORDS.has(kindAt(tokens, openerOf(tokens, end) - 1));
}

/** The body of a function without those of the functions in it. */
function withoutInnerFunctions(body: Tokens): Tokens {
  const openers = body.flatMap(({ kind }, index) => (index > 0 && kind === SyntaxKind.OpenBraceToken ? [index] : []));
  const inner = openers.filter((index) => opensFunction(body, index)).map((index) => [index, index + argumentTokens(body, index).length + 1] as const);
  return body.filter((_, index) => !inner.some(([start, end]) => start <= index && index <= end));
}

/** The value behind a token such as `=` or `return`. */
function valueBehind(tokens: Tokens, index: number): Tokens {
  const rest = argumentTokens(tokens, index);
  return rest.slice(0, valueEnd(rest));
}

/** The expressions that a function can return. */
function returnedExpressions(expression: Tokens): Tokens[] {
  const rest = functionBody(expression);
  if (kindAt(rest, 0) !== SyntaxKind.OpenBraceToken) return [rest.slice(0, valueEnd(rest))];
  const body = rest.slice(0, argumentTokens(rest, 0).length + 2);
  return withoutInnerFunctions(body)
    .filter(({ kind }) => kind === SyntaxKind.ReturnKeyword)
    // The whole body has the functions in the returned expression too.
    .map((keyword) => valueBehind(body, body.indexOf(keyword)));
}

/** The index of the parenthesis of the last call in `plugin(options)(config)`. Null when the expression is no call. */
function lastCall(expression: Tokens): number | null {
  const end = expression.length - 1;
  const opener = kindAt(expression, end) === SyntaxKind.CloseParenToken ? openerOf(expression, end) : 0;
  return opener > 0 ? opener : null;
}

/** How many braces are open in front of a token. */
function braceDepth(tokens: Tokens, index: number): number {
  return tokens.slice(0, index).reduce((depth, { kind }) => (
    depth + Number(kind === SyntaxKind.OpenBraceToken) - Number(kind === SyntaxKind.CloseBraceToken)
  ), 0);
}

/** A statement that changes a variable after its declaration. */
interface Update {
  index: number;
  /** The name of the property that gets the value, and null when the variable itself gets it. */
  property: string | null;
  values: Tokens[];
  /** Whether the earlier value stays below the new one: in `Object.assign(name, value)` and `name = { ...name }`. */
  isMerge: boolean;
  /** Whether the operator is `=`. The value of another one depends on the earlier value. */
  isPlain: boolean;
}

/** Whether tokens behind a name are nothing, `.property` or `["property"]`. */
function isTarget(tokens: Tokens): boolean {
  if (tokens.length === 2) return kindAt(tokens, 0) === SyntaxKind.DotToken;
  return tokens.length === 0 || (kindAt(tokens, 0) === SyntaxKind.OpenBracketToken && literalOf(tokens[1]) !== null);
}

/** The index of the operator behind `name`, `name.property` or `name["property"]`. */
function operatorIndex(tokens: Tokens, index: number): number | undefined {
  return [index + 1, index + 3, index + 4].find((position) => ASSIGNMENTS.has(kindAt(tokens, position)) && isTarget(tokens.slice(index + 1, position)));
}

/** Whether a name stands for the variable. A default in `{ name = value }` and a parameter give other ones. */
function isVariableAt(tokens: Tokens, index: number, name: string): boolean {
  const before = kindAt(tokens, index - 1);
  if (tokens[index]!.text !== name || NAME_PREFIXES.has(before)) return false;
  return before !== SyntaxKind.OpenBraceToken || !OBJECT_PREFIXES.has(kindAt(tokens, index - 2));
}

/** `name = value`, `name.property = value` and `name["property"] = value`. */
function assignmentAt(tokens: Tokens, index: number, name: string): Update[] {
  const operator = isVariableAt(tokens, index, name) ? operatorIndex(tokens, index) : undefined;
  if (operator === undefined) return [];
  const value = valueBehind(tokens, operator);
  return [{
    index,
    property: operator === index + 1 ? null : textOf(tokens[index + 2]!),
    values: [value],
    isMerge: value.some(({ text }) => text === name),
    isPlain: kindAt(tokens, operator) === SyntaxKind.EqualsToken,
  }];
}

const isObjectAssign = (tokens: Tokens, opener: number): boolean => tokens.slice(Math.max(0, opener - 3), opener).map(({ text }) => text).join("") === "Object.assign";

/** `Object.assign(name, value)`. */
function mergeAt(tokens: Tokens, index: number, name: string): Update[] {
  if (tokens[index]!.text !== name || !isObjectAssign(tokens, index - 1)) return [];
  const values = commaParts(argumentTokens(tokens, index - 1)).slice(1);
  return [{ index: index - 4, property: null, values, isMerge: true, isPlain: true }];
}

/** Finds the updates of the variables of a file, and searches the file only once for each name. */
function updateLookup(tokens: Tokens): ConfigModule["updatesOf"] {
  const known = new Map<string, readonly Update[]>();
  return (name) => {
    const updates = known.get(name) ?? tokens.flatMap((_, index) => [...assignmentAt(tokens, index, name), ...mergeAt(tokens, index, name)]);
    known.set(name, updates);
    return updates;
  };
}

/** Whether a statement without braces belongs to the `if`, `else` or loop in front of it. */
function isGuarded(tokens: Tokens, index: number): boolean {
  const before = index - 1;
  return GUARDS.has(kindAt(tokens, kindAt(tokens, before) === SyntaxKind.CloseParenToken ? openerOf(tokens, before) - 1 : before));
}

const isStatement = (tokens: Tokens, index: number): boolean => (
  STATEMENT_SEPARATORS.has(kindAt(tokens, index - 1)) || (startsStatement(tokens, index) && !isGuarded(tokens, index))
);

/** Whether an update runs whenever the declaration of its variable does. */
function isCertainUpdate(tokens: Tokens, name: string, { index }: Update): boolean {
  return isStatement(tokens, index) && braceDepth(tokens, declarationIndexOf(tokens, name) ?? 0) === braceDepth(tokens, index);
}

/** What a variable holds after an update. */
function afterUpdate({ tokens }: ConfigModule, name: string, earlier: SettingReading, update: Update, later: SettingReading): SettingReading {
  const result = update.isMerge || update.property !== null ? followedBy(earlier, later) : later;
  return isCertainUpdate(tokens, name, update) ? result : oneOf([earlier, result]);
}

/** What a variable holds before its first update. An import and a parameter are not known. */
function initialReading(module: ConfigModule, name: string, read: (value: Tokens) => SettingReading, empty: SettingReading): SettingReading | null {
  const declared = module.lookup(name);
  if (declared) return read(declared);
  return name === MODULE_EXPORTS || declarationIndexOf(module.tokens, name) !== null ? empty : null;
}

interface VariableReader {
  /** What `let name;` holds. */
  empty: SettingReading;
  isRelevant: (update: Update) => boolean;
  read: (module: ConfigModule, update: Pick<Update, "values" | "property" | "isPlain">) => SettingReading;
}

/** Follows a variable from its declaration through its updates. Null for a variable that the file does not declare. */
function readVariable(outer: ConfigModule, name: string, { empty, isRelevant, read }: VariableReader): SettingReading | null {
  const module = { ...outer, resolving: new Set([...outer.resolving, name]) };
  const initial = initialReading(module, name, (value) => read(module, { values: [value], property: null, isPlain: true }), empty);
  return initial && module.updatesOf(name)
    .filter(isRelevant)
    .reduce((earlier, update) => afterUpdate(module, name, earlier, update, read(module, update)), initial);
}

/** Whether the search goes on. Each call counts as one step of it. */
function hasWorkLeft({ work }: ConfigModule, depth: number): boolean {
  work.left -= 1;
  return work.left >= 0 && depth < MAX_DEPTH;
}

function constantOf(expression: Tokens): ConfigSetting | null {
  const [token] = expression;
  const isConstant = expression.length === 1 && CONSTANTS.has(token!.text);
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

/** The setting that one token states: a string or a constant. Null for a variable. */
function literalSetting(expression: Tokens): ConfigSetting | null {
  const literal = literalOf(expression[0]);
  return literal ? { kind: "string", value: literal.value } : constantOf(expression);
}

function readVariableValue(module: ConfigModule, name: string, depth: number): ConfigSetting {
  if (module.resolving.has(name)) return UNREAD;
  const reading = readVariable(module, name, {
    empty: certain({ kind: "constant", value: undefined }),
    isRelevant: ({ property }) => property === null,
    read: (inner, { values, isPlain }) => certain(isPlain ? readValue(inner, values.at(-1) ?? [], depth) : UNREAD),
  });
  return reading?.setting ?? UNREAD;
}

function readToken(module: ConfigModule, expression: Tokens, depth: number): ConfigSetting {
  if (expression.length !== 1) return UNREAD;
  return literalSetting(expression) ?? readVariableValue(module, expression[0]!.text, depth);
}

/** Reads the value of the setting itself. */
function readValue(module: ConfigModule, source: Tokens, depth: number): ConfigSetting {
  const expression = hasWorkLeft(module, depth) ? plainExpression(source) : [];
  const isList = kindAt(expression, 0) === SyntaxKind.OpenBracketToken;
  return isList ? readList(module, expression, depth + 1) : readToken(module, expression, depth + 1);
}

function readProperty(module: ConfigModule, member: Tokens, depth: number): SettingReading {
  const value = textOf(member[0]!) === module.name ? valueOfMember(member) : null;
  return value ? certain(readValue(module, value, depth)) : NOTHING;
}

function readMember(module: ConfigModule, member: Tokens, depth: number): SettingReading {
  if (kindAt(member, 0) === SyntaxKind.DotDotDotToken) return readConfig(module, member.slice(1), depth);
  return isDynamicMember(member) ? ELSEWHERE : readProperty(module, member, depth);
}

/** Reads parts of which a later one overrides the earlier ones, as `Object.assign` does. */
function readMerged(module: ConfigModule, parts: readonly Tokens[], depth: number): SettingReading {
  return parts.map((part) => readConfig(module, part, depth)).reduce(followedBy, NOTHING);
}

/** Reads the config that a variable holds, with the properties that it gets later. */
function readConfigVariable(module: ConfigModule, name: string, depth: number): SettingReading {
  // An object that names itself adds nothing.
  if (module.resolving.has(name)) return NOTHING;
  const reading = readVariable(module, name, {
    empty: NOTHING,
    isRelevant: ({ property }) => property === null || property === module.name,
    read: (inner, { values, property, isPlain }) => {
      if (!isPlain) return certain(property === null ? ABSENT : UNREAD);
      return property === null
        ? readMerged(inner, values, depth)
        : certain(readValue(inner, values[0]!, depth));
    },
  });
  return reading ?? ELSEWHERE;
}

/** The value of a name that the file declares with `function` or a keyword such as `const`. */
function namedValue({ tokens, lookup }: ConfigModule, name: Tokens): Tokens {
  return namedFunction(tokens, name) ?? lookup(name[0]!.text) ?? [];
}

/** The function that an expression is or names. Null for anything else. */
function localFunction(module: ConfigModule, expression: Tokens): Tokens | null {
  const called = plainExpression(expression.length === 1 ? namedValue(module, expression) : expression);
  return startsFunction(called) ? called : null;
}

/** Whether an argument can be the config: no list of plugins, and no function beside another argument. */
function canBeConfig(module: ConfigModule, part: Tokens, { length }: readonly Tokens[]): boolean {
  const isList = kindAt(plainExpression(part), 0) === SyntaxKind.OpenBracketToken;
  return !isList && (length === 1 || localFunction(module, part) === null);
}

/** Reads the config out of the arguments of a function that gives it back, such as `defineConfig` or a plugin. */
function readArguments(module: ConfigModule, parts: readonly Tokens[], depth: number): SettingReading {
  const readings = parts.filter((part) => canBeConfig(module, part, parts)).map((part) => readConfig(module, part, depth));
  const stated = readings.filter(({ setting }) => setting.kind !== "absent");
  return { ...oneOf(readings), setting: stated.length > 0 ? oneOf(stated).setting : ABSENT };
}

/** Reads the config that a function of the file makes out of its arguments. It can state the setting too. */
function readLocalCall(module: ConfigModule, called: Tokens, parts: readonly Tokens[], depth: number): SettingReading {
  if (parts.length === 0) return readConfig(module, called, depth);
  const reading = readArguments(module, parts, depth);
  return called.some((token) => textOf(token) === module.name) ? { ...reading, setting: UNREAD } : reading;
}

/** Reads the config that the call at the end of an expression gives. */
function readCall(module: ConfigModule, expression: Tokens, opener: number, depth: number): SettingReading {
  const parts = commaParts(argumentTokens(expression, opener));
  if (isObjectAssign(expression, opener)) return readMerged(module, parts, depth);
  const called = localFunction(module, expression.slice(0, opener));
  return called ? readLocalCall(module, called, parts, depth) : readArguments(module, parts, depth);
}

/** The expressions of which one gives the value: the results of a condition or of a function. Null for other expressions. */
function possibleResults(module: ConfigModule, expression: Tokens): Tokens[] | null {
  const called = localFunction(module, expression);
  return called ? returnedExpressions(called) : conditionResults(expression) ?? operatorResults(expression);
}

/** Reads an expression without alternatives. */
function readSingleConfig(module: ConfigModule, expression: Tokens, depth: number): SettingReading {
  const object = objectAtStart(expression);
  if (object) return commaParts(argumentTokens(object, 0)).map((member) => readMember(module, withPlainKey(member), depth)).reduce(followedBy, NOTHING);
  if (expression.length === 1) return readConfigVariable(module, expression[0]!.text, depth);
  const opener = lastCall(expression);
  return opener === null ? ELSEWHERE : readCall(module, expression, opener, depth);
}

const hasNoSettings = (expression: Tokens): boolean => expression.length === 0 || constantOf(expression) !== null;

/** Reads what an expression that gives a config, or a part of one, says about the setting. */
function readConfig(module: ConfigModule, source: Tokens, startDepth: number): SettingReading {
  const depth = startDepth + 1;
  if (!hasWorkLeft(module, depth)) return { setting: UNREAD, canBeSetElsewhere: true };
  const expression = plainExpression(source.slice(Number(kindAt(source, 0) === SyntaxKind.AwaitKeyword)));
  if (hasNoSettings(expression)) return NOTHING;
  const results = possibleResults(module, expression);
  return results ? oneOf(results.map((result) => readConfig(module, result, depth))) : readSingleConfig(module, expression, depth);
}

/** How many tokens from an index on are `module.exports`, or an `exports` that gets a property. */
function exportsLength(tokens: Tokens, index: number): number {
  if (tokens.slice(index, index + 3).map(({ text }) => text).join("") === MODULE_EXPORTS) return 3;
  const isShort = tokens[index]!.text === "exports" && kindAt(tokens, index + 1) === SyntaxKind.DotToken;
  return Number(isShort && kindAt(tokens, index - 1) !== SyntaxKind.DotToken);
}

/** The tokens with one in place of each name of the exports. */
function withModuleExports(tokens: Tokens): Tokens {
  const lengths = tokens.map((_, index) => exportsLength(tokens, index));
  return tokens.flatMap((token, index) => {
    if (lengths[index - 1] === 3 || lengths[index - 2] === 3) return [];
    return lengths[index]! > 0 ? [{ ...token, kind: SyntaxKind.Identifier, text: MODULE_EXPORTS }] : [token];
  });
}

/** The tokens in front of the config that an ES module exports. */
const CONFIG_EXPORTS: readonly string[] = ["export default", "export ="];

/** The expression that the module exports as its config. Empty when the file does not show it. */
function exportedConfig(tokens: Tokens): Tokens {
  const index = tokens.findIndex(({ text }, position) => CONFIG_EXPORTS.includes(`${tokens[position - 1]?.text} ${text}`));
  if (index >= 0) return startsFunction(tokens.slice(index + 1)) ? argumentTokens(tokens, index) : valueBehind(tokens, index);
  const listed = tokens.findIndex(({ text }, position) => text === "default" && kindAt(tokens, position - 1) === SyntaxKind.AsKeyword);
  return listed < 0 ? tokens.filter(({ text }) => text === MODULE_EXPORTS).slice(0, 1) : tokens.slice(listed - 2, listed - 1);
}

/** What a file without a readable structure says: a setting that it names has an unknown value. */
function readByName(tokens: Tokens): ConfigReader {
  return (name) => ({
    setting: tokens.some((token) => textOf(token) === name) ? UNREAD : ABSENT,
    canBeSetElsewhere: tokens.length > 0,
  });
}

/** Reads the settings that the tokens of a config module state, without running it. */
export function configReader(source: string): ConfigReader {
  const tokens = withModuleExports(scanTypeScriptSyntaxTokens(source));
  const config = exportedConfig(tokens);
  if (config.length === 0 || !hasMatchingBrackets(tokens)) return readByName(tokens);
  const module = { tokens, lookup: valueLookup(tokens), updatesOf: updateLookup(tokens), resolving: new Set<string>() };
  return (name) => readConfig({ ...module, name, work: { left: MAX_READS } }, config, 0);
}
