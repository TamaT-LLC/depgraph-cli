import { SyntaxKind } from "typescript/unstable/ast";
import {
  AND,
  argumentTokens,
  commaParts,
  CONDITIONS,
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
  propertyIndexes,
  resolvedValue,
  startsFunction,
  startsStatement,
  textOf,
  tokensWithoutImports,
  valueEnd,
  valueLookup,
  valueOfMember,
  withPlainKey,
  type ValueLookup,
} from "./config-expressions";
import { GUARDS, openerOf, opensFunction, scopesOf, valueBehind, type Scopes } from "./config-scopes";
import { scanTypeScriptSyntaxTokens, type TypeScriptSyntaxToken } from "./imports";
import { DECLARATION_KEYWORDS, declarationIndexOf, enclosingIndexes, importClauses, kindAt, literalOf, type Kinds, type Tokens } from "./tanstack-route-source";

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
  scopes: Scopes;
  updatesOf: (name: string) => readonly Update[];
  /** The setting to read. */
  name: string;
  /** What the variables around the expression hold so far, because their values can name them. */
  resolving: ReadonlyMap<string, SettingReading>;
  search: {
    /** Objects that name each other can double the work at every step, so the whole search has a limit. */
    readsLeft: number;
    /** The members of the config that are other settings. */
    otherMembers: Tokens[];
  };
}

const ABSENT: ConfigSetting = { kind: "absent" };
const UNREAD: ConfigSetting = { kind: "unread" };
const NOTHING: SettingReading = { setting: ABSENT, canBeSetElsewhere: false };
const ELSEWHERE: SettingReading = { setting: ABSENT, canBeSetElsewhere: true };

/** What is left of a reading when something that is not read can override it. */
const overriddenElsewhere = ({ setting }: SettingReading): SettingReading => ({ setting: setting.kind === "absent" ? ABSENT : UNREAD, canBeSetElsewhere: true });

const MAX_READS = 2_000;
/** `module.exports` as one name. Assignments fill it like a variable. */
const MODULE_EXPORTS = "module.exports";
/** The tokens before a name that an assignment does not change, as in `const name = value` and a parameter with a default. */
const BINDING_PREFIXES: Kinds = new Set([...DECLARATION_KEYWORDS, SyntaxKind.OpenParenToken, SyntaxKind.OpenBracketToken, SyntaxKind.CommaToken]);
/** The tokens before the brace of an object or a pattern. A block has other ones. */
const OBJECT_PREFIXES: Kinds = new Set([...DECLARATION_KEYWORDS, SyntaxKind.OpenParenToken, SyntaxKind.OpenBracketToken, SyntaxKind.CommaToken, SyntaxKind.ColonToken, SyntaxKind.EqualsToken]);
const ASSIGNMENTS: Kinds = new Set([SyntaxKind.EqualsToken, SyntaxKind.BarBarEqualsToken, SyntaxKind.AmpersandAmpersandEqualsToken, SyntaxKind.QuestionQuestionEqualsToken, SyntaxKind.PlusEqualsToken]);
/** The tokens after a name of which only a part is used. */
const CONTINUATIONS: Kinds = new Set([...MEMBER_ACCESS, SyntaxKind.OpenBracketToken]);
/** The tokens in front of the bracket of a member. */
const MEMBER_OWNERS: Kinds = new Set([SyntaxKind.Identifier, SyntaxKind.CloseParenToken, SyntaxKind.CloseBracketToken, SyntaxKind.ExclamationToken, SyntaxKind.QuestionDotToken]);
const NAMES: Kinds = new Set([SyntaxKind.Identifier, SyntaxKind.RequireKeyword]);
const CONDITION_PARTS: Kinds = new Set([SyntaxKind.QuestionToken, SyntaxKind.ColonToken]);
const FALLBACKS: Kinds = new Set([SyntaxKind.BarBarToken, SyntaxKind.QuestionQuestionToken]);
const STATEMENT_SEPARATORS: Kinds = new Set([undefined, SyntaxKind.SemicolonToken, SyntaxKind.CloseBraceToken, SyntaxKind.OpenBraceToken]);
const MUTATORS: ReadonlySet<string | undefined> = new Set(["push", "unshift", "splice", "pop", "shift", "fill", "copyWithin"]);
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

/** The values of `first || other`. An empty object only stands in for a missing one. */
function fallbackResults(first: Tokens, other: Tokens): Tokens[] {
  const isEmptyObject = other.map(({ text }) => text).join("") === "{}";
  return isEmptyObject ? [first] : [first, other];
}

/** The values that `a || b` can have. That of `test && a` can also be one without settings. */
function operatorResults(expression: Tokens): Tokens[] | null {
  const [fallback] = outerIndexes(expression, FALLBACKS);
  if (fallback !== undefined) return fallbackResults(expression.slice(0, fallback), expression.slice(fallback + 1));
  const last = outerIndexes(expression, AND).at(-1);
  return last === undefined ? null : [[], expression.slice(last + 1)];
}

/** The body of a function without those of the functions in it. */
function withoutInnerFunctions(body: Tokens): Tokens {
  const openers = body.flatMap(({ kind }, index) => (index > 0 && kind === SyntaxKind.OpenBraceToken ? [index] : []));
  const inner = openers.filter((index) => opensFunction(body, index)).map((index) => [index, index + argumentTokens(body, index).length + 1] as const);
  return body.filter((_, index) => !inner.some(([start, end]) => start <= index && index <= end));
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

/** A statement that changes a variable after its declaration. */
interface Update {
  index: number;
  /** The name of the property that gets the value, and null when the variable itself gets it. */
  property: string | null;
  values: Tokens[];
  /** Whether the earlier value stays below the new one, as in `Object.assign(name, value)`. */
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

/** Whether `name = value` binds a new name: a parameter, or a part of a pattern such as `{ name = value }`. */
function bindsName(tokens: Tokens, index: number): boolean {
  const before = kindAt(tokens, index - 1);
  return BINDING_PREFIXES.has(before) || (before === SyntaxKind.OpenBraceToken && OBJECT_PREFIXES.has(kindAt(tokens, index - 2)));
}

/** The index of the operator of an assignment to the variable at an index. Undefined for another use of a name. */
function assignmentOperator(tokens: Tokens, index: number): number | undefined {
  const operator = MEMBER_ACCESS.has(kindAt(tokens, index - 1)) ? undefined : operatorIndex(tokens, index);
  return operator === index + 1 && bindsName(tokens, index) ? undefined : operator;
}

/** `name = value`, `name.property = value` and `name["property"] = value`. */
function assignmentAt(tokens: Tokens, index: number, name: string): Update[] {
  const operator = tokens[index]!.text === name ? assignmentOperator(tokens, index) : undefined;
  if (operator === undefined) return [];
  return [{
    index,
    property: operator === index + 1 ? null : textOf(tokens[index + 2]!),
    values: [valueBehind(tokens, operator)],
    isMerge: false,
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

/** Whether a token comes after the declaration of a variable, in the same block. */
function isBesideDeclaration(tokens: Tokens, declaration: number, index: number): boolean {
  return declaration <= index && enclosingIndexes(tokens, declaration)[0] === enclosingIndexes(tokens, index)[0];
}

/** Whether an update runs whenever the declaration of its variable does, and before the variable is used. */
const isCertainUpdate = ({ tokens, scopes }: ConfigModule, use: TypeScriptSyntaxToken, { index }: Update): boolean => (
  isStatement(tokens, index) && tokens[index]!.start <= use.start && isBesideDeclaration(tokens, scopes.declarationOf(use) ?? 0, index)
);

/** Whether nothing is exported yet. A module always exports something, so that is never the config. */
const isFirstExport = ({ text }: TypeScriptSyntaxToken, earlier: SettingReading, { property }: Update): boolean => (
  text === MODULE_EXPORTS && property === null && earlier === NOTHING
);

const replaces = (module: ConfigModule, use: TypeScriptSyntaxToken, earlier: SettingReading, update: Update): boolean => (
  isFirstExport(use, earlier, update) || isCertainUpdate(module, use, update)
);

/** What a variable holds after an update. */
function afterUpdate(module: ConfigModule, use: TypeScriptSyntaxToken, earlier: SettingReading, update: Update, later: SettingReading): SettingReading {
  const result = update.isMerge || update.property !== null ? followedBy(earlier, later) : later;
  return replaces(module, use, earlier, update) ? result : oneOf([earlier, result]);
}

/** What a variable holds before its first update. An import and a parameter are not known. */
function initialReading({ scopes }: ConfigModule, use: TypeScriptSyntaxToken, read: (value: Tokens) => SettingReading, empty: SettingReading): SettingReading | null {
  const declared = scopes.valueOf(use);
  if (declared) return read(declared);
  return use.text === MODULE_EXPORTS || scopes.declarationOf(use) !== null ? empty : null;
}

interface VariableReader {
  /** What `let name;` holds. */
  empty: SettingReading;
  isRelevant: (update: Update) => boolean;
  read: (module: ConfigModule, update: Pick<Update, "values" | "property" | "isPlain">) => SettingReading;
}

/** Tells a variable from another one of the same name. */
const variableKey = ({ scopes }: ConfigModule, use: TypeScriptSyntaxToken): string => `${use.text}:${scopes.declarationOf(use)}`;

/** Follows a variable from its declaration through its updates. Null for a variable that the file does not declare. */
function readVariable(module: ConfigModule, use: TypeScriptSyntaxToken, { empty, isRelevant, read }: VariableReader): SettingReading | null {
  const holding = (reading: SettingReading): ConfigModule => ({ ...module, resolving: new Map([...module.resolving, [variableKey(module, use), reading]]) });
  const initial = initialReading(module, use, (value) => read(holding(NOTHING), { values: [value], property: null, isPlain: true }), empty);
  return initial && module.updatesOf(use.text)
    .filter(isRelevant)
    .reduce((earlier, update) => afterUpdate(module, use, earlier, update, read(holding(earlier), update)), initial);
}

/** Whether the search goes on. Each call counts as one step of it. */
function hasWorkLeft({ search }: ConfigModule, depth: number): boolean {
  search.readsLeft -= 1;
  return search.readsLeft >= 0 && depth < MAX_DEPTH;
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

const NAME_ENDS: Kinds = new Set([SyntaxKind.ExclamationToken, SyntaxKind.CloseParenToken, SyntaxKind.CloseBracketToken]);

/** The index behind the `!` and the brackets that can follow a name. */
function indexAfterName(tokens: Tokens, index: number): number {
  const length = tokens.slice(index + 1).findIndex(({ kind }) => !NAME_ENDS.has(kind));
  return index + 1 + Math.max(0, length);
}

const changesProperty = (tokens: Tokens, access: number): boolean => MUTATORS.has(tokens[access + 1]?.text) || ASSIGNMENTS.has(kindAt(tokens, access + 2));

const changesElement = (tokens: Tokens, opener: number): boolean => ASSIGNMENTS.has(kindAt(tokens, opener + 2 + argumentTokens(tokens, opener).length));

/** Whether the member behind a name is a method such as `push`, or gets a value, as in `name[0] = value`. */
function changesMember(tokens: Tokens, index: number): boolean {
  const member = indexAfterName(tokens, index);
  if (MEMBER_ACCESS.has(kindAt(tokens, member))) return changesProperty(tokens, member);
  return kindAt(tokens, member) === SyntaxKind.OpenBracketToken && changesElement(tokens, member);
}

/** Whether a bracket opens a pattern that gets a value. That of `name[key] = value` takes a member instead. */
function opensAssignedPattern(tokens: Tokens, opener: number): boolean {
  const isMember = kindAt(tokens, opener) === SyntaxKind.OpenBracketToken && MEMBER_OWNERS.has(kindAt(tokens, opener - 1));
  return !isMember && kindAt(tokens, opener) !== SyntaxKind.OpenParenToken && kindAt(tokens, opener + 2 + argumentTokens(tokens, opener).length) === SyntaxKind.EqualsToken;
}

/** Whether the pattern around a name gets a value, as in `({ name } = value)`. */
const isInAssignedPattern = (tokens: Tokens, index: number): boolean => enclosingIndexes(tokens, index).some((opener) => opensAssignedPattern(tokens, opener));

/** Whether the file changes the value or the list that a name holds in a way that `updatesOf` does not read. */
function isMutated(tokens: Tokens, name: string): boolean {
  return tokens.some((token, index) => textOf(token) === name && (changesMember(tokens, index) || isInAssignedPattern(tokens, index)));
}

function readVariableValue(module: ConfigModule, use: TypeScriptSyntaxToken, depth: number): ConfigSetting {
  if (module.resolving.has(variableKey(module, use)) || isMutated(module.tokens, use.text)) return UNREAD;
  const reading = readVariable(module, use, {
    empty: certain({ kind: "constant", value: undefined }),
    isRelevant: ({ property }) => property === null,
    read: (inner, { values, isPlain }) => certain(isPlain ? readValue(inner, values.at(-1) ?? [], depth) : UNREAD),
  });
  return reading ? reading.setting : UNREAD;
}

function readToken(module: ConfigModule, expression: Tokens, depth: number): ConfigSetting {
  if (expression.length !== 1) return UNREAD;
  return literalSetting(expression) ?? readVariableValue(module, expression[0]!, depth);
}

/** Reads the value of the setting itself. */
function readValue(module: ConfigModule, source: Tokens, depth: number): ConfigSetting {
  const expression = hasWorkLeft(module, depth) ? plainExpression(source) : [];
  const isList = kindAt(expression, 0) === SyntaxKind.OpenBracketToken;
  return isList ? readList(module, expression, depth + 1) : readToken(module, expression, depth + 1);
}

function readProperty(module: ConfigModule, member: Tokens, depth: number): SettingReading {
  if (textOf(member[0]!) !== module.name) {
    module.search.otherMembers.push(member);
    return NOTHING;
  }
  const value = valueOfMember(member);
  return value ? certain(readValue(module, value, depth)) : certain(UNREAD);
}

function readMember(module: ConfigModule, member: Tokens, depth: number): SettingReading {
  if (kindAt(member, 0) === SyntaxKind.DotDotDotToken) return readConfig(module, member.slice(1), depth);
  return isDynamicMember(member) ? ELSEWHERE : readProperty(module, member, depth);
}

/** Reads parts of which a later one overrides the earlier ones, as `Object.assign` does. */
function readMerged(module: ConfigModule, parts: readonly Tokens[], depth: number): SettingReading {
  return parts.map((part) => readConfig(module, part, depth)).reduce(followedBy, NOTHING);
}

/** Whether the file changes a config variable in a way that only running it shows: `name[key] = value`, `delete name.key` or `[name] = value`. */
function isChangedUnseen(tokens: Tokens, name: string): boolean {
  const isDynamic = (index: number): boolean => (
    kindAt(tokens, index + 1) === SyntaxKind.OpenBracketToken && !literalOf(tokens[index + 2]) && changesElement(tokens, index + 1)
  );
  return tokens.some(({ text }, index) => text === name && (
    isDynamic(index) || kindAt(tokens, index - 1) === SyntaxKind.DeleteKeyword || isInAssignedPattern(tokens, index)
  ));
}

/** Reads the config that a variable holds, with the properties that it gets later. */
function readConfigVariable(module: ConfigModule, use: TypeScriptSyntaxToken, depth: number): SettingReading {
  const held = module.resolving.get(variableKey(module, use));
  if (held) return held;
  const reading = readVariable(module, use, {
    empty: NOTHING,
    isRelevant: ({ property }) => property === null || property === module.name,
    read: (inner, { values, property, isPlain }) => {
      if (!isPlain) return { setting: UNREAD, canBeSetElsewhere: property === null };
      return property === null
        ? readMerged(inner, values, depth)
        : certain(readValue(inner, values[0]!, depth));
    },
  });
  if (!reading) return ELSEWHERE;
  return isChangedUnseen(module.tokens, use.text) ? overriddenElsewhere(reading) : reading;
}

/** The value of a name that the file declares with `function` or a keyword such as `const`. */
function namedValue({ tokens, scopes }: ConfigModule, name: Tokens): Tokens {
  return namedFunction(tokens, name) ?? scopes.valueOf(name[0]!) ?? [];
}

/** The function that an expression is or names. Null for anything else. */
function localFunction(module: ConfigModule, expression: Tokens): Tokens | null {
  const called = plainExpression(expression.length === 1 ? namedValue(module, expression) : expression);
  return startsFunction(called) ? called : null;
}

/** Whether an expression is a function with parameters. */
const takesValues = (called: Tokens | null): boolean => called !== null && !called.slice(0, 4).map(({ text }) => text).join("").includes("()");

/** Whether an argument is a callback such as that of `reduce`. A function that gives the config states the setting, or is alone. */
function isCallback(module: ConfigModule, part: Tokens, { setting }: SettingReading, { length }: readonly Tokens[]): boolean {
  return setting.kind === "absent" && length > 1 && takesValues(localFunction(module, part));
}

/** Whether an argument is no list of plugins, and no constant. */
function canBeConfig({ scopes }: ConfigModule, part: Tokens): boolean {
  const expression = plainExpression(part);
  const value = plainExpression((expression.length === 1 ? scopes.valueOf(expression[0]!) : null) ?? expression);
  return kindAt(value, 0) !== SyntaxKind.OpenBracketToken && !hasNoSettings(value);
}

/** Reads the config out of the arguments of a function that gives it back, such as `defineConfig` or a plugin. */
function readArguments(module: ConfigModule, parts: readonly Tokens[], depth: number): SettingReading {
  const readings = parts
    .filter((part) => canBeConfig(module, part))
    .map((part) => ({ part, reading: readConfig(module, part, depth) }))
    .filter(({ part, reading }) => !isCallback(module, part, reading, parts))
    .map(({ reading }) => reading);
  const stated = readings.filter(({ setting }) => setting.kind !== "absent");
  // The options of a plugin can have a setting of the same name.
  const agreed = stated[0] === readings[0] ? oneOf(stated).setting : UNREAD;
  return { ...oneOf(readings), setting: stated.length > 0 ? agreed : ABSENT };
}

/** The parts of a result that can bring in settings: the spread members of an object, or all of another expression. */
function sourcesOf(result: Tokens): Tokens[] {
  const object = objectAtStart(plainExpression(result));
  if (!object) return isObjectAssign(result, 3) ? [] : [result];
  return commaParts(argumentTokens(object, 0)).filter((member) => kindAt(member, 0) === SyntaxKind.DotDotDotToken || isDynamicMember(withPlainKey(member)));
}

/** The results of a function, and of the functions that it gives, as in `(options) => (config) => config`. */
function finalResults(called: Tokens, depth: number): Tokens[] {
  return returnedExpressions(called).flatMap((result) => {
    const inner = plainExpression(result);
    return startsFunction(inner) && depth < MAX_DEPTH ? finalResults(inner, depth + 1) : [result];
  });
}

type Passing = "nothing" | "argument" | "more";

/** What a name brings in that stands for a value, and not for a function that is called. */
function passedByValue({ scopes }: ConfigModule, token: TypeScriptSyntaxToken, next: SyntaxKind | undefined): Passing {
  return scopes.isParameter(token) && !CONTINUATIONS.has(next) ? "argument" : "more";
}

/** What a name in the result of a function brings in: an argument as a whole, or something that is not in the arguments. */
function passedBy(module: ConfigModule, source: Tokens, index: number): Passing {
  const token = source[index]!;
  const next = kindAt(source, index + 1);
  if (next !== SyntaxKind.OpenParenToken) return passedByValue(module, token, next);
  // A plugin of another file gives back the config that it gets, as one that is called directly.
  return module.scopes.isImported(token.text) ? "nothing" : "more";
}

/** The indexes of the names that are no member of another one. */
const independentNames = (source: Tokens): number[] => source.flatMap(({ kind }, index) => (NAMES.has(kind) && !MEMBER_ACCESS.has(kindAt(source, index - 1)) ? [index] : []));

/** What the config that a function makes takes from its arguments and from outside of them. */
function passedThrough(module: ConfigModule, called: Tokens): ReadonlySet<Passing> {
  const merged = called.flatMap((_, index) => (isObjectAssign(called, index) ? [argumentTokens(called, index)] : []));
  const sources = [...finalResults(called, 0).flatMap(sourcesOf), ...merged];
  return new Set(sources.flatMap((source) => independentNames(source).map((index) => passedBy(module, source, index))));
}

/** Reads the config that a function of the file makes. Its arguments count only when a result has one of them. */
function readLocalCall(module: ConfigModule, called: Tokens, parts: readonly Tokens[], depth: number): SettingReading {
  if (parts.length === 0) return readConfig(module, called, depth);
  const passed = passedThrough(module, called);
  return passed.has("argument") ? readPassedArguments(module, called, parts, depth, passed.has("more")) : readConfig(module, called, depth);
}

/** Whether the setting can be in an argument that the function does not give back. */
const isAmbiguous = ({ length }: readonly Tokens[], { setting }: SettingReading): boolean => length > 1 && setting.kind !== "absent";

/** Reads the config that a function gives back with changes. It can state the setting too. */
function readPassedArguments(module: ConfigModule, called: Tokens, parts: readonly Tokens[], depth: number, hasMore: boolean): SettingReading {
  const reading = readArguments(module, parts, depth);
  if (called.some((token) => textOf(token) === module.name)) return { ...reading, setting: UNREAD };
  return hasMore || isAmbiguous(parts, reading) ? overriddenElsewhere(reading) : reading;
}

/** Reads the config that a plugin of another file gives. In `withPlugins([], config)(phase)`, only the first call gets it. */
function readPluginCall(module: ConfigModule, callee: Tokens, parts: readonly Tokens[], depth: number): SettingReading {
  const reading = readArguments(module, parts, depth);
  const opener = lastCall(callee);
  const isElsewhere = reading.setting.kind === "absent" && reading.canBeSetElsewhere;
  return opener !== null && isElsewhere
    ? { ...readPluginCall(module, callee.slice(0, opener), commaParts(argumentTokens(callee, opener)), depth), canBeSetElsewhere: true }
    : reading;
}

/** Reads the config that the call at the end of an expression gives. */
function readCall(module: ConfigModule, expression: Tokens, opener: number, depth: number): SettingReading {
  const parts = commaParts(argumentTokens(expression, opener));
  if (isObjectAssign(expression, opener)) return readMerged(module, parts, depth);
  // In `withOptions(options)(config)`, the name of the function is in front of the first call.
  const firstOpener = expression.findIndex(({ kind }) => kind === SyntaxKind.OpenParenToken);
  const called = localFunction(module, expression.slice(0, firstOpener > 0 ? firstOpener : opener));
  return called ? readLocalCall(module, called, parts, depth) : readPluginCall(module, expression.slice(0, opener), parts, depth);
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
  if (expression.length === 1) return readConfigVariable(module, expression[0]!, depth);
  const opener = lastCall(expression);
  return opener === null ? ELSEWHERE : readCall(module, expression, opener, depth);
}

const COMPARISONS: Kinds = new Set([SyntaxKind.EqualsEqualsToken, SyntaxKind.EqualsEqualsEqualsToken, SyntaxKind.ExclamationEqualsToken, SyntaxKind.ExclamationEqualsEqualsToken]);

const SCALAR_STARTS: Kinds = new Set([SyntaxKind.ExclamationToken, SyntaxKind.NumericLiteral]);

const hasOuter = (expression: Tokens, kinds: Kinds): boolean => outerIndexes(expression, kinds).length > 0;

const givesScalar = (expression: Tokens): boolean => SCALAR_STARTS.has(kindAt(expression, 0)) || hasOuter(expression, COMPARISONS);

/** Whether an expression is a string or a constant, or has an operator that gives a number or a boolean. */
function isScalar(expression: Tokens): boolean {
  const isLiteral = expression.length === 1 && literalSetting(expression) !== null;
  return isLiteral || (!hasOuter(expression, CONDITIONS) && givesScalar(expression));
}

const hasNoSettings = (expression: Tokens): boolean => expression.length === 0 || isScalar(expression);

/** Reads what an expression that gives a config, or a part of one, says about the setting. */
function readConfig(module: ConfigModule, source: Tokens, startDepth: number): SettingReading {
  const depth = startDepth + 1;
  if (!hasWorkLeft(module, depth)) return { setting: UNREAD, canBeSetElsewhere: true };
  const expression = plainExpression(source.slice(Number(kindAt(source, 0) === SyntaxKind.AwaitKeyword)));
  if (hasNoSettings(expression)) return NOTHING;
  const results = possibleResults(module, expression);
  return results ? oneOf(results.map((result) => readConfig(module, result, depth))) : readSingleConfig(module, expression, depth);
}

/** The names of the exports. Next.js unwraps the `default` of a compiled ES module. */
const EXPORTS = ["module.exports.default=", "exports.default=", "module.exports", "exports."];

/** How many tokens from an index on name the exports. */
function exportsLength(tokens: Tokens, index: number): number {
  const textFrom = (length: number): string => tokens.slice(index, index + length).map(({ text }) => text).join("");
  const length = MEMBER_ACCESS.has(kindAt(tokens, index - 1)) ? 0 : [6, 4, 3, 2].find((count) => EXPORTS.includes(textFrom(count))) ?? 0;
  // All but `module.exports` have the token behind the name.
  return length === 3 ? length : Math.max(0, length - 1);
}

/** The tokens with one in place of each name of the exports. */
function withModuleExports(tokens: Tokens): Tokens {
  const result: TypeScriptSyntaxToken[] = [];
  for (let index = 0; index < tokens.length; index += Math.max(1, exportsLength(tokens, index))) {
    result.push(exportsLength(tokens, index) > 0 ? { ...tokens[index]!, kind: SyntaxKind.Identifier, text: MODULE_EXPORTS } : tokens[index]!);
  }
  return result;
}

/** The tokens in front of the config that an ES module exports. */
const CONFIG_EXPORTS: readonly string[] = ["export default", "export ="];

/** The expression that the module exports as its config. Empty when the file does not show it. */
function exportedConfig(tokens: Tokens): Tokens {
  const index = tokens.findIndex(({ text }, position) => CONFIG_EXPORTS.includes(`${tokens[position - 1]?.text} ${text}`));
  if (index >= 0) return startsFunction(tokens.slice(index + 1)) ? argumentTokens(tokens, index) : valueBehind(tokens, index);
  const listed = tokens.findIndex(({ text }, position) => text === "default" && kindAt(tokens, position - 1) === SyntaxKind.AsKeyword);
  return listed < 0 ? tokens.filter(({ text }) => text === MODULE_EXPORTS).slice(-1) : tokens.slice(listed - 2, listed - 1);
}

/** What a file without a readable structure says: a setting that it names has an unknown value. */
function readByName(tokens: Tokens): ConfigReader {
  return (name) => ({
    setting: tokens.some((token) => textOf(token) === name) ? UNREAD : ABSENT,
    canBeSetElsewhere: tokens.length > 0,
  });
}

/** The tokens that state a setting as a property of any object, or assign one. */
function statementsOf(tokens: Tokens, name: string): TypeScriptSyntaxToken[] {
  const others = tokensWithoutImports(tokens);
  const assigned = others.filter(({ text }, index) => text === name && ASSIGNMENTS.has(kindAt(others, index + 1)) && MEMBER_ACCESS.has(kindAt(others, index - 1)));
  return [...propertyIndexes(others, name).map((index) => others[index]!), ...assigned];
}

const isInside = ({ start }: TypeScriptSyntaxToken, member: Tokens): boolean => member[0]!.start <= start && start < member.at(-1)!.end;

/** Whether the file states or changes the setting where the search does not look, such as in an object that a plugin merges. */
function isOverlooked({ tokens, name, search }: ConfigModule, { setting }: SettingReading): boolean {
  if (setting.kind !== "absent") return isMutated(tokens, name);
  return statementsOf(tokens, name).some((token) => !search.otherMembers.some((member) => isInside(token, member)));
}

/** Reads the settings that the tokens of a config module state, without running it. */
export function configReader(source: string): ConfigReader {
  const tokens = withModuleExports(scanTypeScriptSyntaxTokens(source));
  const config = exportedConfig(tokens);
  if (config.length === 0 || !hasMatchingBrackets(tokens)) return readByName(tokens);
  const shared = { tokens, scopes: scopesOf(tokens), updatesOf: updateLookup(tokens), resolving: new Map<string, SettingReading>() };
  return (name) => {
    const module = { ...shared, name, search: { readsLeft: MAX_READS, otherMembers: [] } };
    const reading = readConfig(module, config, 0);
    return isOverlooked(module, reading) ? { ...reading, setting: UNREAD } : reading;
  };
}
