import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens, type TypeScriptSyntaxToken } from "./imports";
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

const MEMBER_ACCESS: Kinds = new Set([SyntaxKind.DotToken, SyntaxKind.QuestionDotToken]);
/** The tokens that take a part of the object before them, or choose another value. */
const OBJECT_CONTINUATIONS: Kinds = new Set([
  SyntaxKind.OpenBracketToken, SyntaxKind.DotToken, SyntaxKind.QuestionDotToken, SyntaxKind.QuestionToken,
  SyntaxKind.BarBarToken, SyntaxKind.AmpersandAmpersandToken, SyntaxKind.QuestionQuestionToken,
]);
/** The tokens that end a statement, also one without a semicolon. */
const STATEMENT_ENDS: Kinds = new Set([
  SyntaxKind.SemicolonToken, SyntaxKind.EqualsToken, SyntaxKind.ConstKeyword, SyntaxKind.LetKeyword,
  SyntaxKind.VarKeyword, SyntaxKind.FunctionKeyword, SyntaxKind.ExportKeyword,
]);
const VALUE_LASTS: Kinds = new Set([
  SyntaxKind.Identifier, SyntaxKind.StringLiteral, SyntaxKind.NumericLiteral, SyntaxKind.BigIntLiteral, SyntaxKind.NoSubstitutionTemplateLiteral, SyntaxKind.TemplateTail,
  SyntaxKind.RegularExpressionLiteral, SyntaxKind.PlusPlusToken, SyntaxKind.MinusMinusToken,
]);
/** The tokens that type arguments have only inside of brackets, if at all. */
const COMPARISON_ENDS: Kinds = new Set([
  SyntaxKind.AmpersandAmpersandToken, SyntaxKind.BarBarToken, SyntaxKind.QuestionQuestionToken, SyntaxKind.QuestionToken, SyntaxKind.ColonToken,
  SyntaxKind.SemicolonToken, SyntaxKind.EqualsToken, SyntaxKind.PlusToken, SyntaxKind.DotDotDotToken,
]);
/** The tokens before the braces of a type. */
const TYPE_STARTS: Kinds = new Set([
  SyntaxKind.ColonToken, SyntaxKind.LessThanToken, SyntaxKind.CommaToken, SyntaxKind.BarToken, SyntaxKind.AmpersandToken,
]);
const ALTERNATIVES: Kinds = new Set([SyntaxKind.BarBarToken, SyntaxKind.QuestionQuestionToken, SyntaxKind.QuestionToken]);
const CONDITIONS: Kinds = new Set([...ALTERNATIVES, SyntaxKind.AmpersandAmpersandToken]);
const QUESTION: Kinds = new Set([SyntaxKind.QuestionToken]);
const AND: Kinds = new Set([SyntaxKind.AmpersandAmpersandToken]);
/** The keywords with an operand behind them. Any other one can end a value or a type, as `true` and `string` do. */
const PREFIX_WORDS: Kinds = new Set([
  SyntaxKind.NewKeyword, SyntaxKind.TypeOfKeyword, SyntaxKind.AwaitKeyword, SyntaxKind.VoidKeyword, SyntaxKind.DeleteKeyword, SyntaxKind.YieldKeyword,
  SyntaxKind.AsyncKeyword, SyntaxKind.FunctionKeyword, SyntaxKind.ClassKeyword, SyntaxKind.KeyOfKeyword, SyntaxKind.ReadonlyKeyword, SyntaxKind.UniqueKeyword,
  SyntaxKind.InferKeyword, SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword, SyntaxKind.InKeyword, SyntaxKind.InstanceOfKeyword, SyntaxKind.IsKeyword, SyntaxKind.ExtendsKeyword,
]);
/** The keywords that no expression has. */
const STATEMENT_WORDS: Kinds = new Set([
  SyntaxKind.ReturnKeyword, SyntaxKind.IfKeyword, SyntaxKind.ForKeyword, SyntaxKind.WhileKeyword, SyntaxKind.DoKeyword, SyntaxKind.SwitchKeyword,
  SyntaxKind.TryKeyword, SyntaxKind.ThrowKeyword,
]);
const WORD_OPERATORS: Kinds = new Set([
  SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword, SyntaxKind.InKeyword, SyntaxKind.InstanceOfKeyword, SyntaxKind.IsKeyword, SyntaxKind.ExtendsKeyword,
]);
/** The tokens after the `>` of a type inside of a larger one. */
const TYPE_CONTINUATIONS: Kinds = new Set([
  SyntaxKind.GreaterThanToken, SyntaxKind.AmpersandToken, SyntaxKind.BarToken, SyntaxKind.CommaToken, SyntaxKind.OpenBracketToken,
]);
/** The tokens after the parameters of an arrow function. */
const PARAMETER_ENDS: Kinds = new Set([SyntaxKind.EqualsGreaterThanToken, SyntaxKind.ColonToken]);
const KEYWORD_PREFIXES: Kinds = new Set([SyntaxKind.AsKeyword, SyntaxKind.AsyncKeyword]);
const ARROW: Kinds = new Set([SyntaxKind.EqualsGreaterThanToken]);
const CASTS: Kinds = new Set([SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword]);
/** Parentheses and objects that nest, or objects that name each other, deeper than this are not read. */
const MAX_DEPTH = 64;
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
/** The options of Start itself. It takes any other setting from the nested objects. */
const START_OPTIONS: ReadonlySet<string> = new Set(["srcDirectory", "tsr"]);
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

/** The indexes of the tokens, of some kinds or of any, that have no brackets around them. */
function outerIndexes(tokens: Tokens, kinds: Kinds | null): number[] {
  let depth = 0;
  return tokens.flatMap(({ kind }, index) => {
    depth += Number(OPENERS.has(kind)) - Number(CLOSERS.has(kind));
    return depth === 0 && (kinds?.has(kind) ?? true) ? [index] : [];
  });
}

/** The first and the last index of each `<...>` around type arguments. A comparison is none. */
function typeArguments(tokens: Tokens): Array<[number, number]> {
  let openers: Array<{ index: number; depth: number }> = [];
  let depth = 0;
  return tokens.flatMap(({ kind }, index) => {
    depth += Number(OPENERS.has(kind)) - Number(CLOSERS.has(kind));
    // A type has no operators, and its arguments end before the brackets around them.
    openers = openers.filter((opener) => opener.depth < depth || (opener.depth === depth && !COMPARISON_ENDS.has(kind)));
    if (kind === SyntaxKind.LessThanToken) openers.push({ index, depth });
    if (kind !== SyntaxKind.GreaterThanToken) return [];
    return openers.splice(-1).filter((opener) => opener.depth === depth).map((opener) => [opener.index, index]);
  });
}

/** The indexes of the commas that no brackets and no type arguments have around them. */
function outerCommas(tokens: Tokens): number[] {
  const types = typeArguments(tokens);
  return outerIndexes(tokens, COMMA).filter((comma) => !types.some(([start, end]) => start < comma && comma < end));
}

/** The parts between the commas of an argument list or of the inside of an object. */
function commaParts(tokens: Tokens): Tokens[] {
  const commas = outerCommas(tokens);
  return [-1, ...commas].map((comma, position) => tokens.slice(comma + 1, commas[position])).filter(({ length }) => length > 0);
}

/** Whether the brackets that open an expression also end it. */
const isEnclosed = (expression: Tokens): boolean => argumentTokens(expression, 0).length + 2 === expression.length;

/** The index behind `<Options>` in front of an expression. */
function indexAfterAssertion(expression: Tokens): number {
  if (kindAt(expression, 0) !== SyntaxKind.LessThanToken) return 0;
  return expression.findIndex(({ kind }, index) => kind === SyntaxKind.GreaterThanToken && !TYPE_CONTINUATIONS.has(kindAt(expression, index + 1))) + 1;
}

/** An expression without the casts around it and the `!` behind it. */
function withoutCasts(expression: Tokens): Tokens {
  // A cast in a condition belongs only to a part of the expression.
  const cast = outerIndexes(expression, CONDITIONS).length > 0 ? undefined : outerIndexes(expression, CASTS)[0];
  const uncast = expression.slice(indexAfterAssertion(expression), cast);
  return kindAt(uncast, uncast.length - 1) === SyntaxKind.ExclamationToken ? uncast.slice(0, -1) : uncast;
}

/** Whether an expression is all inside of parentheses. */
const isInParentheses = (expression: Tokens): boolean => kindAt(expression, 0) === SyntaxKind.OpenParenToken && isEnclosed(expression);

/** An expression without its casts and the parentheses around it. */
function plainExpression(expression: Tokens): Tokens {
  let plain = withoutCasts(expression);
  for (let depth = 0; depth < MAX_DEPTH && isInParentheses(plain); depth += 1) plain = withoutCasts(plain.slice(1, -1));
  return plain;
}

/** Whether an expression starts with `function` or `async function`. */
const isDeclaredFunction = (expression: Tokens): boolean => (
  kindAt(expression, kindAt(expression, 0) === SyntaxKind.AsyncKeyword ? 1 : 0) === SyntaxKind.FunctionKeyword
);

/** Whether an expression is a function, and not the result of calling one. */
function startsFunction(expression: Tokens): boolean {
  if (kindAt(expression, 1) === SyntaxKind.EqualsGreaterThanToken) return true;
  if (isDeclaredFunction(expression)) return kindAt(expression, wholeFunction(expression).length) !== SyntaxKind.OpenParenToken;
  if (kindAt(expression, 0) !== SyntaxKind.OpenParenToken) return kindAt(expression, 0) === SyntaxKind.AsyncKeyword;
  return PARAMETER_ENDS.has(kindAt(expression, argumentTokens(expression, 0).length + 2));
}

/** The index of the body of a `function`. Braces can also be in the type behind its parameters. */
function bodyIndex(expression: Tokens): number {
  const parameters = expression.findIndex(({ kind }) => kind === SyntaxKind.OpenParenToken);
  const start = parameters + 2 + argumentTokens(expression, parameters).length;
  return expression.findIndex(({ kind }, index) => index >= start && kind === SyntaxKind.OpenBraceToken && !TYPE_STARTS.has(kindAt(expression, index - 1)));
}

/** The tokens of the `function` at the start of some tokens. */
function wholeFunction(tokens: Tokens): Tokens {
  const body = bodyIndex(tokens);
  return tokens.slice(0, body + 2 + argumentTokens(tokens, body).length);
}

/** The function that an expression names, when the file declares it with `function`. Null when more than one has the name, or an import. */
function namedFunction(tokens: Tokens, expression: Tokens): Tokens | null {
  const [name] = expression.length === 1 ? expression : [];
  const functions = tokens.flatMap(({ text }, index) => (text === name?.text && kindAt(tokens, index - 1) === SyntaxKind.FunctionKeyword ? [index - 1] : []));
  const isImported = importClauses(tokens).some(({ start, end }) => tokens.slice(start, end).some(({ text }) => text === name?.text));
  return functions.length === 1 && !isImported ? wholeFunction(tokens.slice(functions[0])) : null;
}

/** What a function body gives when it is only `{ return value }`, and else the body itself. */
function returnedValue(body: Tokens): Tokens {
  const isReturn = kindAt(body, 0) === SyntaxKind.OpenBraceToken && kindAt(body, 1) === SyntaxKind.ReturnKeyword;
  return isReturn ? argumentTokens(body, 1).filter(({ kind }, index, { length }) => kind !== SyntaxKind.SemicolonToken || index < length - 1) : body;
}

/** The body of a function expression. */
function functionBody(expression: Tokens): Tokens {
  return isDeclaredFunction(expression) ? wholeFunction(expression).slice(bodyIndex(expression)) : expression.slice((outerIndexes(expression, ARROW)[0] ?? 0) + 1);
}

/** The result of `() => options`, which the plugin of Router takes in place of `options`. Another argument is the options. */
function functionResult(argument: Tokens): Tokens {
  if (!startsFunction(argument)) return argument;
  const body = functionBody(argument);
  const result = returnedValue(body);
  // Other braces are a body with more statements.
  return result === body && kindAt(body, 0) === SyntaxKind.OpenBraceToken ? argument : result;
}

const isKeyword = (kind: SyntaxKind): boolean => kind >= SyntaxKind.FirstKeyword && kind <= SyntaxKind.LastKeyword;

/** Whether a token is a name, a literal, a bracket or a word that can end a value. */
const canEndValue = (kind: SyntaxKind): boolean => VALUE_LASTS.has(kind) || CLOSERS.has(kind) || (isKeyword(kind) && !PREFIX_WORDS.has(kind));

/** Whether the token at an index can end a value or the type of a cast behind it. */
function endsValueAt(tokens: Tokens, index: number): boolean {
  const kind = kindAt(tokens, index);
  if (kind === SyntaxKind.GreaterThanToken) return typeArguments(tokens.slice(0, index + 1)).some(([, end]) => end === index);
  return kind !== undefined && canEndValue(kind);
}

/** Whether the tokens before an index can be a value. A `!` can be behind it. */
function endsValue(tokens: Tokens, index: number): boolean {
  return endsValueAt(tokens, kindAt(tokens, index - 1) === SyntaxKind.ExclamationToken ? index - 2 : index - 1);
}

/** Whether a token is a name or a keyword that is no operator. */
const isWord = (kind: SyntaxKind): boolean => kind === SyntaxKind.Identifier || (isKeyword(kind) && !WORD_OPERATORS.has(kind));

/** Whether a token starts a statement without a semicolon before it: no operator is between it and the value. */
function startsStatement(tokens: Tokens, index: number): boolean {
  const { kind } = tokens[index]!;
  if (STATEMENT_WORDS.has(kind)) return !MEMBER_ACCESS.has(kindAt(tokens, index - 1));
  return isWord(kind) && endsValue(tokens, index);
}

/** The index behind the value at the start of some tokens. */
function valueEnd(tokens: Tokens): number | undefined {
  // The value itself can start with `function`, and a type in front of it can have commas.
  const start = indexAfterAssertion(tokens);
  // The scanner gives `>=` as two tokens.
  // The keywords in `as const` and `async function` start no statement.
  const isInside = (index: number): boolean => KEYWORD_PREFIXES.has(kindAt(tokens, index - 1));
  const isComparison = (index: number): boolean => kindAt(tokens, index) === SyntaxKind.EqualsToken && tokens[index - 1]?.end === tokens[index]!.start && kindAt(tokens, index - 1) === SyntaxKind.GreaterThanToken;
  const ends = [...outerIndexes(tokens, STATEMENT_ENDS).filter((index) => !isComparison(index) && !isInside(index)), ...outerCommas(tokens)];
  const statements = outerIndexes(tokens, null).filter((index) => startsStatement(tokens, index));
  return [...ends, ...statements].filter((index) => index > start).sort((left, right) => left - right)[0];
}

/** The tokens behind the `=` of a declaration, from those behind its name. None when the declaration has no value. */
function tokensAfterEquals(declaration: Tokens): Tokens {
  // Only a type can be before the `=`, and that can have commas.
  const [end = 0] = kindAt(declaration, 0) === SyntaxKind.ColonToken ? outerIndexes(declaration, STATEMENT_ENDS) : [];
  return kindAt(declaration, end) === SyntaxKind.EqualsToken ? argumentTokens(declaration, end) : [];
}

/** The tokens of the value in `const name = value`. */
function declaredValue(tokens: Tokens, name: string): Tokens | null {
  const declaration = declarationIndexOf(tokens, name);
  if (declaration === null) return null;
  const value = tokensAfterEquals(tokens.slice(declaration + 1));
  return value.length === 0 ? null : value.slice(0, valueEnd(value));
}

type ValueLookup = (name: string) => Tokens | null;

/** Finds the values of the variables that a file declares, and searches the file only once for each name. */
function valueLookup(tokens: Tokens): ValueLookup {
  const values = new Map<string, Tokens | null>();
  return (name) => {
    const value = values.get(name) ?? (values.has(name) ? null : declaredValue(tokens, name));
    values.set(name, value);
    return value;
  };
}

/** The value of an expression that is a variable of the file, or else the expression itself. */
function resolvedValue(lookup: ValueLookup, source: Tokens): Tokens {
  let expression = plainExpression(source);
  // A variable can name another one, and also itself.
  for (let depth = 0; depth < MAX_DEPTH && expression.length === 1; depth += 1) {
    const value = lookup(expression[0]!.text);
    if (!value) break;
    expression = plainExpression(value);
  }
  return expression;
}

/** The object at the start of a value. Null when there is none, or only a part of it is used. */
function objectAtStart(value: Tokens): Tokens | null {
  if (kindAt(value, 0) !== SyntaxKind.OpenBraceToken) return null;
  const object = value.slice(0, argumentTokens(value, 0).length + 2);
  return OBJECT_CONTINUATIONS.has(kindAt(value, object.length)) ? null : object;
}

/** A member with `"name"` in place of `["name"]`. */
function withPlainKey(member: Tokens): Tokens {
  const isComputed = kindAt(member, 0) === SyntaxKind.OpenBracketToken && kindAt(member, 2) === SyntaxKind.CloseBracketToken;
  return isComputed && literalOf(member[1]) ? [member[1]!, ...member.slice(3)] : member;
}

/** Whether only running the config tells what a member adds: `[key]: value` or `get name() {}`. */
const isDynamicMember = (member: Tokens): boolean => (
  kindAt(member, 0) === SyntaxKind.OpenBracketToken || (kindAt(member, 0) === SyntaxKind.GetKeyword && kindAt(member, 2) === SyntaxKind.OpenParenToken)
);

/** The value of `{ name: value }`, and the name itself in `{ name }`. Null for other members, such as a method. */
function valueOfMember(member: Tokens): Tokens | null {
  if (kindAt(member, 1) === SyntaxKind.ColonToken) return member.slice(2);
  return member.length === 1 ? member : null;
}

const textOf = (token: TypeScriptSyntaxToken): string => literalOf(token)?.value ?? token.text;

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
  /** Whether an unread part is the last one that can set the property. */
  endsUnread: boolean;
}

const NO_READING: SettingReading = { isStated: false, value: undefined, hasUnread: false, isPossible: false, endsUnread: false };
const UNREAD: SettingReading = { ...NO_READING, hasUnread: true };

/** The value of the later part, or else that of the earlier one, which a later part that only shows the setting hides. */
function lastValue(earlier: SettingReading, later: SettingReading): SettingReading["value"] {
  if (later.isStated || earlier.value === undefined) return later.value;
  return later.isPossible ? null : earlier.value;
}

/** Whether the last part that can set the property is an unread one. */
const lastEndsUnread = (earlier: SettingReading, later: SettingReading): boolean => later.endsUnread || (earlier.endsUnread && !later.isStated);

/** What two parts of an object say together. */
function bothReadings(earlier: SettingReading, later: SettingReading): SettingReading {
  return {
    isStated: earlier.isStated || later.isStated,
    value: lastValue(earlier, later),
    hasUnread: earlier.hasUnread || later.hasUnread,
    isPossible: earlier.isPossible || later.isPossible,
    endsUnread: lastEndsUnread(earlier, later),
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
  return { ...UNREAD, isStated: value !== undefined, value, endsUnread: value === undefined };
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
  /** The objects in a part, as those of `isDev ? { name: value } : {}`, show whether it can set the property. */
  const unreadPart = (source: Tokens): SettingReading => ({
    ...UNREAD,
    isPossible: showsSetting(lookup, withoutCondition(source), [name, holder]),
    endsUnread: source.every(({ kind }) => kind !== SyntaxKind.OpenBraceToken),
  });
  const readExpression = (source: Tokens, depth: number): SettingReading => {
    const value = depth < MAX_DEPTH ? resolvedValue(lookup, source) : [];
    if (!hasMatchingBrackets(value)) return looseReading(value, name);
    const object = objectAtStart(value);
    return object ? readObject(object, depth + 1) : unreadPart(source);
  };
  const readProperty = (property: string, value: Tokens, depth: number): SettingReading => {
    if (property === holder) return { ...readSetting(lookup, value, name, null, depth), isStated: true };
    return property === name && holder === null ? { ...NO_READING, isStated: true, value: stringOf(plainExpression(value)) } : NO_READING;
  };
  const readMember = (member: Tokens, depth: number): SettingReading => {
    if (kindAt(member, 0) === SyntaxKind.DotDotDotToken) return readExpression(member.slice(1), depth);
    if (isDynamicMember(member)) return UNREAD;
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

/** What makes a router: `createRouter()`, and `new Router()` of earlier versions. */
const ROUTER_FACTORIES: ReadonlySet<string> = new Set(["createRouter", "Router"]);
const TANSTACK_MODULE = /^@tanstack\//u;

/** The names under which a file imports what makes a router, as `import { createRouter as createTanStackRouter }` does. */
function routerFactoryNames(tokens: Tokens): ReadonlySet<string> {
  const names = importClauses(tokens)
    .filter(({ end }) => TANSTACK_MODULE.test(tokens[end]?.value ?? ""))
    .flatMap(({ start, end }) => tokens.slice(start, end).flatMap(({ text }, index) => (ROUTER_FACTORIES.has(text) ? [start + index] : [])));
  return new Set(names.map((index) => tokens[kindAt(tokens, index + 1) === SyntaxKind.AsKeyword ? index + 2 : index]!.text));
}

/** The first argument of each call of the functions with some names, with or without type arguments. */
function firstArguments(tokens: Tokens, names: ReadonlySet<string>): Tokens[] {
  const typeEnds = new Map(typeArguments(tokens));
  const calls = tokens.flatMap(({ text }, index) => (names.has(text) && !MEMBER_ACCESS.has(kindAt(tokens, index - 1)) ? [(typeEnds.get(index + 1) ?? index) + 1] : []))
    .filter((index) => kindAt(tokens, index) === SyntaxKind.OpenParenToken);
  return calls.map((index) => commaParts(argumentTokens(tokens, index))[0] ?? []);
}

/** What the code that makes a router says about its URLs. */
export interface RouterOptions {
  /** Null when the code does not settle the value, and undefined when it states none. */
  basepath: string | null | undefined;
  hasRewrite: boolean;
}

/** Whether a file can make a router, without reading its syntax. */
export function mayMakeRouter(source: string): boolean {
  return source.includes("@tanstack/") && /\b(?:createRouter|Router)\b/u.test(source);
}

/** Reads the options of each router that a file makes. */
export function readRouterOptions(source: string, jsx: boolean): RouterOptions[] {
  const tokens = scanTypeScriptSyntaxTokens(source, jsx);
  const lookup = valueLookup(tokens);
  return firstArguments(tokens, routerFactoryNames(tokens)).map((options) => {
    const basepath = readSetting(lookup, options, "basepath", null);
    const rewrite = readSetting(lookup, options, "rewrite", null);
    return { basepath: basepath.isPossible || basepath.endsUnread ? null : basepath.value, hasRewrite: rewrite.isPossible || rewrite.isStated };
  });
}
