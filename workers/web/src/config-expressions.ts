import { SyntaxKind } from "typescript/unstable/ast";
import type { TypeScriptSyntaxToken } from "./imports";
import { declarationIndexOf, importClauses, kindAt, literalOf, PROPERTY_SEPARATORS, type Kinds, type Tokens } from "./tanstack-route-source";

export const MEMBER_ACCESS: Kinds = new Set([SyntaxKind.DotToken, SyntaxKind.QuestionDotToken]);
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
export const ALTERNATIVES: Kinds = new Set([SyntaxKind.BarBarToken, SyntaxKind.QuestionQuestionToken, SyntaxKind.QuestionToken]);
export const CONDITIONS: Kinds = new Set([...ALTERNATIVES, SyntaxKind.AmpersandAmpersandToken]);
export const QUESTION: Kinds = new Set([SyntaxKind.QuestionToken]);
export const AND: Kinds = new Set([SyntaxKind.AmpersandAmpersandToken]);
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
export const MAX_DEPTH = 64;
const COMMA: Kinds = new Set([SyntaxKind.CommaToken]);
const CLOSER_OF: ReadonlyMap<SyntaxKind | undefined, SyntaxKind> = new Map([
  [SyntaxKind.OpenBraceToken, SyntaxKind.CloseBraceToken],
  [SyntaxKind.OpenParenToken, SyntaxKind.CloseParenToken],
  [SyntaxKind.OpenBracketToken, SyntaxKind.CloseBracketToken],
]);
const OPENERS: Kinds = new Set(CLOSER_OF.keys());
const CLOSERS: Kinds = new Set(CLOSER_OF.values());
const PROPERTY_NAME_ENDS: Kinds = new Set([SyntaxKind.ColonToken, SyntaxKind.CommaToken, SyntaxKind.CloseBraceToken]);

/** The tokens between the parentheses of a call. */
export function argumentTokens(tokens: Tokens, openIndex: number): Tokens {
  const inner = tokens.slice(openIndex + 1);
  let depth = 0;
  const end = inner.findIndex(({ kind }) => {
    if (OPENERS.has(kind)) depth += 1;
    else if (CLOSERS.has(kind)) depth -= 1;
    return depth < 0;
  });
  return inner.slice(0, end < 0 ? inner.length : end);
}

export function hasMatchingBrackets(tokens: Tokens): boolean {
  const closers: Array<SyntaxKind | undefined> = [];
  const isMatched = tokens.every(({ kind }) => {
    if (OPENERS.has(kind)) closers.push(CLOSER_OF.get(kind));
    return !CLOSERS.has(kind) || closers.pop() === kind;
  });
  return isMatched && closers.length === 0;
}
/** The indexes of the tokens, of some kinds or of any, that have no brackets around them. */
export function outerIndexes(tokens: Tokens, kinds: Kinds | null): number[] {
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
export function commaParts(tokens: Tokens): Tokens[] {
  const commas = outerCommas(tokens);
  return [-1, ...commas].map((comma, position) => tokens.slice(comma + 1, commas[position])).filter(({ length }) => length > 0);
}

/** Whether the brackets that open an expression also end it. */
export const isEnclosed = (expression: Tokens): boolean => argumentTokens(expression, 0).length + 2 === expression.length;

/** The index behind `<Options>` in front of an expression. */
export function indexAfterAssertion(expression: Tokens): number {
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
export const isInParentheses = (expression: Tokens): boolean => kindAt(expression, 0) === SyntaxKind.OpenParenToken && isEnclosed(expression);

/** An expression without its casts and the parentheses around it. */
export function plainExpression(expression: Tokens): Tokens {
  let plain = withoutCasts(expression);
  for (let depth = 0; depth < MAX_DEPTH && isInParentheses(plain); depth += 1) plain = withoutCasts(plain.slice(1, -1));
  return plain;
}

/** Whether an expression starts with `function` or `async function`. */
const isDeclaredFunction = (expression: Tokens): boolean => (
  kindAt(expression, kindAt(expression, 0) === SyntaxKind.AsyncKeyword ? 1 : 0) === SyntaxKind.FunctionKeyword
);

/** Whether an expression is a function, and not the result of calling one. */
export function startsFunction(expression: Tokens): boolean {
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
export function namedFunction(tokens: Tokens, expression: Tokens): Tokens | null {
  const [name] = expression.length === 1 ? expression : [];
  const functions = tokens.flatMap(({ text }, index) => (text === name?.text && kindAt(tokens, index - 1) === SyntaxKind.FunctionKeyword ? [index - 1] : []));
  const isImported = importClauses(tokens).some(({ start, end }) => tokens.slice(start, end).some(({ text }) => text === name?.text));
  return functions.length === 1 && !isImported ? wholeFunction(tokens.slice(functions[0])) : null;
}

/** What a function body gives when it is only `{ return value }`, and else the body itself. */
export function returnedValue(body: Tokens): Tokens {
  const isReturn = kindAt(body, 0) === SyntaxKind.OpenBraceToken && kindAt(body, 1) === SyntaxKind.ReturnKeyword;
  return isReturn ? argumentTokens(body, 1).filter(({ kind }, index, { length }) => kind !== SyntaxKind.SemicolonToken || index < length - 1) : body;
}

/** The body of a function expression. */
export function functionBody(expression: Tokens): Tokens {
  return isDeclaredFunction(expression) ? wholeFunction(expression).slice(bodyIndex(expression)) : expression.slice((outerIndexes(expression, ARROW)[0] ?? 0) + 1);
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
export function startsStatement(tokens: Tokens, index: number): boolean {
  const { kind } = tokens[index]!;
  if (STATEMENT_WORDS.has(kind)) return !MEMBER_ACCESS.has(kindAt(tokens, index - 1));
  return isWord(kind) && endsValue(tokens, index);
}

/** The index behind the value at the start of some tokens. */
export function valueEnd(tokens: Tokens): number | undefined {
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

/** The value of a declaration, from the index of its name. Null when it has none. */
export function valueAfterName(tokens: Tokens, declaration: number): Tokens | null {
  const value = tokensAfterEquals(tokens.slice(declaration + 1));
  return value.length === 0 ? null : value.slice(0, valueEnd(value));
}

/** The tokens of the value in `const name = value`. */
function declaredValue(tokens: Tokens, name: string): Tokens | null {
  const declaration = declarationIndexOf(tokens, name);
  return declaration === null ? null : valueAfterName(tokens, declaration);
}

export type ValueLookup = (name: string) => Tokens | null;

/** Finds the values of the variables that a file declares, and searches the file only once for each name. */
export function valueLookup(tokens: Tokens): ValueLookup {
  const values = new Map<string, Tokens | null>();
  return (name) => {
    const value = values.get(name) ?? (values.has(name) ? null : declaredValue(tokens, name));
    values.set(name, value);
    return value;
  };
}

/** The value of an expression that is a variable of the file, or else the expression itself. */
export function resolvedValue(lookup: ValueLookup, source: Tokens): Tokens {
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
export function objectAtStart(value: Tokens): Tokens | null {
  if (kindAt(value, 0) !== SyntaxKind.OpenBraceToken) return null;
  const object = value.slice(0, argumentTokens(value, 0).length + 2);
  return OBJECT_CONTINUATIONS.has(kindAt(value, object.length)) ? null : object;
}

/** A member with `"name"` in place of `["name"]`. */
export function withPlainKey(member: Tokens): Tokens {
  const isComputed = kindAt(member, 0) === SyntaxKind.OpenBracketToken && kindAt(member, 2) === SyntaxKind.CloseBracketToken;
  return isComputed && literalOf(member[1]) ? [member[1]!, ...member.slice(3)] : member;
}

/** Whether only running the config tells what a member adds: `[key]: value` or `get name() {}`. */
export const isDynamicMember = (member: Tokens): boolean => (
  kindAt(member, 0) === SyntaxKind.OpenBracketToken || (kindAt(member, 0) === SyntaxKind.GetKeyword && kindAt(member, 2) === SyntaxKind.OpenParenToken)
);

/** The value of `{ name: value }`, and the name itself in `{ name }`. Null for other members, such as a method. */
export function valueOfMember(member: Tokens): Tokens | null {
  if (kindAt(member, 1) === SyntaxKind.ColonToken) return member.slice(2);
  return member.length === 1 ? member : null;
}

export const textOf = (token: TypeScriptSyntaxToken): string => literalOf(token)?.value ?? token.text;

const isNamed = (tokens: Tokens, index: number, name: string): boolean => [name, `"${name}"`, `'${name}'`].includes(tokens[index]!.text);

/** Whether a property can start at an index. The scanner can read a quote in a regular expression as a string that hides the comma. */
const canStartProperty = (tokens: Tokens, index: number): boolean => (
  PROPERTY_SEPARATORS.has(kindAt(tokens, index - 1)) || tokens[index - 1]?.unterminated === true
);

/** The indexes of the names in `{ name: value }` and `{ name }`. `name: string` in a type states no value. */
export function propertyIndexes(tokens: Tokens, name: string): number[] {
  return tokens
    .flatMap((_, index) => (isNamed(tokens, index, name) && canStartProperty(tokens, index) && PROPERTY_NAME_ENDS.has(kindAt(tokens, index + 1)) ? [index] : []))
    .filter((index) => kindAt(tokens, index + 2) !== SyntaxKind.StringKeyword);
}

/** The tokens outside of the import clauses, whose names state no property. */
export function tokensWithoutImports(tokens: Tokens): Tokens {
  const clauses = importClauses(tokens);
  return tokens.filter((_, index) => !clauses.some(({ start, end }) => index >= start && index < end));
}
