import type { AttributeNode, Node as AstroNode, ParseResult } from "@astrojs/compiler/types";
import { SyntaxKind } from "typescript/unstable/ast";
import { attributesOf, childrenOf, createByteOffsetReader } from "./astro-template";

interface Token {
  kind: SyntaxKind;
  text: string;
  start: number;
}

/** What the compiler takes for the code between two braces. */
export interface ExpressionCode {
  start: number;
  tokens: readonly Token[];
}

interface AstroReader {
  parse(source: string): ParseResult;
  expressionsOf(source: string, ast: ParseResult["ast"]): readonly ExpressionCode[];
  tokensFrom(source: string, start: number): readonly Token[];
}

export interface AstroParse extends ParseResult {
  /** Whether the compiler took other code for the end of an expression, so parts of the template can be missing. */
  isMisread: boolean;
}

/** What comes before a name, which can be the one of a keyword as in `item.case`. */
const PROPERTY_ACCESS: ReadonlySet<SyntaxKind | undefined> = new Set([SyntaxKind.DotToken, SyntaxKind.QuestionDotToken]);

/** What can come before a regular expression or a tag in code, and never before a division or a comparison. */
const VALUE_PREFIXES: ReadonlySet<SyntaxKind | undefined> = new Set([
  undefined,
  SyntaxKind.AmpersandAmpersandToken,
  SyntaxKind.AsteriskToken,
  SyntaxKind.BarBarToken,
  SyntaxKind.CaseKeyword,
  SyntaxKind.ColonToken,
  SyntaxKind.CommaToken,
  SyntaxKind.DotDotDotToken,
  SyntaxKind.EqualsEqualsEqualsToken,
  SyntaxKind.EqualsEqualsToken,
  SyntaxKind.EqualsGreaterThanToken,
  SyntaxKind.EqualsToken,
  SyntaxKind.ExclamationEqualsEqualsToken,
  SyntaxKind.ExclamationEqualsToken,
  SyntaxKind.MinusToken,
  SyntaxKind.OpenBraceToken,
  SyntaxKind.OpenBracketToken,
  SyntaxKind.OpenParenToken,
  SyntaxKind.PercentToken,
  SyntaxKind.PlusToken,
  SyntaxKind.QuestionQuestionToken,
  SyntaxKind.QuestionToken,
  SyntaxKind.ReturnKeyword,
  SyntaxKind.SemicolonToken,
  SyntaxKind.TypeOfKeyword,
  SyntaxKind.VoidKeyword,
]);

/** More repairs than this leave the template misread. Each one compiles the template again. */
const MAX_REPAIRS = 64;

/** What the compiler takes for a string or a brace also inside a regular expression. */
const MISLEADING = /["'`{}]/gu;

const REGEX_BODY = /\/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\r\n])*\]|[^/\\\r\n[])+\/[a-z]*/u.source;

/** A regular expression that is the first argument of a call, or whose `test` or `exec` is called. Text has hardly any of these. */
const CLEAR_REGEX = new RegExp(`(?<=[\\w$]\\(\\s*)${REGEX_BODY}(?=\\s*[,)])|(?<=(?:[{(=!&|?:]|=>)\\s*)${REGEX_BODY}(?=\\.(?:exec|test)\\()`, "gu");

/** How each bracket changes the depth of the code after it. */
export const BRACKET_DEPTHS: ReadonlyMap<SyntaxKind, number> = new Map([
  [SyntaxKind.OpenParenToken, 1],
  [SyntaxKind.OpenBracketToken, 1],
  [SyntaxKind.OpenBraceToken, 1],
  [SyntaxKind.CloseParenToken, -1],
  [SyntaxKind.CloseBracketToken, -1],
  [SyntaxKind.CloseBraceToken, -1],
]);

const isRegex = ({ kind }: Token): boolean => kind === SyntaxKind.RegularExpressionLiteral;

/** Whether a value can start at an index, so that `/` opens a regular expression and `<` opens a tag. The scanner also takes `a! / 2` for the start of one. */
export function canStartValue(kinds: readonly SyntaxKind[], index: number): boolean {
  const previous = kinds[index - 1];
  // `!` comes before a value in `!/a/.test(name)`, and after one in `a! / 2`.
  if (previous === SyntaxKind.ExclamationToken) return canStartValue(kinds, index - 1);
  return VALUE_PREFIXES.has(previous) && !PROPERTY_ACCESS.has(kinds[index - 2]);
}

/** Whether the brackets of the code say that the expression ends too early or too late. */
function isMisread({ tokens }: ExpressionCode): boolean {
  const kinds = tokens.map(({ kind }) => kind);
  if (tokens.some((token, index) => isRegex(token) && !canStartValue(kinds, index))) return false;
  let depth = 0;
  const closesMore = tokens.some(({ kind }) => {
    depth += BRACKET_DEPTHS.get(kind) ?? 0;
    return depth < 0;
  });
  return closesMore || depth !== 0;
}

/** Replaces the misleading characters of the first regular expression after an offset, and of all that are clear without the tokens. */
function withoutMisleadingRegex(source: string, tokens: readonly Token[], offset: number): string {
  const kinds = tokens.map(({ kind }) => kind);
  const regex = tokens.find((token, index) => isRegex(token) && canStartValue(kinds, index) && token.text.search(MISLEADING) >= 0);
  if (!regex) return source;
  const start = offset + regex.start;
  const rest = source.slice(start + regex.text.length).replace(CLEAR_REGEX, (text) => text.replace(MISLEADING, "_"));
  return source.slice(0, start) + regex.text.replace(MISLEADING, "_") + rest;
}

interface Attempt {
  source: string;
  result: ParseResult;
  misread: ExpressionCode | undefined;
}

function readOnce(source: string, { parse, expressionsOf }: AstroReader): Attempt {
  const result = parse(source);
  return { source, result, misread: expressionsOf(source, result.ast).find(isMisread) };
}

function repaired(attempt: Attempt, reader: AstroReader, repairs = 0): Attempt {
  if (!attempt.misread || repairs === MAX_REPAIRS) return attempt;
  const { start } = attempt.misread;
  const source = withoutMisleadingRegex(attempt.source, reader.tokensFrom(attempt.source, start), start);
  return source === attempt.source ? attempt : repaired(readOnce(source, reader), reader, repairs + 1);
}

/** Puts the characters that were replaced back into the text of the nodes. */
function restoreText(root: AstroNode, replaced: string, source: string): void {
  const offsetOf = createByteOffsetReader(replaced);
  const original = (text: string, node: AstroNode | AttributeNode): string => {
    const start = replaced.indexOf(text, offsetOf(node.position?.start.offset ?? 0));
    return start < 0 ? text : source.slice(start, start + text.length);
  };
  const restoreAttribute = (attribute: AttributeNode): void => {
    attribute.value = original(attribute.value, attribute);
    attribute.raw &&= original(attribute.raw, attribute);
    // The name of a spread is its code.
    if (attribute.kind === "spread") attribute.name = original(attribute.name, attribute);
  };
  const restore = (node: AstroNode): void => {
    if (node.type === "text") node.value = original(node.value, node);
    for (const attribute of attributesOf(node)) restoreAttribute(attribute);
    childrenOf(node).forEach(restore);
  };
  restore(root);
}

/**
 * Parses a template. The compiler of Astro 6 and before takes a quote or a brace
 * of `name.replace(/'/g, "")` in an expression for the start of a string or a
 * block, and drops the tags after it. The compiler of Astro 7 does not.
 */
export function parseWithRegexes(source: string, reader: AstroReader): AstroParse {
  const { source: replaced, result, misread } = repaired(readOnce(source, reader), reader);
  if (replaced !== source) restoreText(result.ast, replaced, source);
  return { ...result, isMisread: misread !== undefined };
}
