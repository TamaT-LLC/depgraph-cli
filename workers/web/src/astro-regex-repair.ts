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

/** More regular expressions than this leave the template misread. */
const MAX_REPAIRS = 64;

/** What the compiler takes for a string or a brace also inside a regular expression. */
const MISLEADING = /["'`{}]/gu;

/** How each bracket changes the depth of the code after it. */
export const BRACKET_DEPTHS: ReadonlyMap<SyntaxKind, number> = new Map([
  [SyntaxKind.OpenParenToken, 1],
  [SyntaxKind.OpenBracketToken, 1],
  [SyntaxKind.OpenBraceToken, 1],
  [SyntaxKind.CloseParenToken, -1],
  [SyntaxKind.CloseBracketToken, -1],
  [SyntaxKind.CloseBraceToken, -1],
]);

/** Whether the code opens and closes its brackets. An expression that ends too early or too late does not. */
function isBalanced({ tokens }: ExpressionCode): boolean {
  let depth = 0;
  const closesMore = tokens.some(({ kind }) => {
    depth += BRACKET_DEPTHS.get(kind) ?? 0;
    return depth < 0;
  });
  return !closesMore && depth === 0;
}

/** Replaces the misleading characters of the first regular expression at or after the start of an expression. */
function withoutMisleadingRegex(source: string, tokens: readonly Token[], offset: number): string {
  const regex = tokens.find(({ kind, text }) => kind === SyntaxKind.RegularExpressionLiteral && text.search(MISLEADING) >= 0);
  if (!regex) return source;
  const start = offset + regex.start;
  return source.slice(0, start) + regex.text.replace(MISLEADING, "_") + source.slice(start + regex.text.length);
}

interface Attempt {
  source: string;
  result: ParseResult;
  misread: ExpressionCode | undefined;
}

function readOnce(source: string, { parse, expressionsOf }: AstroReader): Attempt {
  const result = parse(source);
  return { source, result, misread: expressionsOf(source, result.ast).find((code) => !isBalanced(code)) };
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
