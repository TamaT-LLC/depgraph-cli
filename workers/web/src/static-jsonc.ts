import { createScanner, LanguageVariant, SyntaxKind } from "typescript/unstable/ast";

interface JsoncToken {
  readonly kind: SyntaxKind;
  readonly start: number;
  readonly end: number;
}

const COMMENTS: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.SingleLineCommentTrivia,
  SyntaxKind.MultiLineCommentTrivia,
]);
const TRIVIA: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.WhitespaceTrivia,
  SyntaxKind.NewLineTrivia,
  ...COMMENTS,
]);
const CLOSING_BRACKETS: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.CloseBraceToken,
  SyntaxKind.CloseBracketToken,
]);

/** Every token with its trivia, or `null` when a string or a comment does not end. */
function scanJsonc(input: string): JsoncToken[] | null {
  const scanner = createScanner(false, LanguageVariant.Standard, input);
  const tokens: JsoncToken[] = [];
  for (let kind = scanner.scan(); kind !== SyntaxKind.EndOfFile; kind = scanner.scan()) {
    if (scanner.isUnterminated()) return null;
    tokens.push({ kind, start: scanner.getTokenStart(), end: scanner.getTokenEnd() });
  }
  return tokens;
}

/** The comments, and the commas with nothing but trivia before a closing bracket. */
function tokensBeyondJson(tokens: readonly JsoncToken[]): Set<JsoncToken> {
  const significant = tokens.filter(({ kind }) => !TRIVIA.has(kind));
  const trailingCommas = significant.filter(({ kind }, index) => (
    kind === SyntaxKind.CommaToken && CLOSING_BRACKETS.has(significant[index + 1]?.kind ?? SyntaxKind.Unknown)
  ));
  return new Set([...tokens.filter(({ kind }) => COMMENTS.has(kind)), ...trailingCommas]);
}

function parseJsonObject(source: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(source);
    return parsed instanceof Object && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null;
  } catch {
    return null;
  }
}

/** Reads an object from JSON with comments and trailing commas, or `null` when the source is not one. */
export function parseStaticJsonc(source: string): Record<string, unknown> | null {
  const input = source.replace(/^\uFEFF/u, "");
  // Without comments, as in a lockfile, only the trailing commas are not JSON. This path is several times faster.
  return parseJsonObject(withoutTrailingCommas(input)) ?? parseCommentedJsonc(input);
}

/** Follows the quotes one by one, because a pattern for a whole string overflows the stack on a very long one. */
function withoutTrailingCommas(input: string): string {
  let isInString = false;
  return input.replace(/\\.|"|,(?=\s*[}\]])/gu, (match) => {
    if (match === '"') isInString = !isInString;
    return match === "," && !isInString ? "" : match;
  });
}

function parseCommentedJsonc(input: string): Record<string, unknown> | null {
  const tokens = scanJsonc(input);
  if (tokens === null) return null;
  // TypeScript reads a config without any token as an empty object.
  if (tokens.every(({ kind }) => TRIVIA.has(kind))) return {};
  const removed = tokensBeyondJson(tokens);
  return parseJsonObject(tokens.map((token) => removed.has(token) ? " " : input.slice(token.start, token.end)).join(""));
}
