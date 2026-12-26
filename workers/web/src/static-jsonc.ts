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

export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseJsonObject(source: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(source);
    return isJsonObject(parsed) ? parsed : null;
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
  const uncommented = tokens.map(({ kind, start, end }) => COMMENTS.has(kind) ? " " : input.slice(start, end));
  return parseJsonObject(withoutTrailingCommas(uncommented.join("")));
}
