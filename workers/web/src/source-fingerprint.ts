import { createHash } from "node:crypto";
import path from "node:path";
import {
  SyntaxKind,
  type SyntaxKind as SyntaxKindValue,
} from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokensWithTrivia, type TypeScriptSyntaxToken } from "./imports";
import { sourceLineStarts } from "./source-positions";

const SIGNIFICANT_COMMENT = /(?:^\/\/\/|@[a-z][\w-]*|["'])/iu;
const HASH_FLUSH_CHARS = 16_384;

function utf8ByteLength(text: string): number {
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) >= 0x80) return Buffer.byteLength(text, "utf8");
  }
  return text.length;
}

function advanceLineIndex(starts: readonly number[], current: number, offset: number): number {
  let index = current;
  while (index + 1 < starts.length && starts[index + 1]! <= offset) index += 1;
  return index;
}

function formatTokenRecord(
  kind: SyntaxKindValue,
  text: string,
  startOffset: number,
  line: number,
  column: number,
): string {
  return `${kind}\0${startOffset}\0${line}\0${column}\0${utf8ByteLength(text)}\0${text}\0`;
}

function isCommentTrivia(kind: SyntaxKindValue): boolean {
  return kind === SyntaxKind.SingleLineCommentTrivia || kind === SyntaxKind.MultiLineCommentTrivia;
}

function isIncludedInFingerprint(kind: SyntaxKindValue, text: string): boolean {
  if (kind === SyntaxKind.WhitespaceTrivia || kind === SyntaxKind.NewLineTrivia) return false;
  return !isCommentTrivia(kind) || SIGNIFICANT_COMMENT.test(text);
}

/**
 * Hashes only source input that can affect the dependency graph.
 *
 * Ordinary trivia is excluded only when it leaves every significant token at
 * the same byte-independent UTF-16 offset and line/column. This keeps stored
 * evidence spans valid while allowing harmless trailing comments. Triple-slash
 * directives, tag-bearing comments, and quoted comment strings remain inputs
 * because worker collectors can interpret them. The whole text of an Astro
 * file is an input.
 */
export function analysisContentHash(
  source: string,
  filePath: string,
  preScannedTokensWithTrivia?: readonly TypeScriptSyntaxToken[],
): string {
  const extension = path.extname(filePath).toLowerCase();
  // Text in Astro markup can look like a comment, such as a URL, and hide code.
  if (extension === ".astro") return `sha256:${createHash("sha256").update(source, "utf8").digest("hex")}`;
  const tokens = preScannedTokensWithTrivia ?? scanTypeScriptSyntaxTokensWithTrivia(
    source,
    extension === ".tsx" || extension === ".jsx",
  );
  const hash = createHash("sha256");
  const lineStarts = sourceLineStarts(source);
  let lineIndex = 0;
  let chunk = "";
  for (const token of tokens) {
    if (!isIncludedInFingerprint(token.kind, token.text)) continue;
    const startOffset = token.start;
    lineIndex = advanceLineIndex(lineStarts, lineIndex, startOffset);
    chunk += formatTokenRecord(
      token.kind,
      token.text,
      startOffset,
      lineIndex + 1,
      startOffset - lineStarts[lineIndex]! + 1,
    );
    if (chunk.length >= HASH_FLUSH_CHARS) {
      hash.update(chunk, "utf8");
      chunk = "";
    }
  }
  if (chunk.length > 0) hash.update(chunk, "utf8");
  return `sha256:${hash.digest("hex")}`;
}
