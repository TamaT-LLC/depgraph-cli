import { SyntaxKind } from "typescript/unstable/ast";
import { matchingParen, type TypeScriptSyntaxToken } from "./imports";

export type SyntaxToken = TypeScriptSyntaxToken;

export function isNameToken(token: SyntaxToken | undefined): token is SyntaxToken {
  return token?.kind === SyntaxKind.Identifier;
}

export function trimParentheses(tokens: readonly SyntaxToken[]): readonly SyntaxToken[] {
  const isWrapped = tokens[0]?.kind === SyntaxKind.OpenParenToken && matchingParen(tokens, 0) === tokens.length - 1;
  return isWrapped ? trimParentheses(tokens.slice(1, -1)) : tokens;
}

const DEPTHS: ReadonlyMap<SyntaxKind, number> = new Map([
  [SyntaxKind.OpenParenToken, 1],
  [SyntaxKind.CloseParenToken, -1],
  [SyntaxKind.OpenBracketToken, 1],
  [SyntaxKind.CloseBracketToken, -1],
  [SyntaxKind.OpenBraceToken, 1],
  [SyntaxKind.CloseBraceToken, -1],
]);

/** The index of the first token of one of the kinds that is in no brackets. */
export function topLevelToken(tokens: readonly SyntaxToken[], kinds: ReadonlySet<SyntaxKind>): number | null {
  let depth = 0;
  const index = tokens.findIndex(({ kind }) => {
    const isFound = depth === 0 && kinds.has(kind);
    depth += DEPTHS.get(kind) ?? 0;
    return isFound;
  });
  return index < 0 ? null : index;
}

/** The name `Ui.Card` that the tokens spell, or null for other code. */
export function dottedName(expression: readonly SyntaxToken[]): string | null {
  const tokens = trimParentheses(expression);
  const isName = tokens.length % 2 === 1
    && tokens.every((token, index) => (index % 2 === 0 ? isNameToken(token) : token.kind === SyntaxKind.DotToken));
  return isName ? tokens.map(({ text }) => text).join("") : null;
}

const COMMA: ReadonlySet<SyntaxKind> = new Set([SyntaxKind.CommaToken]);

/** The items between commas. The last one can have a comma after it. */
export function splitItems(tokens: readonly SyntaxToken[]): Array<readonly SyntaxToken[]> {
  if (tokens.length === 0) return [];
  const end = topLevelToken(tokens, COMMA) ?? tokens.length;
  return [trimParentheses(tokens.slice(0, end)), ...splitItems(tokens.slice(end + 1))];
}
