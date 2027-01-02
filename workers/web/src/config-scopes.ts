import { SyntaxKind } from "typescript/unstable/ast";
import { argumentTokens, hasMatchingBrackets, outerIndexes, startsStatement, valueAfterName, valueEnd } from "./config-expressions";
import type { TypeScriptSyntaxToken } from "./imports";
import { DECLARATION_KEYWORDS, enclosingIndexes, importClauses, kindAt, type Kinds, type Tokens } from "./tanstack-route-source";

/** The words in front of parentheses whose statement runs only sometimes. */
export const GUARDS: Kinds = new Set([SyntaxKind.IfKeyword, SyntaxKind.ElseKeyword, SyntaxKind.ForKeyword, SyntaxKind.WhileKeyword]);
/** The words in front of parentheses and a block that is no function. */
const BLOCK_WORDS: Kinds = new Set([...GUARDS, SyntaxKind.SwitchKeyword, SyntaxKind.CatchKeyword, SyntaxKind.WithKeyword]);
/** The tokens that a return type has only inside of brackets. */
const NO_TYPE: Kinds = new Set([SyntaxKind.SemicolonToken, SyntaxKind.EqualsToken, SyntaxKind.CommaToken]);
const SEMICOLON: Kinds = new Set([SyntaxKind.SemicolonToken]);

/** The index of the bracket that one at an index closes. */
export const openerOf = (tokens: Tokens, closer: number): number => enclosingIndexes(tokens, closer)[0] ?? -1;

const isReturnType = (type: Tokens): boolean => type.length > 0 && hasMatchingBrackets(type) && outerIndexes(type, NO_TYPE).length === 0;

/** The index of the parenthesis behind the parameters of the function whose body can start at a brace. */
function parametersEnd(tokens: Tokens, brace: number): number | null {
  if (kindAt(tokens, brace - 1) === SyntaxKind.CloseParenToken) return brace - 1;
  // A return type is between the two.
  const end = tokens.slice(0, brace).findLastIndex(({ kind }, index) => kind === SyntaxKind.CloseParenToken && kindAt(tokens, index + 1) === SyntaxKind.ColonToken);
  return end < 0 || !isReturnType(tokens.slice(end + 2, brace)) ? null : end;
}

/** Whether a brace opens the body of a function or a method. */
export function opensFunction(tokens: Tokens, brace: number): boolean {
  if (kindAt(tokens, brace - 1) === SyntaxKind.EqualsGreaterThanToken) return true;
  const end = parametersEnd(tokens, brace);
  return end !== null && !BLOCK_WORDS.has(kindAt(tokens, openerOf(tokens, end) - 1));
}

/** The value behind a token such as `=` or `return`. */
export function valueBehind(tokens: Tokens, index: number): Tokens {
  const rest = argumentTokens(tokens, index);
  return rest.slice(0, valueEnd(rest));
}

/** A function of a file, with the indexes of its parameters and of its body. The end is not a part of either. */
interface FunctionScope {
  parameters: [start: number, end: number];
  body: [start: number, end: number];
}

/** What the names in a file stand for, which depends on where they are. */
export interface Scopes {
  /** The index of the declaration that a use of a name means. Null for a parameter, and for a name that the file does not declare. */
  declarationOf: (use: TypeScriptSyntaxToken) => number | null;
  /** The value of that declaration. */
  valueOf: (use: TypeScriptSyntaxToken) => Tokens | null;
  /** Whether a name in a function comes from the file around it, or from another file. */
  isFromOutside: (use: TypeScriptSyntaxToken, inner: Tokens) => boolean;
}

const contains = ([start, end]: [number, number], index: number): boolean => start <= index && index < end;

const isArrow = (tokens: Tokens, index: number): boolean => kindAt(tokens, index) === SyntaxKind.EqualsGreaterThanToken;

/** The function whose body opens at an index, or whose arrow is there. */
function functionAt(tokens: Tokens, index: number): FunctionScope {
  const end = parametersEnd(tokens, index);
  const body = isArrow(tokens, index) ? valueBehind(tokens, index) : argumentTokens(tokens, index);
  return { parameters: end === null ? [index - 1, index] : [openerOf(tokens, end), end], body: [index, index + body.length + 1] };
}

function functionsOf(tokens: Tokens): FunctionScope[] {
  // The arrow stands for the function, and not the brace behind it.
  const isBody = (index: number): boolean => kindAt(tokens, index) === SyntaxKind.OpenBraceToken && !isArrow(tokens, index - 1) && opensFunction(tokens, index);
  return tokens.flatMap((_, index) => (isArrow(tokens, index) || isBody(index) ? [functionAt(tokens, index)] : []));
}

/** Whether a declaration such as `const a = 1, b = 2` goes on up to an index. */
function continuesDeclaration(tokens: Tokens, keyword: number, index: number): boolean {
  const between = tokens.slice(keyword + 1, index);
  return outerIndexes(between, SEMICOLON).length === 0 && !outerIndexes(between, null).some((position) => position > 0 && startsStatement(between, position));
}

/** Whether the comma in front of an index is one of a declaration. */
function isLaterVariable(tokens: Tokens, index: number): boolean {
  const start = (enclosingIndexes(tokens, index)[0] ?? -1) + 1;
  const keyword = outerIndexes(tokens.slice(start, index), DECLARATION_KEYWORDS).at(-1);
  return keyword !== undefined && continuesDeclaration(tokens, start + keyword, index);
}

/** Whether a name is declared at an index. */
function isDeclaredAt(tokens: Tokens, index: number): boolean {
  const before = kindAt(tokens, index - 1);
  return DECLARATION_KEYWORDS.has(before) || (before === SyntaxKind.CommaToken && isLaterVariable(tokens, index));
}

/** The declaration of the innermost block. Null when two of one block have the name. */
function innermost(declarations: ReadonlyArray<{ index: number; block: number }>): number | null {
  const block = Math.max(...declarations.map((declaration) => declaration.block));
  const [found, ...others] = declarations.filter((declaration) => declaration.block === block);
  return found && others.length === 0 ? found.index : null;
}

export function scopesOf(tokens: Tokens): Scopes {
  const functions = functionsOf(tokens);
  const indexOf = ({ start }: TypeScriptSyntaxToken): number => tokens.findIndex((token) => token.start === start);
  const isParameter = (name: string, index: number): boolean => functions.some(({ parameters, body }) => (
    contains(body, index) && tokens.slice(...parameters).some(({ text }) => text === name)
  ));
  const visibleDeclarations = (name: string, index: number): Array<{ index: number; block: number }> => {
    const blocks = [-1, ...enclosingIndexes(tokens, index)];
    return tokens
      .flatMap(({ text }, position) => (text === name && isDeclaredAt(tokens, position) ? [{ index: position, block: enclosingIndexes(tokens, position)[0] ?? -1 }] : []))
      .filter(({ block }) => blocks.includes(block));
  };
  const declarationOf: Scopes["declarationOf"] = (use) => {
    const index = indexOf(use);
    return isParameter(use.text, index) ? null : innermost(visibleDeclarations(use.text, index));
  };
  const outerNames = new Set([
    ...importClauses(tokens).flatMap(({ start, end }) => tokens.slice(start, end)),
    ...tokens.filter((_, index) => kindAt(tokens, index - 1) === SyntaxKind.FunctionKeyword),
  ].map(({ text }) => text));
  return {
    declarationOf,
    valueOf: (use) => {
      const declaration = declarationOf(use);
      return declaration === null ? null : valueAfterName(tokens, declaration);
    },
    isFromOutside: (use, inner) => {
      const declaration = declarationOf(use);
      if (declaration !== null) return !inner.includes(tokens[declaration]!);
      return outerNames.has(use.text) && !isParameter(use.text, indexOf(use));
    },
  };
}
