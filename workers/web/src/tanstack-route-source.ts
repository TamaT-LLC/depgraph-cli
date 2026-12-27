import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens, scanTypeScriptSyntaxTokensWithTrivia, type TypeScriptSyntaxToken } from "./imports";

type Tokens = readonly TypeScriptSyntaxToken[];
type Kinds = ReadonlySet<SyntaxKind | undefined>;

/** The route that a file exports for the TanStack generator to put in the route tree. */
export interface ExportedTanStackRoute {
  /** The variable that holds the route. */
  variable: string;
  /** The TanStack function that creates the route. */
  factory: string;
  /** The first argument of that function when it is a string literal, with the offset of its text. */
  literal: { value: string; startOffset: number } | null;
}

interface ExportedVariable {
  exportedName: string;
  /** Where the variable is declared. Null when no or more than one declaration has its name. */
  declarationIndex: number | null;
}

// Earlier TanStack Start versions export the server half of a route as `ServerRoute`.
const ROUTE_EXPORT_NAMES = ["Route", "ServerRoute"];
const ROUTE_FACTORIES: ReadonlySet<string> = new Set([
  "createFileRoute", "createLazyFileRoute", "createServerFileRoute",
  "createRoute", "createRootRoute", "createRootRouteWithContext",
  // The first releases have classes: `new FileRoute("/posts").createRoute({})`.
  "FileRoute", "RootRoute", "rootRouteWithContext",
]);
const DECLARATION_KEYWORDS: Kinds = new Set([SyntaxKind.ConstKeyword, SyntaxKind.LetKeyword, SyntaxKind.VarKeyword]);
const STRING_KINDS: Kinds = new Set([SyntaxKind.StringLiteral, SyntaxKind.NoSubstitutionTemplateLiteral]);

function kindAt(tokens: Tokens, index: number): SyntaxKind | undefined {
  return tokens[index]?.kind;
}

/** The index after the next token of a kind, or after the end of the file. */
function indexAfter(tokens: Tokens, from: number, kind: SyntaxKind): number {
  const next = tokens.findIndex((token, index) => index >= from && token.kind === kind);
  return (next < 0 ? tokens.length : next) + 1;
}

function declarationIndexOf(tokens: Tokens, variable: string): number | null {
  // A function can declare a variable of the same name.
  const [declaration, ...others] = tokens.flatMap(({ text }, index) => (
    text === variable && DECLARATION_KEYWORDS.has(kindAt(tokens, index - 1)) ? [index] : []
  ));
  return declaration === undefined || others.length > 0 ? null : declaration;
}

/** The variables of `export { a, b as c }`. A type is none, and the generator ignores a re-export. */
function listedVariables(tokens: Tokens, start: number): ExportedVariable[] {
  const end = indexAfter(tokens, start, SyntaxKind.CloseBraceToken);
  if (kindAt(tokens, end) === SyntaxKind.FromKeyword) return [];
  return tokens.slice(start, end - 1).map(({ text }) => text).join(" ").split(",")
    .map((member) => member.trim().split(" "))
    .filter(([first]) => first !== "type")
    .map((names) => ({ exportedName: names.at(-1)!, declarationIndex: declarationIndexOf(tokens, names[0]!) }));
}

/** The variables that the `export` at an index exports. */
function exportedVariables(tokens: Tokens, exportIndex: number): ExportedVariable[] {
  const start = exportIndex + 2;
  const kind = kindAt(tokens, exportIndex + 1);
  if (kind === SyntaxKind.OpenBraceToken) return listedVariables(tokens, start);
  return DECLARATION_KEYWORDS.has(kind)
    ? tokens.slice(start, start + 1).map(({ text }) => ({ exportedName: text, declarationIndex: start }))
    : [];
}

function exportedRouteVariable(tokens: Tokens): ExportedVariable | undefined {
  const exported = tokens.flatMap(({ kind }, index) => (kind === SyntaxKind.ExportKeyword ? exportedVariables(tokens, index) : []));
  return ROUTE_EXPORT_NAMES
    .map((name) => exported.find(({ exportedName }) => exportedName === name))
    .find((variable) => variable !== undefined);
}

function literalOf(token: TypeScriptSyntaxToken | undefined): ExportedTanStackRoute["literal"] {
  return STRING_KINDS.has(token?.kind) ? { value: token!.value, startOffset: token!.start + 1 } : null;
}

function createdRoute(tokens: Tokens, factoryIndex: number): Omit<ExportedTanStackRoute, "variable"> | null {
  const factory = tokens[factoryIndex]?.text ?? "";
  return ROUTE_FACTORIES.has(factory) ? { factory, literal: literalOf(tokens[factoryIndex + 2]) } : null;
}

function declaredRoute(tokens: Tokens, declarationIndex: number): ExportedTanStackRoute | undefined {
  // A type annotation can hold a semicolon, but no equals sign.
  const start = indexAfter(tokens, declarationIndex, SyntaxKind.EqualsToken);
  const created = createdRoute(tokens, kindAt(tokens, start) === SyntaxKind.NewKeyword ? start + 1 : start);
  return created ? { variable: tokens[declarationIndex]!.text, ...created } : undefined;
}

/** The route of `export const size = 20, Route = createFileRoute("/a")({})`. */
function laterDeclaredRoute(tokens: Tokens): ExportedTanStackRoute | undefined {
  return tokens
    .flatMap(({ text }, index) => (
      ROUTE_EXPORT_NAMES.includes(text) && kindAt(tokens, index - 1) === SyntaxKind.CommaToken && kindAt(tokens, index + 1) === SyntaxKind.EqualsToken
        ? [declaredRoute(tokens, index)]
        : []
    ))
    .find((route) => route !== undefined);
}

/**
 * Reads the exported route of a file from its tokens, before the compiler has
 * an AST. Like the generator, it knows the factories by their own names, so an
 * import alias hides one. Null means that no export shows. Undefined means that
 * the file exports a route, but does not create it right in the declaration.
 */
export function readExportedTanStackRoute(source: string, jsx: boolean): ExportedTanStackRoute | null | undefined {
  const tokens = scanTypeScriptSyntaxTokens(source, jsx);
  const exported = exportedRouteVariable(tokens);
  if (!exported) return laterDeclaredRoute(tokens) ?? null;
  return exported.declarationIndex === null ? undefined : declaredRoute(tokens, exported.declarationIndex);
}

/** A later line of a block comment that does not start with `*`, such as code. */
const UNSTARRED_LINE = /\n(?![ \t]*\*)/u;

/**
 * Whether a block comment can be the scanner's misreading of a regular
 * expression such as `/\/*$/`. Such a comment has no end, or ends with the next
 * real one. It then follows the expression on its line and holds the start of
 * that comment, unlike a comment that only quotes a glob. In a template it can
 * start a line, but then holds the code after that.
 */
function canBeMisread({ start, text, unterminated }: TypeScriptSyntaxToken, source: string): boolean {
  if (unterminated || !text.includes("/*", 2)) return unterminated;
  const before = source.slice(source.lastIndexOf("\n", start) + 1, start);
  return before.trim() !== "" || UNSTARRED_LINE.test(text);
}

/** The comments of a file, except those that can be misread code. */
export function scanCertainComments(source: string, jsx: boolean): TypeScriptSyntaxToken[] {
  return scanTypeScriptSyntaxTokensWithTrivia(source, jsx).filter((token) => (
    token.kind === SyntaxKind.SingleLineCommentTrivia
    || (token.kind === SyntaxKind.MultiLineCommentTrivia && !canBeMisread(token, source))
  ));
}
