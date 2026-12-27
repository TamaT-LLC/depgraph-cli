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
const VALUE_ENDS: Kinds = new Set([SyntaxKind.CommaToken, SyntaxKind.CloseBraceToken]);
const PROPERTY_NAME_FOLLOWERS: Kinds = new Set([...VALUE_ENDS, SyntaxKind.ColonToken]);
const PROPERTY_SEPARATORS: Kinds = new Set([SyntaxKind.OpenBraceToken, SyntaxKind.CommaToken]);
const OPENING_BRACKETS: Kinds = new Set([SyntaxKind.OpenBraceToken, SyntaxKind.OpenBracketToken, SyntaxKind.OpenParenToken]);
const CLOSING_BRACKETS: Kinds = new Set([SyntaxKind.CloseBraceToken, SyntaxKind.CloseBracketToken, SyntaxKind.CloseParenToken]);
/** The tokens after `import` in `import.meta`, `import("a")`, `import "a"` and the property `import: false`. */
const NO_IMPORT_CLAUSE: Kinds = new Set([SyntaxKind.DotToken, SyntaxKind.OpenParenToken, SyntaxKind.StringLiteral, SyntaxKind.ColonToken]);
const ASSIGNMENT_ENDS: Kinds = new Set([SyntaxKind.EqualsToken, SyntaxKind.EqualsGreaterThanToken]);
/** The tokens after parameters or a pattern: `=>`, `=`, the body of a function or its type. */
const BINDING_ENDS: Kinds = new Set([...ASSIGNMENT_ENDS, SyntaxKind.OpenBraceToken, SyntaxKind.ColonToken]);
/** The tokens after a declaration. Without a semicolon, the next statement follows. */
const STATEMENT_ENDS: Kinds = new Set([
  undefined, SyntaxKind.SemicolonToken, SyntaxKind.CommaToken, SyntaxKind.Identifier, ...DECLARATION_KEYWORDS, SyntaxKind.ExportKeyword, SyntaxKind.FunctionKeyword,
]);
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

/** Where the value of `virtualRouteConfig` is. An inline value is in the config itself. */
export type VirtualRouteConfigReference =
  | { kind: "inline"; valueStart: number }
  /** A path that the config states, relative to the package. */
  | { kind: "path"; path: string }
  | { kind: "import"; specifier: string; exportName: string };

/** The exported name behind a local name of an import clause. */
function importedName(clause: readonly string[], localName: string): string | null {
  // The name on the left of `as` is not a local one.
  const index = clause.findLastIndex((text, position) => text === localName && clause[position + 1] !== "as");
  if (index < 0) return null;
  if (clause[index - 1] === "as") return clause[index - 2]!;
  return index === 0 ? "default" : localName;
}

interface ImportClause {
  start: number;
  /** The index of the module specifier. */
  end: number;
}

/** The clauses of `import a, { b as c } from "d"`. Other uses of the keyword bind no name. */
function importClauses(tokens: Tokens): ImportClause[] {
  return tokens.flatMap(({ kind }, index) => (
    kind === SyntaxKind.ImportKeyword && !NO_IMPORT_CLAUSE.has(kindAt(tokens, index + 1))
      ? [{ start: index + 1, end: indexAfter(tokens, index, SyntaxKind.FromKeyword) }]
      : []
  ));
}

function importReference(tokens: Tokens, clauses: readonly ImportClause[], variable: string): VirtualRouteConfigReference | undefined {
  return clauses.flatMap(({ start, end }) => {
    const exportName = importedName(tokens.slice(start, end - 1).map(({ text }) => text), variable);
    return exportName === null ? [] : [{ kind: "import" as const, specifier: tokens[end]?.value ?? "", exportName }];
  })[0];
}

/** The index of the only token of a value, which can have parentheses around it. Null when the value has more tokens. */
function onlyToken(tokens: Tokens, start: number, ends: Kinds): number | null {
  let index = start;
  while (kindAt(tokens, index) === SyntaxKind.OpenParenToken) index += 1;
  const end = index + 1 + index - start;
  const isClosed = tokens.slice(index + 1, end).every(({ kind }) => kind === SyntaxKind.CloseParenToken);
  return isClosed && ends.has(kindAt(tokens, end)) ? index : null;
}

/** 1 for an opening bracket, -1 for a closing one. */
function depthChange({ kind }: TypeScriptSyntaxToken): number {
  return Number(OPENING_BRACKETS.has(kind)) - Number(CLOSING_BRACKETS.has(kind));
}

/** The kinds of the tokens right after each pair of brackets around a token. */
function kindsAfterBrackets(tokens: Tokens, index: number): Array<SyntaxKind | undefined> {
  const after: Array<SyntaxKind | undefined> = [];
  let depth = 0;
  for (let position = index + 1; position < tokens.length; position += 1) {
    depth += depthChange(tokens[position]!);
    if (depth >= 0) continue;
    after.push(kindAt(tokens, position + 1));
    depth = 0;
  }
  return after;
}

/** Whether a name can be that of a parameter or a pattern, or gets a value: `(a) =>`, `const { b: a } = c`, `a = b`. */
function canBind(tokens: Tokens, index: number): boolean {
  return ASSIGNMENT_ENDS.has(kindAt(tokens, index + 1)) || kindsAfterBrackets(tokens, index).some((kind) => BINDING_ENDS.has(kind));
}

/** Whether a constant can have another value at a place that reads it. */
function isRedeclared(tokens: Tokens, declaration: number, use: number): boolean {
  return tokens.some(({ text }, index) => (
    text === tokens[declaration]!.text && index !== declaration && index !== use && canBind(tokens, index)
  ));
}

/** The string literal that a declaration such as `const a = "b"` gives a variable. */
function declaredLiteral(tokens: Tokens, declaration: number): ExportedTanStackRoute["literal"] {
  if (kindAt(tokens, declaration - 1) !== SyntaxKind.ConstKeyword || kindAt(tokens, declaration + 1) !== SyntaxKind.EqualsToken) return null;
  const value = onlyToken(tokens, declaration + 2, STATEMENT_ENDS);
  return value === null ? null : literalOf(tokens[value]);
}

/** The string literal that the constant at an index stands for. */
function constantLiteral(tokens: Tokens, use: number): ExportedTanStackRoute["literal"] {
  const declaration = declarationIndexOf(tokens, tokens[use]!.text);
  return declaration === null || isRedeclared(tokens, declaration, use) ? null : declaredLiteral(tokens, declaration);
}

function configuredValue(tokens: Tokens, clauses: readonly ImportClause[], start: number): VirtualRouteConfigReference | undefined {
  const index = onlyToken(tokens, start, VALUE_ENDS);
  if (index === null) return undefined;
  const path = literalOf(tokens[index]) ?? constantLiteral(tokens, index);
  return path ? { kind: "path", path: path.value } : importReference(tokens, clauses, tokens[index]!.text);
}

/** Whether the innermost brackets around a token are braces. */
function isInBraces(tokens: Tokens, index: number): boolean {
  let depth = 0;
  const opening = tokens.slice(0, index).findLast((token) => {
    depth += depthChange(token);
    return depth > 0;
  });
  return opening?.kind === SyntaxKind.OpenBraceToken;
}

/** Whether a name is that of a property, and not an argument, an element or a branch of a condition. */
function isPropertyName(tokens: Tokens, index: number): boolean {
  return PROPERTY_SEPARATORS.has(kindAt(tokens, index - 1)) && PROPERTY_NAME_FOLLOWERS.has(kindAt(tokens, index + 1)) && isInBraces(tokens, index);
}

/** The property name, which can have quotes. */
const VIRTUAL_ROUTE_CONFIG = /^(["']?)virtualRouteConfig\1$/u;

/** Finds the values of `virtualRouteConfig` in a config file from its tokens. */
export function readVirtualRouteConfigs(source: string): VirtualRouteConfigReference[] {
  if (!source.includes("virtualRouteConfig")) return [];
  const tokens = scanTypeScriptSyntaxTokens(source);
  const clauses = importClauses(tokens);
  const isImported = (index: number): boolean => clauses.some(({ start, end }) => index >= start && index < end);
  return tokens
    .flatMap(({ text }, index) => (VIRTUAL_ROUTE_CONFIG.test(text) && !isImported(index) ? [index] : []))
    .filter((property) => isPropertyName(tokens, property))
    .map((property) => (kindAt(tokens, property + 1) === SyntaxKind.ColonToken ? property + 2 : property))
    // A file that is being edited can end before the value.
    .filter((valueIndex) => valueIndex < tokens.length)
    .map((valueIndex) => configuredValue(tokens, clauses, valueIndex) ?? { kind: "inline", valueStart: tokens[valueIndex]!.start });
}

/** A later line of a block comment that does not start with `*`, such as code. */
const UNSTARRED_LINE = /\n(?![ \t]*\*)/u;

/**
 * Whether a block comment can be the scanner's misreading of a regular
 * expression such as `/\/*$/`. Such a comment has no end, or ends with the next
 * real one, whose start it then holds. It follows the start of the expression or
 * of a string on its line, or it holds code on a later line. A comment that only
 * quotes a glob seldom does either.
 */
function canBeMisread({ start, text, unterminated }: TypeScriptSyntaxToken, source: string): boolean {
  if (unterminated || !text.includes("/*", 2)) return unterminated;
  const before = source.slice(source.lastIndexOf("\n", start) + 1, start);
  return /["'/`]/u.test(before) || UNSTARRED_LINE.test(text);
}

/** The comments of a file, except those that can be misread code. */
export function scanCertainComments(source: string, jsx: boolean): TypeScriptSyntaxToken[] {
  return scanTypeScriptSyntaxTokensWithTrivia(source, jsx).filter((token) => (
    token.kind === SyntaxKind.SingleLineCommentTrivia
    || (token.kind === SyntaxKind.MultiLineCommentTrivia && !canBeMisread(token, source))
  ));
}
