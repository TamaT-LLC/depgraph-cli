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
/** The tokens after `import` in `import.meta`, `import("a")`, `import "a"` and the property `import: false`. */
const NO_IMPORT_CLAUSE: Kinds = new Set([SyntaxKind.DotToken, SyntaxKind.OpenParenToken, SyntaxKind.StringLiteral, SyntaxKind.ColonToken]);
const COMMENT_KINDS: Kinds = new Set([SyntaxKind.SingleLineCommentTrivia, SyntaxKind.MultiLineCommentTrivia]);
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
  | { kind: "inline" }
  /** A value of a JSON config that is no path. */
  | { kind: "unreadable" }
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

function configuredValue(tokens: Tokens, clauses: readonly ImportClause[], valueIndex: number): VirtualRouteConfigReference | undefined {
  if (!VALUE_ENDS.has(kindAt(tokens, valueIndex + 1))) return undefined;
  const path = literalOf(tokens[valueIndex]);
  return path ? { kind: "path", path: path.value } : importReference(tokens, clauses, tokens[valueIndex]!.text);
}

const OPENERS: Kinds = new Set([SyntaxKind.OpenBraceToken, SyntaxKind.OpenParenToken, SyntaxKind.OpenBracketToken]);
const CLOSERS: Kinds = new Set([SyntaxKind.CloseBraceToken, SyntaxKind.CloseParenToken, SyntaxKind.CloseBracketToken]);

/** The first bracket around a position, among the tokens in reading order from it. */
function enclosingBracket(tokens: Tokens, inner: Kinds, outer: Kinds): TypeScriptSyntaxToken | undefined {
  let depth = 0;
  return tokens.find(({ kind }) => {
    if (inner.has(kind)) depth += 1;
    else if (outer.has(kind)) depth -= 1;
    return depth < 0;
  });
}

/** Whether `{ name }` around a name is an object, and no call `f(name)` and no pattern `const { name } = value`. */
function isShorthand(tokens: Tokens, index: number): boolean {
  if (enclosingBracket(tokens.slice(0, index).toReversed(), CLOSERS, OPENERS)?.kind !== SyntaxKind.OpenBraceToken) return false;
  const end = enclosingBracket(tokens.slice(index + 1), OPENERS, CLOSERS);
  return kindAt(tokens, tokens.indexOf(end!) + 1) !== SyntaxKind.EqualsToken;
}

/** The indexes of the values of a property in a config. That of `{ name }` is the name itself. */
function propertyValues(tokens: Tokens, clauses: readonly ImportClause[], name: string): number[] {
  const names: ReadonlySet<string> = new Set([name, `"${name}"`, `'${name}'`]);
  const isImported = (index: number): boolean => clauses.some(({ start, end }) => index >= start && index < end);
  return tokens
    .flatMap(({ text }, index) => (names.has(text) && !isImported(index) ? [index] : []))
    .filter((property) => PROPERTY_NAME_FOLLOWERS.has(kindAt(tokens, property + 1)))
    .map((property) => (kindAt(tokens, property + 1) === SyntaxKind.ColonToken ? property + 2 : property))
    .filter((valueIndex) => !names.has(tokens[valueIndex]?.text ?? "") || isShorthand(tokens, valueIndex));
}

/** Finds the values of `virtualRouteConfig` in a config file from its tokens. */
export function readVirtualRouteConfigs(source: string): VirtualRouteConfigReference[] {
  if (!source.includes("virtualRouteConfig")) return [];
  const tokens = scanTypeScriptSyntaxTokens(source);
  const clauses = importClauses(tokens);
  return propertyValues(tokens, clauses, "virtualRouteConfig")
    .map((valueIndex) => configuredValue(tokens, clauses, valueIndex) ?? { kind: "inline" });
}

const STRING_ENDS: Kinds = new Set([...VALUE_ENDS, SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword]);

function stringAt(tokens: Tokens, index: number): string | null {
  const string = literalOf(tokens[index]);
  return string && STRING_ENDS.has(kindAt(tokens, index + 1)) ? string.value : null;
}

/** Reads a string setting of a config file: null when it is no literal, and undefined when the file does not state it. */
export function readStringSetting(source: string, name: string): string | null | undefined {
  if (!source.includes(name)) return undefined;
  const tokens = scanTypeScriptSyntaxTokens(source);
  const values = propertyValues(tokens, importClauses(tokens), name).map((valueIndex) => stringAt(tokens, valueIndex));
  // A parameter or a destructured variable can have the name too.
  return values.find((value) => value !== null) ?? values[0];
}

/**
 * The comments of a file, except those that can be the scanner's misreading of
 * a regular expression such as `/\/*$/`. Such a comment has no end, or ends
 * with the next real one and so holds the start of that.
 */
export function scanCertainComments(source: string, jsx: boolean): TypeScriptSyntaxToken[] {
  return scanTypeScriptSyntaxTokensWithTrivia(source, jsx)
    .filter(({ kind, text, unterminated }) => COMMENT_KINDS.has(kind) && !unterminated && !text.includes("/*", 2));
}
