import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens, scanTypeScriptSyntaxTokensWithTrivia, type TypeScriptSyntaxToken } from "./imports";

export type Tokens = readonly TypeScriptSyntaxToken[];
export type Kinds = ReadonlySet<SyntaxKind | undefined>;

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

// Earlier TanStack Start versions export the server half of a route as `ServerRoute`, or an API route as `APIRoute`.
export const ROUTE_EXPORT_NAMES: readonly string[] = ["Route", "ServerRoute", "APIRoute"];
const ROUTE_FACTORIES: ReadonlySet<string> = new Set([
  "createFileRoute", "createLazyFileRoute", "createServerFileRoute", "createAPIFileRoute",
  "createRoute", "createRootRoute", "createRootRouteWithContext",
  // The first releases have classes: `new FileRoute("/posts").createRoute({})`.
  "FileRoute", "RootRoute", "rootRouteWithContext",
]);
const DECLARATION_KEYWORDS: Kinds = new Set([SyntaxKind.ConstKeyword, SyntaxKind.LetKeyword, SyntaxKind.VarKeyword]);
const VALUE_ENDS: Kinds = new Set([SyntaxKind.CommaToken, SyntaxKind.CloseBraceToken]);
export const PROPERTY_SEPARATORS: Kinds = new Set([SyntaxKind.OpenBraceToken, SyntaxKind.CommaToken]);
const BRACKET_DEPTH: ReadonlyMap<SyntaxKind | undefined, 1 | -1> = new Map([
  [SyntaxKind.OpenBraceToken, 1], [SyntaxKind.OpenBracketToken, 1], [SyntaxKind.OpenParenToken, 1],
  [SyntaxKind.CloseBraceToken, -1], [SyntaxKind.CloseBracketToken, -1], [SyntaxKind.CloseParenToken, -1],
]);
/** What ends a line in JavaScript. */
const LINE_BREAK = /[\n\r\u2028\u2029]/u;
const TYPE_JOINERS: Kinds = new Set([
  SyntaxKind.ColonToken, SyntaxKind.DotToken, SyntaxKind.BarToken, SyntaxKind.AmpersandToken, SyntaxKind.EqualsGreaterThanToken, SyntaxKind.LessThanToken,
]);
/** The words in front of a type. They can also start a statement, such as `import.meta.options = ...`. */
const TYPE_OPERATORS: Kinds = new Set([SyntaxKind.TypeOfKeyword, SyntaxKind.KeyOfKeyword, SyntaxKind.ReadonlyKeyword, SyntaxKind.ImportKeyword]);
const ANGLE_DEPTH: ReadonlyMap<SyntaxKind | undefined, 1 | -1> = new Map([[SyntaxKind.LessThanToken, 1], [SyntaxKind.GreaterThanToken, -1]]);
/** The tokens after `import` in `import.meta`, `import("a")`, `import "a"` and the property `import: false`. */
const NO_IMPORT_CLAUSE: Kinds = new Set([SyntaxKind.DotToken, SyntaxKind.OpenParenToken, SyntaxKind.StringLiteral, SyntaxKind.ColonToken]);
const STRING_KINDS: Kinds = new Set([SyntaxKind.StringLiteral, SyntaxKind.NoSubstitutionTemplateLiteral]);

export function kindAt(tokens: Tokens, index: number): SyntaxKind | undefined {
  return tokens[index]?.kind;
}

/** The index after the next token of a kind, or after the end of the file. */
export function indexAfter(tokens: Tokens, from: number, kind: SyntaxKind): number {
  const next = tokens.findIndex((token, index) => index >= from && token.kind === kind);
  return (next < 0 ? tokens.length : next) + 1;
}

export function declarationIndexOf(tokens: Tokens, variable: string): number | null {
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

export function literalOf(token: TypeScriptSyntaxToken | undefined): ExportedTanStackRoute["literal"] {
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

/** Where the value of `virtualRouteConfig` is. An inline value is in the config itself, when its AST has a property there. */
export type VirtualRouteConfigReference =
  | { kind: "inline"; valueStart: number }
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
export function importClauses(tokens: Tokens): ImportClause[] {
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
function onlyToken(tokens: Tokens, start: number): number | null {
  let index = start;
  while (kindAt(tokens, index) === SyntaxKind.OpenParenToken) index += 1;
  const end = index + 1 + index - start;
  const isClosed = tokens.slice(index + 1, end).every(({ kind }) => kind === SyntaxKind.CloseParenToken);
  return isClosed && VALUE_ENDS.has(kindAt(tokens, end)) ? index : null;
}

/** The indexes of the brackets that open around a token, from the inside out. */
function enclosingIndexes(tokens: Tokens, index: number): number[] {
  const openers: number[] = [];
  let depth = 0;
  for (let position = index - 1; position >= 0; position -= 1) {
    depth += BRACKET_DEPTH.get(kindAt(tokens, position)) ?? 0;
    if (depth > openers.length) openers.push(position);
  }
  return openers;
}

/** The index of the keyword in `const name: Type = { ... }`, from that of the brace. Null when the brace opens anything else, or a later variable of the declaration. */
function declarationOf(source: string, tokens: Tokens, opener: number): number | null {
  if (kindAt(tokens, opener - 1) !== SyntaxKind.EqualsToken) return null;
  const keyword = tokens.slice(0, opener).findLastIndex(({ kind }) => DECLARATION_KEYWORDS.has(kind));
  const type = tokens.slice(keyword + 2, opener - 1);
  return type.length === 0 || isOneType(source, type) ? keyword : null;
}

/** Whether a type has to go on behind a token. The `readonly` of `flags.readonly` is only a name. */
function awaitsType(type: Tokens, index: number): boolean {
  const kind = kindAt(type, index);
  return TYPE_JOINERS.has(kind) || (TYPE_OPERATORS.has(kind) && kindAt(type, index - 1) !== SyntaxKind.DotToken);
}

/** Whether a token without brackets around it continues a type such as `Partial<Options>["router"] & base.Config[]`. A statement without a semicolon before it can start with any other one, also with a bracket on a new line. */
function continuesType(source: string, type: Tokens, index: number): boolean {
  const { kind, start } = type[index]!;
  const isTypeSuffix = kind === SyntaxKind.OpenBracketToken && !LINE_BREAK.test(source.slice(type[index - 1]!.end, start));
  return isTypeSuffix || TYPE_JOINERS.has(kind) || awaitsType(type, index - 1);
}

/** How many brackets are open behind each token of a type. */
function typeDepths(type: Tokens): number[] {
  let depth = 0;
  return type.map(({ kind }) => {
    depth += BRACKET_DEPTH.get(kind) ?? ANGLE_DEPTH.get(kind) ?? 0;
    return depth;
  });
}

/** Whether the tokens between the name of a variable and its `=` are one type. */
function isOneType(source: string, type: Tokens): boolean {
  const depths = typeDepths(type);
  const isType = depths.every((depth, index) => depth >= 0 && (index === 0 || depths[index - 1]! > 0 || continuesType(source, type, index)));
  return isType && depths.at(-1) === 0 && kindAt(type, 0) === SyntaxKind.ColonToken;
}

/** Whether a brace opens the object of a variable, and nothing else in the file has its name. */
function isUnusedObject(source: string, tokens: Tokens, opener: number): boolean {
  const keyword = declarationOf(source, tokens, opener);
  if (keyword === null || kindAt(tokens, keyword - 1) === SyntaxKind.ExportKeyword) return false;
  return tokens.filter(({ text }) => text === tokens[keyword + 1]!.text).length === 1;
}

/** Whether the scanner surely misread a regular expression such as `/\{/`. It can then hide the use of a variable or the end of an object. */
const isMisread = (tokens: Tokens): boolean => (
  tokens.some(({ unterminated }) => unterminated) || tokens.reduce((depth, { kind }) => depth + (BRACKET_DEPTH.get(kind) ?? 0), 0) !== 0
);

/** Whether a property is in an object that nothing uses. One inside of a call or a list can still reach the plugin. */
function isInUnusedObject(source: string, tokens: Tokens, property: number): boolean {
  const openers = enclosingIndexes(tokens, property);
  const other = openers.findIndex((opener) => kindAt(tokens, opener) !== SyntaxKind.OpenBraceToken);
  return openers.slice(0, other < 0 ? openers.length : other).some((opener) => isUnusedObject(source, tokens, opener));
}

/** Whether the innermost brackets around a token are braces. */
const isInBraces = (tokens: Tokens, index: number): boolean => kindAt(tokens, enclosingIndexes(tokens, index)[0] ?? -1) === SyntaxKind.OpenBraceToken;

/** Whether a name can be that of a property. A string can only be one in front of a colon. */
function canNameProperty(tokens: Tokens, index: number): boolean {
  const next = kindAt(tokens, index + 1);
  return next === SyntaxKind.ColonToken || (VALUE_ENDS.has(next) && kindAt(tokens, index) === SyntaxKind.Identifier);
}

/** Whether a name is surely that of a property, and not an argument, an element, or a branch of a condition. */
function isCertainProperty(tokens: Tokens, index: number): boolean {
  const before = kindAt(tokens, index - 1);
  if (kindAt(tokens, index + 1) === SyntaxKind.ColonToken) return before !== SyntaxKind.QuestionToken;
  return PROPERTY_SEPARATORS.has(before) && isInBraces(tokens, index);
}

/** The file that a value names. Undefined when the AST has to tell what the value is. */
function configuredFile(tokens: Tokens, clauses: readonly ImportClause[], start: number): VirtualRouteConfigReference | undefined {
  const index = onlyToken(tokens, start);
  if (index === null) return undefined;
  const path = literalOf(tokens[index]);
  return path ? { kind: "path", path: path.value } : importReference(tokens, clauses, tokens[index]!.text);
}

/** The index of the value of a property. That of `{ name }` is the name itself. */
function valueIndexOf(tokens: Tokens, property: number): number {
  return kindAt(tokens, property + 1) === SyntaxKind.ColonToken ? property + 2 : property;
}

function configuredValue(tokens: Tokens, clauses: readonly ImportClause[], property: number): VirtualRouteConfigReference {
  const index = valueIndexOf(tokens, property);
  const file = isCertainProperty(tokens, property) ? configuredFile(tokens, clauses, index) : undefined;
  return file ?? { kind: "inline", valueStart: tokens[index]!.start };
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
    .filter((property) => canNameProperty(tokens, property))
    .filter((property) => isMisread(tokens) || !isInUnusedObject(source, tokens, property))
    // In `virtualRouteConfig: virtualRouteConfig`, the second name is the value of the first one.
    .filter((property) => kindAt(tokens, property - 1) !== SyntaxKind.ColonToken)
    // A file that is being edited can end before the value.
    .filter((property) => valueIndexOf(tokens, property) < tokens.length)
    .map((property) => configuredValue(tokens, clauses, property));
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
