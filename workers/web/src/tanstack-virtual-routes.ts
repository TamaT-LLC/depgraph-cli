import path from "node:path";
import {
  isArrayLiteralExpression,
  isAsExpression,
  isCallExpression,
  isExportAssignment,
  isExportDeclaration,
  isIdentifier,
  isImportDeclaration,
  isNamedExports,
  isNamedImports,
  isObjectLiteralExpression,
  isSatisfiesExpression,
  isSpreadElement,
  isStringLiteral,
  isVariableStatement,
  type CallExpression,
  type Expression,
  type NamedExportBindings,
  type Node,
  type SourceFile,
  type Statement,
  SyntaxKind,
} from "typescript/unstable/ast";
import { literal, propertyExpression, unwrap, visit } from "./tanstack-ast";

const BUILDER_MODULE = "@tanstack/virtual-file-routes";

/** A file that holds a tree of virtual routes. */
export interface VirtualRouteSource {
  relativePath: string;
  /** The exports that can hold the tree, the preferred one first. None when a `virtualRouteConfig` property holds it. */
  exportNames: readonly string[];
  /** The directories that the `file` of a route can be relative to. */
  routesDirectories: readonly string[];
}

export interface VirtualRouteFile {
  path: string;
  node: Node;
}

/** Where a route is in the tree, without the base path. */
interface VirtualRoutePosition {
  routeId: string;
  /** Only a layout is left out of the URL. An underscore or a parenthesis in a path is part of it. */
  url: string;
}

export interface VirtualRoute extends VirtualRoutePosition {
  type: "root" | "route" | "layout" | "index";
  file: VirtualRouteFile | null;
  node: Node;
  children: VirtualRoute[];
}

interface UnreadablePart {
  node: Node;
  subject: string;
}

export interface VirtualRouteTree {
  routes: VirtualRoute[];
  unreadable: UnreadablePart[];
}

/** The parts of a route before they are read. A builder call and an object literal give the same parts. */
interface RouteParts {
  type: string | null;
  id?: Expression | null | undefined;
  path?: Expression | null | undefined;
  file?: Expression | null | undefined;
  children?: Expression | null | undefined;
}

interface VirtualRouteReader {
  constants: ReadonlyMap<string, Expression>;
  /** Imported names of the builder functions, by local name. */
  builders: ReadonlyMap<string, string>;
  /** Collects what stays unknown. */
  unreadable: UnreadablePart[];
}

function topLevelConstants(sourceFile: SourceFile): Map<string, Expression> {
  return new Map(sourceFile.statements
    .filter(isVariableStatement)
    .flatMap(({ declarationList }) => [...declarationList.declarations])
    .flatMap(({ name, initializer }) => (isIdentifier(name) && initializer ? [[name.text, initializer] as const] : [])));
}

function builderBindings(sourceFile: SourceFile): Map<string, string> {
  return new Map(sourceFile.statements
    .filter(isImportDeclaration)
    .filter(({ moduleSpecifier }) => isStringLiteral(moduleSpecifier) && moduleSpecifier.text === BUILDER_MODULE)
    .map(({ importClause }) => importClause?.namedBindings)
    .flatMap((bindings) => (bindings && isNamedImports(bindings) ? [...bindings.elements] : []))
    .map(({ name, propertyName: imported }) => [name.text, (imported ?? name).text] as const));
}

/** `[exported name, local name]` of the constants that a statement exports. */
function exportedConstants(statement: Statement): Array<[string, string]> {
  if (!isVariableStatement(statement) || !statement.modifiers?.some(({ kind }) => kind === SyntaxKind.ExportKeyword)) return [];
  return statement.declarationList.declarations.flatMap(({ name }) => (isIdentifier(name) ? [[name.text, name.text]] : []));
}

/** The clause of `export { a as b }`. A name that another module gives has no expression here. */
function localExportClause(statement: Statement): NamedExportBindings | undefined {
  return isExportDeclaration(statement) && !statement.moduleSpecifier ? statement.exportClause : undefined;
}

function listedExports(statement: Statement): Array<[string, string]> {
  const clause = localExportClause(statement);
  return clause && isNamedExports(clause)
    ? clause.elements.map(({ name, propertyName: local }) => [name.text, (local ?? name).text])
    : [];
}

/** The expressions that a file exports, by exported name. */
function exportedExpressions({ statements }: SourceFile, { constants }: VirtualRouteReader): Map<string, Expression> {
  const defaults = statements.filter(isExportAssignment).map(({ expression }) => ["default", expression] as const);
  const named = statements
    .flatMap((statement) => [...exportedConstants(statement), ...listedExports(statement)])
    .flatMap(([exportedName, localName]) => {
      const expression = constants.get(localName);
      return expression ? [[exportedName, expression] as const] : [];
    });
  return new Map([...defaults, ...named]);
}

function configuredExpressions(sourceFile: SourceFile): Expression[] {
  const configured: Expression[] = [];
  visit(sourceFile, (node) => {
    const value = isObjectLiteralExpression(node) ? propertyExpression(node, "virtualRouteConfig") : null;
    if (value) configured.push(value);
  });
  return configured;
}

function withoutTypes(expression: Expression): Expression {
  const value = unwrap(expression);
  return isAsExpression(value) || isSatisfiesExpression(value) ? withoutTypes(value.expression) : value;
}

/** Follows constants of the same file to the value of an expression. */
function resolvedValue(expression: Expression, { constants }: VirtualRouteReader): Expression {
  const seen = new Set<string>();
  let value = withoutTypes(expression);
  while (isIdentifier(value) && !seen.has(value.text)) {
    const constant = constants.get(value.text);
    if (!constant) break;
    seen.add(value.text);
    value = withoutTypes(constant);
  }
  return value;
}

/** The builder that a call names, or an empty string. */
function calledBuilder({ expression }: CallExpression, { builders }: VirtualRouteReader): string {
  return isIdentifier(expression) ? builders.get(expression.text) ?? "" : "";
}

/** Reads the arguments of each builder. */
const PARTS_BY_BUILDER = new Map<string, (args: ReadonlyArray<Expression | undefined>) => RouteParts>([
  ["rootRoute", ([file, children]) => ({ type: "root", file, children })],
  ["index", ([file]) => ({ type: "index", file })],
  ["physical", () => ({ type: "physical" })],
  ["route", ([routePath, file, children]) => ({ type: "route", path: routePath, file, children })],
  ["layout", ([id, file, children]) => ({ type: "layout", id, file, children })],
]);
/** The index of the argument that `route(path, children)` and `layout(file, children)` leave out. */
const OMITTED_ARGUMENT = new Map([["route", 1], ["layout", 0]]);

function builderArguments(call: CallExpression, builder: string, reader: VirtualRouteReader): Array<Expression | undefined> {
  const second = call.arguments[1];
  const omitted = second && isArrayLiteralExpression(resolvedValue(second, reader)) ? OMITTED_ARGUMENT.get(builder) : undefined;
  return omitted === undefined ? [...call.arguments] : [...call.arguments.slice(0, omitted), undefined, ...call.arguments.slice(omitted)];
}

function partsOfCall(call: CallExpression, reader: VirtualRouteReader): RouteParts | null {
  const builder = calledBuilder(call, reader);
  return PARTS_BY_BUILDER.get(builder)?.(builderArguments(call, builder, reader)) ?? null;
}

function partsOfRoute(value: Expression, reader: VirtualRouteReader): RouteParts | null {
  if (isCallExpression(value)) return partsOfCall(value, reader);
  if (!isObjectLiteralExpression(value)) return null;
  const part = (name: string): Expression | null => propertyExpression(value, name);
  return { type: literal(part("type")), id: part("id"), path: part("path"), file: part("file"), children: part("children") };
}

function readText(expression: Expression | null | undefined, subject: string, reader: VirtualRouteReader): string | null {
  if (!expression) return null;
  const text = literal(resolvedValue(expression, reader));
  if (text === null) reader.unreadable.push({ node: expression, subject });
  return text;
}

function readFile({ file }: RouteParts, reader: VirtualRouteReader): VirtualRouteFile | null {
  const text = readText(file, "a file", reader);
  return text === null ? null : { path: text, node: file! };
}

/** The generator names a layout without an ID after its file, and starts the ID with an underscore. */
function layoutSegment(id: Expression | null | undefined, file: VirtualRouteFile | null, reader: VirtualRouteReader): string | null {
  const name = id ? readText(id, "a layout ID", reader) : file && path.posix.parse(file.path).name;
  return name && `_${name.replace(/^_/u, "")}`;
}

function childSegment(parts: RouteParts, file: VirtualRouteFile | null, reader: VirtualRouteReader): string | null {
  switch (parts.type) {
    case "index": return "";
    case "route": return readText(parts.path, "a path", reader);
    case "layout": return layoutSegment(parts.id, file, reader);
    default: return null;
  }
}

function joinPath(parent: string, segment: string): string {
  // Brackets escape a character that has a meaning in a file name.
  const name = segment.replace(/^\//u, "").replace(/\[([^\]]*)\]/gu, "$1");
  return `${parent.replace(/\/$/u, "")}/${name}`;
}

/** Only a root is at the top of a tree. */
function rootPosition({ type }: RouteParts): VirtualRoutePosition | null {
  return type === "root" ? { routeId: "/", url: "/" } : null;
}

function childPosition(
  parts: RouteParts,
  parent: VirtualRoutePosition,
  file: VirtualRouteFile | null,
  reader: VirtualRouteReader,
): VirtualRoutePosition | null {
  const segment = childSegment(parts, file, reader);
  if (segment === null) return null;
  return {
    routeId: joinPath(parent.routeId, segment),
    url: parts.type === "layout" ? parent.url : joinPath(parent.url, segment),
  };
}

function routeFromParts(
  value: Expression,
  parts: RouteParts,
  parent: VirtualRoutePosition | null,
  ancestors: readonly Node[],
  reader: VirtualRouteReader,
): VirtualRoute | null {
  const file = readFile(parts, reader);
  const position = parent ? childPosition(parts, parent, file, reader) : rootPosition(parts);
  return position && {
    type: parts.type as VirtualRoute["type"],
    ...position,
    file,
    node: value,
    children: parts.children ? readRoutes(parts.children, position, ancestors, reader) : [],
  };
}

/** Null when the value is no route that can be read. */
function routesFromValue(
  value: Expression,
  parent: VirtualRoutePosition | null,
  ancestors: readonly Node[],
  reader: VirtualRouteReader,
): VirtualRoute[] | null {
  const parts = partsOfRoute(value, reader);
  if (parts === null) return null;
  // The files of a physical directory name their own route IDs, and are file routes.
  if (parts.type === "physical") return [];
  const route = routeFromParts(value, parts, parent, [...ancestors, value], reader);
  return route && [route];
}

function readRoute(
  expression: Expression,
  parent: VirtualRoutePosition | null,
  ancestors: readonly Node[],
  reader: VirtualRouteReader,
): VirtualRoute[] {
  const rejected = reader.unreadable.length;
  const value = resolvedValue(expression, reader);
  const routes = ancestors.includes(value) ? null : routesFromValue(value, parent, ancestors, reader);
  if (routes) return routes;
  if (reader.unreadable.length === rejected) reader.unreadable.push({ node: expression, subject: "a route" });
  return [];
}

function readRoutes(expression: Expression, parent: VirtualRoutePosition, ancestors: readonly Node[], reader: VirtualRouteReader): VirtualRoute[] {
  const value = resolvedValue(expression, reader);
  if (!isArrayLiteralExpression(value) || ancestors.includes(value)) {
    reader.unreadable.push({ node: expression, subject: "a list of routes" });
    return [];
  }
  const within = [...ancestors, value];
  return value.elements.flatMap((element) => (
    isSpreadElement(element)
      ? readRoutes(element.expression, parent, within, reader)
      : readRoute(element, parent, within, reader)
  ));
}

function treeExpressions(sourceFile: SourceFile, exportNames: readonly string[], reader: VirtualRouteReader): Expression[] {
  if (exportNames.length === 0) return configuredExpressions(sourceFile);
  const exported = exportedExpressions(sourceFile, reader);
  return exportNames.flatMap((name) => exported.get(name) ?? []).slice(0, 1);
}

/**
 * Reads the virtual routes of a file from literals, constants of the same file
 * and the builders of `@tanstack/virtual-file-routes`. It runs no project
 * code: `unreadable` lists what stays unknown.
 */
export function readVirtualRoutes(sourceFile: SourceFile, { exportNames }: VirtualRouteSource): VirtualRouteTree {
  const reader: VirtualRouteReader = { constants: topLevelConstants(sourceFile), builders: builderBindings(sourceFile), unreadable: [] };
  const expressions = treeExpressions(sourceFile, exportNames, reader);
  const { unreadable } = reader;
  if (expressions.length === 0) unreadable.push({ node: sourceFile.statements[0] ?? sourceFile, subject: "an export" });
  const routes = expressions.flatMap((expression) => readRoute(expression, null, [], reader));
  return { routes, unreadable };
}
