import path from "node:path";
import {
  isArrayLiteralExpression,
  isAsExpression,
  isBinaryExpression,
  isBindingElement,
  isCallExpression,
  isElementAccessExpression,
  isExportAssignment,
  isExportDeclaration,
  isIdentifier,
  isNamedExports,
  isNonNullExpression,
  isObjectLiteralExpression,
  isParameterDeclaration,
  isPropertyAccessExpression,
  isSpreadAssignment,
  isSatisfiesExpression,
  isSpreadElement,
  isVariableDeclaration,
  isVariableStatement,
  type ArrayLiteralExpression,
  type BinaryExpression,
  type BindingElement,
  type CallExpression,
  type ElementAccessExpression,
  type Expression,
  type Node,
  type NonNullExpression,
  type ObjectLiteralExpression,
  type ParameterDeclaration,
  type PropertyAccessExpression,
  type SourceFile,
  type Statement,
  type VariableDeclaration,
  NodeFlags,
  SyntaxKind,
} from "typescript/unstable/ast";
import { literal, namedImports, propertyExpression, unwrap, visit } from "./tanstack-ast";

/** A segment such as `/(auth)`. */
const ROUTE_GROUP = /(?:^|\/)\([^/]+\)(?=\/|$)/gu;
/** A directory outside the routes directory, or one that starts with the prefix of ignored files. */
const IGNORED_MOUNT = /^\.\.|(?:^|\/)-/u;
const MAX_LIST_ELEMENTS = 20_000;
/** How many lists and routes can be around a route. The stack of the worker overflows at some thousands. */
const MAX_DEPTH = 200;
/** The methods that change which elements an array has. */
const ARRAY_CHANGES = new Set(["push", "unshift", "splice", "pop", "shift", "fill", "copyWithin"]);
const BUILDER_MODULES = new Set(["@tanstack/virtual-file-routes"]);

type AccessExpression = PropertyAccessExpression | ElementAccessExpression | NonNullExpression;

/** A file that holds a tree of virtual routes. */
export interface VirtualRouteSource {
  relativePath: string;
  /** The exports that can hold the tree, the preferred one first, or the offset of the `virtualRouteConfig` value that holds it. */
  tree: { exportNames: readonly string[] } | { valueStart: number };
  /** The directories that the `file` of a route can be relative to. */
  routesDirectories: readonly string[];
  basePath: string;
}

export interface VirtualRouteFile {
  path: string;
  node: Node;
}

/** Where a route is in the tree, without the base path. */
interface VirtualRoutePosition {
  routeId: string;
  /** Leaves out layouts and groups such as `(auth)`. An underscore in a path is part of it. */
  url: string;
  /** Adds nothing to the URL, so nothing navigates to the route. */
  isPathless: boolean;
}

export interface VirtualRoute extends VirtualRoutePosition {
  type: "root" | "route" | "layout" | "index";
  file: VirtualRouteFile | null;
  node: Node;
  children: VirtualRoute[];
}

interface VirtualRouteProblem {
  node: Node;
  /** Completes a sentence about the config, such as "mounts a directory outside its routes directory". */
  message: string;
}

export interface VirtualRouteTree {
  routes: VirtualRoute[];
  problems: VirtualRouteProblem[];
}

/** The parts of a route before they are read. A builder call and an object literal give the same parts. */
interface RouteParts {
  type: string | null;
  id?: Expression | null | undefined;
  path?: Expression | null | undefined;
  file?: Expression | null | undefined;
  children?: Expression | null | undefined;
  /** The directory of a `physical` mount. */
  directory?: Expression | null | undefined;
}

interface VirtualRouteReader {
  constants: ReadonlyMap<string, Expression>;
  /** Imported names of the builder functions, by local name. */
  builders: ReadonlyMap<string, string>;
  /** How many more list elements are read. A few lists that use each other can state millions of routes. */
  remaining: number;
  /** Collects what stays out of the tree. */
  problems: VirtualRouteProblem[];
}

const isAccess = (node: Node): node is AccessExpression => (
  isPropertyAccessExpression(node) || isElementAccessExpression(node) || isNonNullExpression(node)
);

/** The variable at the start of `routes.children.push`. */
function rootVariable(node: Node): string[] {
  const value = withoutTypes(node as Expression);
  // `(routes.children ??= []).push`
  if (isAssignment(value)) return rootVariable(value.left);
  if (isAccess(value)) return rootVariable(value.expression);
  return isIdentifier(value) ? [value.text] : [];
}

const isAssignment = (node: Node): node is BinaryExpression => (
  isBinaryExpression(node) && node.operatorToken.kind >= SyntaxKind.FirstAssignment && node.operatorToken.kind <= SyntaxKind.LastAssignment
);

/** The property that `routes.push` or `routes["push"]` names. */
function accessedProperty(node: PropertyAccessExpression | ElementAccessExpression): string | null {
  return isPropertyAccessExpression(node) ? node.name.text : literal(node.argumentExpression);
}

const changesArray = (node: Node): node is PropertyAccessExpression | ElementAccessExpression => (
  (isPropertyAccessExpression(node) || isElementAccessExpression(node)) && ARRAY_CHANGES.has(accessedProperty(node) ?? "")
);

/** The variable that `routes.push(a)` or `routes.children = [a]` changes. */
function changedVariable(node: Node): string[] {
  if (isAssignment(node)) return rootVariable(node.left);
  return changesArray(node) ? rootVariable(node.expression) : [];
}

const isDeclaration = (node: Node): node is VariableDeclaration | ParameterDeclaration | BindingElement => (
  isVariableDeclaration(node) || isParameterDeclaration(node) || isBindingElement(node)
);

function declaredVariable(node: Node): string[] {
  return isDeclaration(node) && node.name && isIdentifier(node.name) ? [node.name.text] : [];
}

/** Variables whose declaration does not tell their value: one is changed later, and another shares its name with a second one. */
function ambiguousVariables(sourceFile: SourceFile): Set<string> {
  const changed: string[] = [];
  const declared: string[] = [];
  visit(sourceFile, (node) => {
    changed.push(...changedVariable(node));
    declared.push(...declaredVariable(node));
  });
  const once = new Set<string>();
  const repeated = declared.filter((name) => once.has(name) || !once.add(name));
  return new Set([...changed, ...repeated]);
}

/** The top-level constants whose value is that of their initializer. */
function topLevelConstants(sourceFile: SourceFile): Map<string, Expression> {
  const ambiguous = ambiguousVariables(sourceFile);
  return new Map(sourceFile.statements
    .filter(isVariableStatement)
    .filter(({ declarationList }) => (declarationList.flags & NodeFlags.Const) !== 0)
    .flatMap(({ declarationList }) => [...declarationList.declarations])
    .flatMap(({ name, initializer }) => (isIdentifier(name) && initializer ? [[name.text, initializer] as const] : []))
    .filter(([name]) => !ambiguous.has(name)));
}

/** The variables that a statement declares and exports. */
function exportedDeclarations(statement: Statement): readonly VariableDeclaration[] {
  if (!isVariableStatement(statement) || !statement.modifiers?.some(({ kind }) => kind === SyntaxKind.ExportKeyword)) return [];
  return statement.declarationList.declarations;
}

/** `[exported name, local name]` of the constants that a statement exports. */
function exportedConstants(statement: Statement): Array<[string, string]> {
  return exportedDeclarations(statement).flatMap(({ name }) => (isIdentifier(name) ? [[name.text, name.text]] : []));
}

/** The same names for `export { a as b }`. A name that another module gives has no local one. */
function listedExports(statement: Statement): Array<[string, string]> {
  if (!isExportDeclaration(statement)) return [];
  const { exportClause: clause, moduleSpecifier } = statement;
  const localName = (name: string): string => (moduleSpecifier ? "" : name);
  return clause && isNamedExports(clause)
    ? clause.elements.map(({ name, propertyName: local }) => [name.text, localName((local ?? name).text)])
    : [];
}

/** Whether a statement can export any name: `export * from "./tree"` or `export const { routes } = trees`. */
function exportsUnknownNames(statement: Statement): boolean {
  if (isExportDeclaration(statement)) return !statement.exportClause;
  return exportedDeclarations(statement).some(({ name }) => !isIdentifier(name));
}

/** The expressions that a file exports, by exported name. It is undefined when the file does not state it. */
function exportedExpressions({ statements }: SourceFile, { constants }: VirtualRouteReader): Map<string, Expression | undefined> {
  const defaults = statements.filter(isExportAssignment).map(({ expression }) => ["default", expression] as const);
  const named = statements
    .flatMap((statement) => [...exportedConstants(statement), ...listedExports(statement)])
    .map(([exportedName, localName]) => [exportedName, constants.get(localName)] as const);
  // The generator prefers this name, so another export is not chosen in its place.
  const unknown = statements.filter(exportsUnknownNames).map(() => ["routes", undefined] as const);
  return new Map([...defaults, ...unknown, ...named]);
}

/** The value of `virtualRouteConfig` that starts at an offset. None when a type or a pattern has the name. */
function configuredExpressions(sourceFile: SourceFile, valueStart: number): Expression[] {
  const configured: Expression[] = [];
  visit(sourceFile, (node) => {
    const value = isObjectLiteralExpression(node) ? propertyExpression(node, "virtualRouteConfig") : null;
    if (value?.getStart(sourceFile) === valueStart) configured.push(value);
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
  ["physical", ([prefix, directory]) => ({ type: "physical", directory: directory ?? prefix })],
  ["route", ([routePath, file, children]) => ({ type: "route", path: routePath, file, children })],
  ["layout", ([id, file, children]) => ({ type: "layout", id, file, children })],
]);
/** The index of the argument that `route(path, children)` and `layout(file, children)` leave out. */
const OMITTED_ARGUMENT = new Map([["route", 1], ["layout", 0]]);

const SCRIPT_FILE = /\.[cm]?[jt]sx?$/u;

/** Whether the first argument of a layout is its ID. Without an ID it is the file. */
function startsWithId(builder: string, first: Expression, reader: VirtualRouteReader): boolean {
  return builder === "layout" && !SCRIPT_FILE.test(literal(resolvedValue(first, reader)) ?? "");
}

/** Whether two arguments are `route(path, children)` or `layout(file, children)`. */
function endsWithChildren(builder: string, first: Expression, second: Expression, reader: VirtualRouteReader): boolean {
  const value = resolvedValue(second, reader);
  if (isArrayLiteralExpression(value)) return true;
  return literal(value) === null && !startsWithId(builder, first, reader);
}

function builderArguments(call: CallExpression, builder: string, reader: VirtualRouteReader): Array<Expression | undefined> {
  const args: Array<Expression | undefined> = [...call.arguments];
  const omitted = OMITTED_ARGUMENT.get(builder);
  if (omitted === undefined || args.length !== 2) return args;
  return endsWithChildren(builder, args[0]!, args[1]!, reader) ? args.toSpliced(omitted, 0, undefined) : args;
}

function partsOfCall(call: CallExpression, reader: VirtualRouteReader): RouteParts | null {
  const builder = calledBuilder(call, reader);
  return PARTS_BY_BUILDER.get(builder)?.(builderArguments(call, builder, reader)) ?? null;
}

function partsOfObject(value: ObjectLiteralExpression, reader: VirtualRouteReader): RouteParts | null {
  // A spread can set any part.
  if (value.properties.some(isSpreadAssignment)) return null;
  const part = (name: string): Expression | null => propertyExpression(value, name);
  const type = part("type");
  return {
    type: type && literal(resolvedValue(type, reader)),
    id: part("id"),
    path: part("path"),
    file: part("file"),
    children: part("children"),
    directory: part("directory"),
  };
}

function partsOfRoute(value: Expression, reader: VirtualRouteReader): RouteParts | null {
  if (isCallExpression(value)) return partsOfCall(value, reader);
  return isObjectLiteralExpression(value) ? partsOfObject(value, reader) : null;
}

function addUnreadable(node: Node, subject: string, reader: VirtualRouteReader): void {
  reader.problems.push({ node, message: `has ${subject} that cannot be read without running it` });
}

function readText(expression: Expression | null | undefined, subject: string, reader: VirtualRouteReader): string | null {
  if (!expression) return null;
  const text = literal(resolvedValue(expression, reader));
  if (text === null) addUnreadable(expression, subject, reader);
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
  return type === "root" ? { routeId: "/", url: "/", isPathless: false } : null;
}

/** Only the underscore of a layout ID has a meaning. In a path it is part of the URL. */
const LAYOUT_SEGMENT = /(?:^|\/)_[^/]*/gu;

/** The part of a segment that the URL has. */
function urlSegment({ type }: RouteParts, segment: string): string {
  const path = segment.replace(ROUTE_GROUP, "");
  return type === "layout" ? path.replace(LAYOUT_SEGMENT, "") : path;
}

function childPosition(
  parts: RouteParts,
  parent: VirtualRoutePosition,
  file: VirtualRouteFile | null,
  reader: VirtualRouteReader,
): VirtualRoutePosition | null {
  const segment = childSegment(parts, file, reader);
  if (segment === null) return null;
  const urlPart = urlSegment(parts, segment);
  const isPathless = segment !== "" && urlPart === "";
  return {
    isPathless,
    routeId: joinPath(parent.routeId, segment),
    url: isPathless ? parent.url : joinPath(parent.url, urlPart),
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

/** Takes the elements of a list from what may still be read. */
function isExhausted(list: ArrayLiteralExpression, reader: VirtualRouteReader): boolean {
  const wasExhausted = reader.remaining < 0;
  reader.remaining -= list.elements.length + 1;
  if (reader.remaining < 0 && !wasExhausted) reader.problems.push({ node: list, message: "states more routes than are read" });
  return reader.remaining < 0;
}

/** Reports a list once, although many places of the tree can use it. */
function isTooDeep(list: ArrayLiteralExpression, ancestors: readonly Node[], { problems }: VirtualRouteReader): boolean {
  if (ancestors.length < MAX_DEPTH) return false;
  if (!problems.some(({ node }) => node === list)) problems.push({ node: list, message: "nests its routes deeper than is read" });
  return true;
}

function isPastLimit(list: ArrayLiteralExpression, ancestors: readonly Node[], reader: VirtualRouteReader): boolean {
  return isTooDeep(list, ancestors, reader) || isExhausted(list, reader);
}

function checkMount({ directory }: RouteParts, reader: VirtualRouteReader): void {
  const mounted = readText(directory, "a directory", reader);
  if (mounted !== null && IGNORED_MOUNT.test(path.posix.normalize(mounted))) {
    reader.problems.push({ node: directory!, message: "mounts a directory whose files are not read as file routes" });
  }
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
  if (parts.type === "physical") {
    checkMount(parts, reader);
    // Each file below the routes directory states its route ID, and is a file route.
    return [];
  }
  const route = routeFromParts(value, parts, parent, [...ancestors, value], reader);
  return route && [route];
}

function readRoute(
  expression: Expression,
  parent: VirtualRoutePosition | null,
  ancestors: readonly Node[],
  reader: VirtualRouteReader,
): VirtualRoute[] {
  const rejected = reader.problems.length;
  const value = resolvedValue(expression, reader);
  const routes = ancestors.includes(value) ? null : routesFromValue(value, parent, ancestors, reader);
  if (routes) return routes;
  if (reader.problems.length === rejected) addUnreadable(expression, "a route", reader);
  return [];
}

function readRoutes(expression: Expression, parent: VirtualRoutePosition, ancestors: readonly Node[], reader: VirtualRouteReader): VirtualRoute[] {
  const value = resolvedValue(expression, reader);
  if (!isArrayLiteralExpression(value) || ancestors.includes(value)) {
    addUnreadable(expression, "a list of routes", reader);
    return [];
  }
  if (isPastLimit(value, ancestors, reader)) return [];
  const within = [...ancestors, value];
  return value.elements.flatMap((element) => (
    isSpreadElement(element)
      ? readRoutes(element.expression, parent, within, reader)
      : readRoute(element, parent, within, reader)
  ));
}

/** The expression that the preferred one of some exports has. */
function exportedTree(sourceFile: SourceFile, exportNames: readonly string[], reader: VirtualRouteReader): Expression[] {
  const exported = exportedExpressions(sourceFile, reader);
  const chosen = exportNames.find((name) => exported.has(name));
  const expression = chosen === undefined ? undefined : exported.get(chosen);
  if (expression) return [expression];
  addUnreadable(sourceFile.statements[0] ?? sourceFile, "an export", reader);
  return [];
}

/**
 * Reads the virtual routes of a file from literals, constants of the same file
 * and the builders of `@tanstack/virtual-file-routes`. It runs no project
 * code: `problems` tells what is missing.
 */
export function readVirtualRoutes(sourceFile: SourceFile, { tree }: VirtualRouteSource): VirtualRouteTree {
  const reader: VirtualRouteReader = { constants: topLevelConstants(sourceFile), builders: namedImports(sourceFile, BUILDER_MODULES), remaining: MAX_LIST_ELEMENTS, problems: [] };
  const expressions = "valueStart" in tree ? configuredExpressions(sourceFile, tree.valueStart) : exportedTree(sourceFile, tree.exportNames, reader);
  const routes = expressions.flatMap((expression) => readRoute(expression, null, [], reader));
  return { routes, problems: reader.problems };
}
