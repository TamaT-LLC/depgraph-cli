import path from "node:path";
import { nodeSourceSpan as spanFor } from "./source-positions";
import {
  isArrayLiteralExpression,
  isArrowFunction,
  isBlock,
  isCallExpression,
  isConditionalExpression,
  isFunctionExpression,
  isFunctionLikeDeclaration,
  isIdentifier,
  isImportDeclaration,
  isNoSubstitutionTemplateLiteral,
  isObjectLiteralExpression,
  isParenthesizedExpression,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isReturnStatement,
  isShorthandPropertyAssignment,
  isSpreadAssignment,
  isStringLiteral,
  isVariableStatement,
  type CallExpression,
  type Expression,
  type Identifier,
  type Node,
  type ObjectLiteralExpression,
  type SourceFile,
  SyntaxKind,
} from "typescript/unstable/ast";
import {
  WEB_FRAMEWORK_SEMANTIC_CAPABILITY,
  WEB_FRAMEWORK_SEMANTIC_EXTRACTOR_VERSION,
  emitFrameworkSemanticRelation,
  frameworkEnvironmentCondition as condition,
  emitFrameworkCodeLinks,
  frameworkCodeLinkEmitter,
  frameworkSemanticResult,
  type FrameworkSemanticDelta,
} from "./framework-semantic";
import { stableId } from "./ids";
import { definitionLookup } from "./tanstack-definitions";
import { declarationFinder, fileNameKey, type FileName, type ModuleFile } from "./tanstack-module-names";
import { navigationReader, resolveNavigationPath, type Navigation, type NavigationOrigin } from "./tanstack-navigation";
import { literal, namedImports, property, propertyExpression, typedLiteral, unwrap, visit, withoutTypes } from "./tanstack-ast";
import { COMPONENT_OPTIONS, HOOK_OPTIONS, componentTags, memberRootName, routeOption } from "./tanstack-route-options";
import { isLocalName } from "./tanstack-scope";
import { ROUTER_PACKAGES } from "./tanstack-packages";
import { readVirtualRoutes, type VirtualRoute, type VirtualRouteFile, type VirtualRouteSource } from "./tanstack-virtual-routes";
import {
  brokenOutLayouts,
  isGeneratedParent,
  isTanStackEntry,
  isTanStackFileRoute,
  isPathlessFileRoute,
  isTanStackRootEntry,
  isTanStackRootFile,
  tanStackDependency,
  tanStackRouteUrl,
  type RouteEntry,
  type RouteFile,
  type RouteTree,
  type TanStackFramework,
} from "./routes";
import type { TypeScriptRawDependencyDelta } from "./typescript-dependencies";
import type { TypeScriptRawDefinition, TypeScriptRawDefinitionDelta } from "./typescript-semantic";
import {
  compareUtf8,
  preferredWebEnvironment,
  PROFILE_ID,
  type Condition,
  type DependencySite,
  type Diagnostic,
  type Evidence,
  type GraphEdge,
  type GraphNode,
  type JsonValue,
  type ResolutionStatus,
} from "./types";
import type { PackageRecord } from "./workspace";

type ImportSite = TypeScriptRawDependencyDelta["sites"][number];
type ComponentOption = (typeof COMPONENT_OPTIONS)[number];

const ROUTER_MODULES: ReadonlySet<string> = new Set(ROUTER_PACKAGES);
const TREE_BUILDERS: ReadonlySet<string | undefined> = new Set(["addChildren", "createRouter"]);
/** Methods that return the route they are called on. */
const ROUTE_CHAIN_METHODS = new Set(["addChildren", "lazy"]);
const ROUTE_KIND_BY_FACTORY = new Map<string, RouteDeclaration["kind"]>([
  ["createRootRoute", "root"],
  ["createRootRouteWithContext", "root"],
  ["createRoute", "code"],
  ["createFileRoute", "file"],
  ["createLazyFileRoute", "lazy-file"],
]);

/** Node kinds of the routes in the file-based tree. A file can also export a route that `createRoute` made. */
const FILE_ROUTE_KIND: Readonly<Record<RouteDeclaration["kind"], string>> = {
  root: "tanstack-file-root-route",
  file: "tanstack-file-route",
  "lazy-file": "tanstack-lazy-file-route",
  code: "tanstack-file-route",
};

type Span = {
  start_line: number;
  start_column: number;
  end_line: number;
  end_column: number;
};

type RouteKind = "root" | "code" | "file" | "lazy-file";

interface RouteDeclaration {
  name: string;
  relativePath: string;
  sourceFile: SourceFile;
  node: Node;
  call: CallExpression;
  kind: RouteKind;
  /** Where the route sits below its parent, or null when the source does not say so in literals. */
  segment: RouteSegment | null;
  parentName: string | null;
  parentNode: Node | null;
  options: ObjectLiteralExpression | null;
}

interface RouteSegment {
  id: string;
  /** Null for a pathless layout, which adds nothing to the URL. */
  path: string | null;
}

/** The ID and the URL of a code route in its tree, both without the base path. */
interface RoutePosition {
  id: string;
  url: string;
}

interface ChildRegistration {
  /** One name when resolved, and none when unresolved. */
  childNames: string[];
  node: Node;
  status: "resolved" | "candidates" | "unresolved";
  reason: string | null;
}

interface Registration extends ChildRegistration {
  parentName: string;
  relativePath: string;
}

interface SemanticRoute {
  node: GraphNode;
  relativePath: string;
  declaration: RouteDeclaration | null;
  entry: RouteEntry | null;
  pattern: string;
}

export interface TanStackRouterSemanticInput {
  framework: TanStackFramework;
  /** The answer of `tanStackRouteFiles` for this framework. Only the packages of these files are read. */
  routeFiles: ReadonlySet<string>;
  /** Route entries that the scan emits. */
  entries: readonly RouteEntry[];
  /** Route entries of every unit, so that an answer does not depend on how units are split. */
  repositoryEntries: readonly RouteEntry[];
  routeTree: RouteTree;
  virtualRouteSources: readonly VirtualRouteSource[];
  /** The base path of the routes, by package ID. */
  tanStackBases: ReadonlyMap<string, string>;
  /** The files among the file routes that are none. */
  routeHelpers: readonly RouteFile[];
  /** ASTs of the parent route files that another unit emits. */
  contextSourceFiles: ReadonlyMap<string, SourceFile>;
  sources: ReadonlyMap<string, string>;
  sourceFiles: ReadonlyMap<string, SourceFile>;
  definitions: TypeScriptRawDefinitionDelta;
  dependencies: TypeScriptRawDependencyDelta;
  definitionNode(key: string): GraphNode | null;
  fileNode(relativePath: string): GraphNode | null;
  /** The node of any file in the repository, also of one that another unit owns. */
  repositoryFileNode(relativePath: string): GraphNode | null;
  moduleFile: ModuleFile;
  ownerForPath(relativePath: string): PackageRecord;
  unknownTarget(): GraphNode;
}

export interface DeclaredRoute {
  /** Null for a route that is not registered, or whose place in the tree is not known. */
  node: GraphNode | null;
  relativePath: string;
  name: string;
  kind: RouteKind;
  /** The variable that `getParentRoute` returns. */
  parentName: string | null;
  declaration: Node;
  options: ObjectLiteralExpression | null;
}

export interface TanStackRouterSemanticResult {
  delta: FrameworkSemanticDelta;
  diagnostics: Array<Omit<Diagnostic, "id">>;
  /** The routes that a variable of a parsed file declares. */
  declaredRoutes: readonly DeclaredRoute[];
  /** The place of each file route in the route tree, by node ID. It is known also without a literal ID in the file. */
  treeRouteIds: ReadonlyMap<string, string>;
  /** The pathless layouts that each file route leaves, by node ID. */
  leftLayouts: ReadonlyMap<string, readonly string[]>;
}

function evidence(
  framework: TanStackFramework,
  relativePath: string,
  span: Span,
  occurrenceKind: string,
  properties: Record<string, JsonValue> = {},
): Evidence[] {
  const common = {
    extractor: `${framework}-static-adapter`,
    extractor_version: WEB_FRAMEWORK_SEMANTIC_EXTRACTOR_VERSION,
    path: relativePath,
    ...span,
  };
  const shared: Record<string, JsonValue> = {
    profile_id: PROFILE_ID,
    framework,
    occurrence_kind: occurrenceKind,
    ...properties,
  };
  return [
    { kind: "semantic", ...common, properties: { ...shared, contract_version: WEB_FRAMEWORK_SEMANTIC_CAPABILITY } },
    { kind: "source", ...common, properties: shared },
  ];
}

function returnedIdentifier(expression: Expression | null): { name: string; node: Node } | null {
  if (!expression) return null;
  const value = unwrap(expression);
  if (isIdentifier(value)) return { name: value.text, node: value };
  if (!isArrowFunction(value) && !isFunctionExpression(value)) return null;
  if (isIdentifier(value.body)) return { name: value.body.text, node: value.body };
  if (isParenthesizedExpression(value.body) && isIdentifier(unwrap(value.body))) {
    const identifier = unwrap(value.body);
    return isIdentifier(identifier) ? { name: identifier.text, node: identifier } : null;
  }
  if (isBlock(value.body)) {
    for (const statement of value.body.statements) {
      if (isReturnStatement(statement) && statement.expression) {
        const returned = unwrap(statement.expression);
        if (isIdentifier(returned)) return { name: returned.text, node: returned };
      }
    }
  }
  return null;
}

function normalizeUrl(value: string): string {
  const normalized = `/${value}`.replace(/\/{2,}/gu, "/").replace(/\/$/u, "");
  return normalized === "" ? "/" : normalized;
}

const ROOT_POSITION: RoutePosition = { id: "/", url: "/" };

function joinRoutePath(parent: string, child: string): string {
  return `/${parent}/${child}`.replace(/\/{2,}/gu, "/");
}

/** The pattern of the route with a URL. That of `/` is the base path itself. */
const patternOf = (base: string, url: string): string => (url === "/" ? base : joinRoutePath(base, url));

/** Joins as `init` of a TanStack Router route does: an index route keeps its trailing slash. */
function childPosition(parent: RoutePosition | null, segment: RouteSegment | null): RoutePosition | null {
  if (parent === null || segment === null) return null;
  return {
    id: joinRoutePath(parent.id, segment.id),
    url: segment.path === null ? parent.url : joinRoutePath(parent.url, segment.path),
  };
}

function withBase(base: string, pattern: string): string {
  const normalized = normalizeUrl(pattern);
  if (base === "/") return normalized;
  return normalized === "/" ? base : normalizeUrl(`${base}/${normalized}`);
}

function importBindings(sourceFile: SourceFile): Map<string, string> {
  return namedImports(sourceFile, ROUTER_MODULES);
}

function routeFactory(
  call: CallExpression,
  bindings: ReadonlyMap<string, string>,
): { kind: RouteDeclaration["kind"]; factoryCall: CallExpression; options: ObjectLiteralExpression | null; routePath: string | null } | null {
  if (isIdentifier(call.expression)) {
    const kind = ROUTE_KIND_BY_FACTORY.get(bindings.get(call.expression.text) ?? "");
    if (!kind) return null;
    const first = call.arguments[0];
    return {
      kind,
      factoryCall: call,
      options: first && isObjectLiteralExpression(first) ? first : null,
      routePath: kind === "file" || kind === "lazy-file"
        ? literal(first)
        : null,
    };
  }
  if (!isCallExpression(call.expression)) return null;
  const inner = routeFactory(call.expression, bindings);
  if (!inner) return null;
  const first = call.arguments[0];
  return {
    ...inner,
    options: first && isObjectLiteralExpression(first) ? first : inner.options,
  };
}

function entrySpan(entry: RouteEntry): Span {
  const { start_line, start_column, end_line, end_column } = entry.evidence;
  return { start_line, start_column, end_line, end_column };
}

/** Whether a spread can set the value of a member: one behind the member, or any when the member is missing. */
function isSpreadOver(options: ObjectLiteralExpression, member: Node | null): boolean {
  const members = [...options.properties];
  return members.slice(members.findIndex((candidate) => candidate === member) + 1).some(isSpreadAssignment);
}

/** Whether the options have a path that cannot be read. */
function hidesPath(options: ObjectLiteralExpression, path: string | null): boolean {
  const member = property(options, "path");
  return isSpreadOver(options, member) || (member !== null && path === null);
}

/** The segment of a code route. A custom ID replaces the path in the route ID; one that cannot be read leaves the path there. */
function declaredSegment(options: ObjectLiteralExpression): RouteSegment | null {
  const path = literal(propertyExpression(options, "path"));
  if (hidesPath(options, path)) return null;
  const id = literal(propertyExpression(options, "id")) || path;
  return id ? { id, path } : null;
}

function factorySegment({ kind, options, routePath }: NonNullable<ReturnType<typeof routeFactory>>): RouteSegment | null {
  if (kind === "code") return options && declaredSegment(options);
  return routePath === null ? null : { id: routePath, path: tanStackRouteUrl(routePath) };
}

/** The expression behind which calls such as `.addChildren([...])` and `.lazy(...)` are chained. */
function routeChainReceiver(expression: Expression): Expression {
  let receiver = unwrap(expression);
  while (isCallExpression(receiver) && isPropertyAccessExpression(receiver.expression)
    && ROUTE_CHAIN_METHODS.has(receiver.expression.name.text)) {
    receiver = unwrap(receiver.expression.expression);
  }
  return receiver;
}

/** The variable of the route that an expression such as `postsRoute.addChildren([...])` returns. */
function routeReference(expression: Expression): string | null {
  const receiver = routeChainReceiver(expression);
  return isIdentifier(receiver) ? receiver.text : null;
}

function calledMethod(call: CallExpression): string | null {
  return isPropertyAccessExpression(call.expression) ? call.expression.name.text : null;
}

/** The names and strings of a file outside its imports. */
function usedNames(sourceFile: SourceFile): Set<string> {
  const names = new Set<string>();
  for (const statement of sourceFile.statements.filter((node) => !isImportDeclaration(node))) visit(statement, (node) => {
    if (isIdentifier(node) || isStringLiteral(node) || isNoSubstitutionTemplateLiteral(node)) names.add(node.text);
  });
  return names;
}

/** Whether a file can make a tree in code, because it uses `addChildren` or `createRouter` in any way. An import alone is no use. */
function canBuildTree(sourceFile: SourceFile): boolean {
  const bindings = namedImports(sourceFile);
  return [...usedNames(sourceFile)].some((name) => TREE_BUILDERS.has(name) || TREE_BUILDERS.has(bindings.get(name)));
}

/** Every `import()` in an expression. The expression itself stands for a loader that has none. */
function dynamicImports(expression: Node): Array<{ node: Node; specifier: string | null }> {
  const imports: Array<{ node: Node; specifier: string | null }> = [];
  visit(expression, (node) => {
    if (isCallExpression(node) && node.expression.kind === SyntaxKind.ImportKeyword) imports.push({ node, specifier: literal(node.arguments[0]) });
  });
  return imports.length > 0 ? imports : [{ node: expression, specifier: null }];
}

function unresolvedChild(node: Node): ChildRegistration {
  return { childNames: [], node, status: "unresolved", reason: "tanstack_runtime_child_registration" };
}

function childRegistration(child: Expression): ChildRegistration {
  const childName = routeReference(child);
  if (childName !== null) return { childNames: [childName], node: child, status: "resolved", reason: null };
  const choice = unwrap(child);
  if (!isConditionalExpression(choice)) return unresolvedChild(child);
  const candidates = [choice.whenTrue, choice.whenFalse].map(routeReference).filter((name) => name !== null);
  if (candidates.length === 0) return unresolvedChild(child);
  return {
    childNames: [...new Set(candidates)].sort(compareUtf8),
    node: child,
    status: "candidates",
    reason: "tanstack_conditional_child_registration",
  };
}

function namedChildRegistration(item: Node): ChildRegistration {
  if (isPropertyAssignment(item)) return childRegistration(item.initializer);
  if (isShorthandPropertyAssignment(item) && isIdentifier(item.name)) return childRegistration(item.name);
  return unresolvedChild(item);
}

/** The children in a call of `addChildren`, which takes them as an array or as an object. */
function childRegistrations(call: CallExpression): ChildRegistration[] {
  const children: Node = call.arguments[0] ?? call;
  if (isArrayLiteralExpression(children)) return children.elements.map(childRegistration);
  if (isObjectLiteralExpression(children)) return children.properties.map(namedChildRegistration);
  return [unresolvedChild(children)];
}

/** The variable of the route that a method such as `addChildren` is called on. */
function calledRoute(call: CallExpression, declarations: readonly RouteDeclaration[]): string | null {
  const receiver = routeChainReceiver(call);
  return isIdentifier(receiver) ? receiver.text : declarations.find((declaration) => declaration.call === receiver)?.name ?? null;
}

function declaredParent(options: ObjectLiteralExpression | null): Pick<RouteDeclaration, "parentName" | "parentNode"> {
  const parent = returnedIdentifier(propertyExpression(options, "getParentRoute"));
  return parent === null ? { parentName: null, parentNode: null } : { parentName: parent.name, parentNode: parent.node };
}

/** The route declarations at the top level of a file, in source order. */
function routeDeclarations(
  relativePath: string,
  sourceFile: SourceFile,
  bindings: ReadonlyMap<string, string>,
): RouteDeclaration[] {
  const declarationOf = (name: string, node: Node, initializer: Expression): RouteDeclaration[] => {
    const call = routeChainReceiver(initializer);
    if (!isCallExpression(call)) return [];
    const identified = routeFactory(call, bindings);
    if (!identified) return [];
    const { kind, options } = identified;
    return [{
      name, relativePath, sourceFile, node, call, kind, options,
      segment: factorySegment(identified),
      ...declaredParent(options),
    }];
  };
  return sourceFile.statements
    .filter(isVariableStatement)
    .flatMap((statement) => [...statement.declarationList.declarations])
    .flatMap((node) => (
      isIdentifier(node.name) && node.initializer
        ? declarationOf(node.name.text, node, node.initializer)
        : []
    ));
}

/** The declaration that makes a file a route of the file-based tree. */
function fileRouteDeclaration(entry: RouteEntry, declarations: readonly RouteDeclaration[]): RouteDeclaration | null {
  const { routeVariable } = entry;
  return declarations.find(({ kind, name }) => kind !== "code" && (routeVariable === undefined || name === routeVariable)) ?? null;
}

function declaresCodeRoutes(relativePath: string, sourceFile: SourceFile): boolean {
  // `__root` belongs to file routes. Alone it would pass for a whole app when their directory is not known.
  if (isTanStackRootFile(relativePath)) return false;
  return routeDeclarations(relativePath, sourceFile, importBindings(sourceFile)).some(({ kind }) => kind === "root" || kind === "code");
}

/**
 * The files that define routes, by framework: file routes, and sources that
 * declare routes in code or in a tree of virtual routes. Detection, the
 * completeness ledger and the collectors all follow this answer, because the
 * core rejects a scan in which they differ.
 */
export function tanStackRouteFiles(
  entries: readonly RouteFile[],
  virtualRouteSources: readonly VirtualRouteSource[],
  sourceFiles: ReadonlyMap<string, SourceFile>,
  ownerForPath: (relativePath: string) => PackageRecord,
): ReadonlyMap<string, ReadonlySet<string>> {
  const files = new Map<string, Set<string>>();
  const add = (framework: string, relativePath: string): void => {
    files.set(framework, (files.get(framework) ?? new Set<string>()).add(relativePath));
  };
  for (const { framework, relativeFile } of entries.filter(({ framework }) => framework.startsWith("tanstack-"))) add(framework, relativeFile);
  const virtualRouteFiles = new Set(virtualRouteSources.map(({ relativePath }) => relativePath));
  const declaring = [...sourceFiles].filter(([relativePath, sourceFile]) => (
    virtualRouteFiles.has(relativePath) || declaresCodeRoutes(relativePath, sourceFile)
  ));
  for (const [relativePath] of declaring) {
    const framework = tanStackDependency(ownerForPath(relativePath));
    if (framework !== null) add(framework, relativePath);
  }
  return files;
}

function routeNode(
  framework: TanStackFramework,
  owner: PackageRecord,
  pattern: string,
  routeKind: string,
  routerInstance: string,
  relativePath: string,
  properties: Record<string, JsonValue> = {},
): GraphNode {
  const environment = preferredWebEnvironment("server");
  const canonicalIdentity: Record<string, JsonValue> = {
    framework,
    package_locator: owner.locator,
    route_kind: routeKind,
    environment,
    router_instance: routerInstance,
    route_pattern: pattern,
    ...(typeof properties.route_id === "string" ? { route_id: properties.route_id } : {}),
  };
  const id = stableId("route", canonicalIdentity);
  const routeLocator = typeof properties.route_id === "string" ? properties.route_id : pattern;
  return {
    id,
    kind: "route",
    locator: `route://${framework}/${encodeURIComponent(owner.locator)}${routeLocator}#${encodeURIComponent(routeKind)}`,
    display_name: `${framework}:${routeKind}:${pattern}`,
    properties: {
      ...canonicalIdentity,
      profile_id: PROFILE_ID,
      canonical_identity: canonicalIdentity,
      source_path: relativePath,
      ...properties,
    },
  };
}

const snakeCase = (name: string): string => name.replace(/[A-Z]/gu, (letter) => `_${letter.toLowerCase()}`);

function componentNode(framework: TanStackFramework, symbol: GraphNode, componentKind: string, definitionId: string | null): GraphNode | null {
  const resolverIdentity = symbol.properties.resolver_identity;
  const packageLocator = symbol.properties.package_locator;
  const sourcePath = symbol.properties.source_path;
  if (typeof resolverIdentity !== "string" || typeof packageLocator !== "string" || typeof sourcePath !== "string") return null;
  const environment = preferredWebEnvironment("browser");
  const canonicalIdentity: Record<string, JsonValue> = {
    framework,
    package_locator: packageLocator,
    component_kind: componentKind,
    environment,
    resolver_identity: resolverIdentity,
  };
  const id = stableId("component", canonicalIdentity);
  return {
    id,
    kind: "component",
    locator: `component://${framework}/${encodeURIComponent(packageLocator)}/${id}`,
    display_name: symbol.display_name,
    properties: {
      framework,
      package_locator: packageLocator,
      component_kind: componentKind,
      environment,
      profile_id: PROFILE_ID,
      canonical_identity: canonicalIdentity,
      resolver_identity: resolverIdentity,
      source_path: sourcePath,
      source_span: symbol.properties.source_span ?? null,
      typescript_definition_id: definitionId,
    },
  };
}

function addRouteOnce(routes: Map<string, SemanticRoute[]>, key: string, route: SemanticRoute): void {
  const current = routes.get(key) ?? [];
  if (!current.some((candidate) => candidate.node.id === route.node.id)) current.push(route);
  routes.set(key, current);
}

/** Nothing can navigate to such a layout, because its URL is that of its parent. */
function isPathlessCodeRoute({ declaration }: SemanticRoute): boolean {
  return declaration?.segment?.path === null;
}

/** Whether a route is the one that a name means, and not the root or a layout with its URL. */
function isOwnUrl({ declaration, entry }: SemanticRoute): boolean {
  return declaration?.kind !== "root" && !(entry && isPathlessFileRoute(entry));
}

/** The half of a route that loads later. It is the whole route without another half. */
const isLazyHalf = ({ declaration }: SemanticRoute): boolean => declaration?.kind === "lazy-file";

/** The strings that a target can be: one, or those of the branches of a condition. Null for a branch that is not a literal. */
function literalTargets(expression: Expression): Array<string | null> {
  const value = withoutTypes(expression);
  return isConditionalExpression(value) ? [value.whenTrue, value.whenFalse].flatMap(literalTargets) : [typedLiteral(value)];
}

/** An empty target stays on its origin, as `.` does. A site cannot have an empty specifier. */
function navigationSpecifier(targets: ReadonlyArray<string | null>): string {
  return targets.map((target) => (target === null ? "<dynamic-route>" : target || ".")).join(" | ");
}

/** Two trees of one package can use the same route ID for different URLs. Such an ID gets null. */
function withoutConflicts(urls: ReadonlyArray<readonly [string, string]>): ReadonlyMap<string, string | null> {
  const known = new Map<string, string | null>();
  for (const [key, url] of urls) known.set(key, known.has(key) && known.get(key) !== url ? null : url);
  return known;
}

interface VirtualParent {
  semantic: SemanticRoute;
  route: VirtualRoute;
}

export function collectTanStackRouterSemanticDelta(
  input: TanStackRouterSemanticInput,
): TanStackRouterSemanticResult {
  const nodes = new Map<string, GraphNode>();
  const sites = new Map<string, DependencySite>();
  const edges = new Map<string, GraphEdge>();
  const diagnostics: Array<Omit<Diagnostic, "id">> = [];
  const { framework } = input;
  const packageScope = new Set([...input.routeFiles].map((relativePath) => input.ownerForPath(relativePath).locator));
  const inPackageScope = (relativePath: string): boolean => packageScope.has(input.ownerForPath(relativePath).locator);
  const semanticEvidence = (
    relativePath: string,
    span: Span,
    occurrenceKind: string,
    properties: Record<string, JsonValue> = {},
  ): Evidence[] => evidence(framework, relativePath, span, occurrenceKind, properties);
  /** What the TypeChecker says about each imported name, by file and local name. */
  const importSites = new Map<string, ImportSite>();
  for (const site of input.dependencies.sites) {
    if (site.localName !== null) importSites.set(fileNameKey({ relativePath: site.evidence.relativePath, name: site.localName }), site);
  }
  const addNode = (node: GraphNode): GraphNode => {
    const existing = nodes.get(node.id);
    if (existing && JSON.stringify(existing) !== JSON.stringify(node)) {
      throw new Error(`TanStack Router semantic collector produced conflicting node ${node.id}`);
    }
    nodes.set(node.id, existing ?? node);
    return existing ?? node;
  };
  const addDiagnostic = (diagnostic: Omit<Diagnostic, "id">): void => {
    if (!diagnostics.some((item) => item.code === diagnostic.code && item.path === diagnostic.path && item.message === diagnostic.message)) {
      diagnostics.push(diagnostic);
    }
  };
  const addRelation = (
    source: GraphNode,
    targetsValue: readonly GraphNode[],
    kind: string,
    specifier: string,
    relativePath: string,
    span: Span,
    relationCondition: Condition,
    environment: "server" | "browser",
    occurrenceKind: string,
    status: ResolutionStatus = "resolved",
    reason: string | null = null,
    algorithm: string | null = null,
    properties: Record<string, JsonValue> = {},
  ): void => {
    const relationEvidence = semanticEvidence(relativePath, span, occurrenceKind, {
      ...properties,
      ...(algorithm ? { algorithm } : {}),
    });
    emitFrameworkSemanticRelation(
      { sites, edges },
      {
        source, targets: targetsValue, kind, specifier, relativePath, span,
        condition: relationCondition, environment: preferredWebEnvironment(environment),
        profileId: PROFILE_ID, resolutionStatus: status, precision: null, reason,
        evidence: relationEvidence, generated: properties.generated === true,
      },
      {
        conflictSubject: "TanStack Router semantic collector",
        emptyTargetSubject: "TanStack Router semantic relation",
      },
    );
  };

  const { definitionNamed, classNamed, containingDefinitions } = definitionLookup(input.definitions.definitions, input.sourceFiles);
  const definitionNodeOf = (definition: TypeScriptRawDefinition | null | undefined): GraphNode | null => (
    definition ? input.definitionNode(definition.key) : null
  );
  const declarationOf = declarationFinder(input.sourceFiles, input.moduleFile);
  const declaredDefinition = (declared: FileName | null): GraphNode | null => (
    declared && definitionNodeOf(definitionNamed(declared.relativePath, declared.name) ?? classNamed(declared.relativePath, declared.name))
  );
  const checkedDefinition = ({ status, targets: [target] }: ImportSite): GraphNode | null => (
    status === "resolved" && target?.kind === "definition" ? input.definitionNode(target.key) : null
  );
  const isDeclarationFile = ({ properties }: GraphNode): boolean => /\.d\.[cm]?ts$/u.test(String(properties.source_path));
  /** The TypeChecker does not know the JavaScript beside a declaration file, nor all files that Vite finds. */
  const importedDefinition = (used: FileName, site: ImportSite): GraphNode | null => {
    const checked = checkedDefinition(site);
    return checked && !isDeclarationFile(checked) ? checked : declaredDefinition(declarationOf(used));
  };
  /** The definition that a top-level or an imported name stands for, if there is exactly one. */
  const namedDefinition = (relativePath: string, identifier: Identifier): GraphNode | null => {
    const used = { relativePath, name: identifier.text };
    if (isLocalName(identifier, used.name)) return null;
    const site = importSites.get(fileNameKey(used));
    return site ? importedDefinition(used, site) : declaredDefinition(used);
  };
  /** The definition of a function that is stated in place. Of `wrap(run)` only the definition around it is known. */
  const statedDefinition = (relativePath: string, node: Node): GraphNode | null => {
    const definition = isFunctionLikeDeclaration(node) ? containingDefinitions(relativePath, node)[0] : undefined;
    return definition?.endOffset === node.getEnd() ? definitionNodeOf(definition) : null;
  };
  /** The function or the class that a value names, or the function that it states. */
  const valueDefinition = (relativePath: string, value: Node): GraphNode | null => (
    isIdentifier(value) ? namedDefinition(relativePath, value) : statedDefinition(relativePath, value)
  );

  const functionDefinition = (relativePath: string, value: Node): GraphNode | null => {
    const definition = valueDefinition(relativePath, value);
    return definition?.kind === "symbol" ? definition : null;
  };

  const declarationKey = (relativePath: string, name: string): string => `${relativePath}\0${name}`;
  const declarations = new Map<string, RouteDeclaration>();
  const declarationNamed = (relativePath: string, name: string): RouteDeclaration | undefined => {
    const local = declarations.get(declarationKey(relativePath, name));
    if (local) return local;
    const matches = [...declarations.values()].filter((declaration) => declaration.name === name);
    return matches.length === 1 ? matches[0] : undefined;
  };
  const declarationsByPath = new Map<string, RouteDeclaration[]>();
  const bindingsByPath = new Map<string, ReadonlyMap<string, string>>();
  /** Also of the packages without routes, which can make links for the others. */
  const routerImports = new Map<string, ReadonlyMap<string, string>>();
  const registrations: Registration[] = [];
  const lazyCalls: Array<{ routeName: string; relativePath: string; call: CallExpression }> = [];
  const maskCalls: Array<{ relativePath: string; call: CallExpression; options: ObjectLiteralExpression | null }> = [];

  for (const [relativePath, sourceFile] of input.sourceFiles) {
    const bindings = importBindings(sourceFile);
    if (bindings.size === 0) continue;
    routerImports.set(relativePath, bindings);
    if (!inPackageScope(relativePath)) continue;
    const localDeclarations = routeDeclarations(relativePath, sourceFile, bindings);
    for (const declaration of localDeclarations) declarations.set(declarationKey(relativePath, declaration.name), declaration);
    declarationsByPath.set(relativePath, localDeclarations);
    bindingsByPath.set(relativePath, bindings);
    visit(sourceFile, (node) => {
      if (!isCallExpression(node)) return;
      const method = calledMethod(node);
      const routeName = ROUTE_CHAIN_METHODS.has(method ?? "") ? calledRoute(node, localDeclarations) : null;
      if (routeName !== null && method === "addChildren") {
        registrations.push(...childRegistrations(node).map((child) => ({ ...child, parentName: routeName, relativePath })));
      }
      if (routeName !== null && method === "lazy") lazyCalls.push({ routeName, relativePath, call: node });
      if (isIdentifier(node.expression) && bindings.get(node.expression.text) === "createRouteMask") {
        const [options] = node.arguments;
        maskCalls.push({ relativePath, call: node, options: options && isObjectLiteralExpression(options) ? options : null });
      }
    });
  }

  const registered = new Map<string, "resolved" | "candidates">();
  const rootedPackages = new Set(input.repositoryEntries.filter(isTanStackRootEntry).map(({ relativeFile }) => input.ownerForPath(relativeFile)));
  const virtualPackages = new Set(input.virtualRouteSources.map(({ relativePath }) => input.ownerForPath(relativePath)));
  const isRootedByName = (owner: PackageRecord): boolean => rootedPackages.has(owner) && !virtualPackages.has(owner);
  /**
   * The `__root` files that the settings for names leave out, in packages with another root file. One that builds a tree
   * in code is a root. The answer reads no other file, because another unit can own the file that adds the children.
   */
  const leftOutRootFiles = new Set(input.routeHelpers
    .map(({ relativeFile }) => relativeFile)
    .filter((file) => isTanStackRootFile(file) && isRootedByName(input.ownerForPath(file)))
    .filter((file) => bindingsByPath.has(file) && !canBuildTree(input.sourceFiles.get(file)!)));
  for (const declaration of declarations.values()) if (declaration.kind !== "code" && !leftOutRootFiles.has(declaration.relativePath)) {
    registered.set(declarationKey(declaration.relativePath, declaration.name), "resolved");
  }
  for (const registration of registrations) {
    if (registration.status === "unresolved") continue;
    for (const childName of registration.childNames) {
      const child = declarationNamed(registration.relativePath, childName);
      if (child) registered.set(declarationKey(child.relativePath, child.name), registration.status);
    }
  }

  const packageBaseFor = (relativePath: string): string => input.tanStackBases.get(input.ownerForPath(relativePath).id) ?? "/";
  const parentPosition = (declaration: RouteDeclaration, visited: readonly RouteDeclaration[]): RoutePosition | null => {
    if (declaration.kind !== "code") return ROOT_POSITION;
    const parent = declaration.parentName === null ? undefined : declarationNamed(declaration.relativePath, declaration.parentName);
    return parent ? declarationPosition(parent, visited) : null;
  };
  const fileRouteKey = (relativePath: string, routeId: string): string => `${relativePath}\0${routeId}`;
  const fileUrls = new Map(input.repositoryEntries.flatMap(({ routeId, relativeFile, url }) => (
    routeId === undefined || url === undefined ? [] : [[fileRouteKey(relativeFile, routeId), url] as const]
  )));
  /** The segment of a route. The name of its file can make an underscore in the ID a part of the URL. */
  const segmentOf = ({ kind, segment, relativePath }: RouteDeclaration): RouteSegment | null => {
    if (!segment || kind === "code") return segment;
    return { id: segment.id, path: fileUrls.get(fileRouteKey(relativePath, segment.id)) ?? segment.path };
  };
  const declarationPosition = (declaration: RouteDeclaration, visited: readonly RouteDeclaration[]): RoutePosition | null => {
    if (declaration.kind === "root") return ROOT_POSITION;
    if (visited.includes(declaration)) return null;
    return childPosition(parentPosition(declaration, [...visited, declaration]), segmentOf(declaration));
  };

  const declarationRoutes = new Map<string, SemanticRoute>();
  const routeForDeclaration = new Map<RouteDeclaration, SemanticRoute>();
  const routesByPattern = new Map<string, SemanticRoute[]>();
  const routesByPath = new Map<string, SemanticRoute[]>();
  const appendRoute = (route: SemanticRoute): void => {
    if (!isPathlessCodeRoute(route)) addRouteOnce(routesByPattern, normalizeUrl(route.pattern), route);
    addRouteOnce(routesByPath, route.relativePath, route);
  };

  // As for the parents in `discoverTanStack`, only the route files and the generated tree of one package corroborate
  // each other. The tree of the package around it also lists the routes of a nested package.
  const packagePattern = (entry: RouteEntry): string => `${input.ownerForPath(entry.relativeFile).id}\0${entry.pattern}`;
  const sourcePatterns = new Set(input.repositoryEntries.filter(isTanStackFileRoute).map(packagePattern));
  const generatedPatterns = new Set(input.repositoryEntries.filter(({ generated }) => generated).map(packagePattern));
  const fileRouteNode = (entry: RouteEntry, declaration: RouteDeclaration | null): GraphNode => {
    const owner = input.ownerForPath(entry.relativeFile);
    const routeKind = FILE_ROUTE_KIND[declaration?.kind ?? "file"];
    return routeNode(
      framework,
      owner,
      entry.pattern,
      routeKind,
      `${framework}:${owner.locator}:file`,
      entry.relativeFile,
      {
        generated_tree_corroborated: generatedPatterns.has(packagePattern(entry)),
        ...(entry.routeId === undefined ? {} : { route_id: entry.routeId }),
      },
    );
  };
  const fileRoutes = new Map<RouteEntry, SemanticRoute>();
  for (const entry of input.entries.filter(isTanStackFileRoute)) {
    const declaration = fileRouteDeclaration(entry, declarationsByPath.get(entry.relativeFile) ?? []);
    const node = addNode(fileRouteNode(entry, declaration));
    const semantic = { node, relativePath: entry.relativeFile, declaration, entry, pattern: entry.pattern };
    fileRoutes.set(entry, semantic);
    appendRoute(semantic);
    if (declaration) routeForDeclaration.set(declaration, semantic);
    const file = input.fileNode(entry.relativeFile);
    // A resolved relation is exact here, which says too much about an empty file.
    if (file && !entry.isGuess) addRelation(
      file,
      [node],
      "route_entry",
      entry.pattern,
      entry.relativeFile,
      declaration ? spanFor(input.sources.get(entry.relativeFile) ?? "", declaration.call) : entrySpan(entry),
      condition("server", { "tanstack.route_source": "file" }),
      "server",
      "tanstack_file_route_entry",
      "resolved",
      null,
      null,
      { generated_tree_corroborated: generatedPatterns.has(packagePattern(entry)) },
    );
  }

  const generatedOnlyEntries = input.entries.filter((entry) => entry.generated && !sourcePatterns.has(packagePattern(entry)));
  for (const entry of generatedOnlyEntries) {
    const owner = input.ownerForPath(entry.relativeFile);
    const node = addNode(routeNode(
      framework,
      owner,
      entry.pattern,
      "tanstack-generated-route",
      `${framework}:${owner.locator}:file`,
      entry.relativeFile,
      { generated_only: true },
    ));
    appendRoute({ node, relativePath: entry.relativeFile, declaration: null, entry, pattern: entry.pattern });
    const file = input.fileNode(entry.relativeFile);
    if (file) addRelation(
      file,
      [node],
      "route_entry",
      entry.pattern,
      entry.relativeFile,
      entrySpan(entry),
      condition("server", { "tanstack.route_source": "generated" }),
      "server",
      "tanstack_generated_route_entry",
      "resolved",
      null,
      null,
      { generated: true },
    );
  }

  const rootNameFor = (declaration: RouteDeclaration): string => {
    let current = declaration;
    const seen = new Set<string>();
    while (current.parentName && !seen.has(declarationKey(current.relativePath, current.name))) {
      seen.add(declarationKey(current.relativePath, current.name));
      const parent = declarationNamed(current.relativePath, current.parentName);
      if (!parent) break;
      current = parent;
    }
    return `${current.relativePath}:${current.name}`;
  };
  for (const [key] of registered) {
    if (declarationRoutes.has(key)) continue;
    const declaration = declarations.get(key);
    if (!declaration || declaration.kind === "file" || declaration.kind === "lazy-file") continue;
    if (routeForDeclaration.has(declaration)) continue;
    const position = declarationPosition(declaration, []);
    if (position === null) {
      addDiagnostic({
        severity: "warning",
        code: "web.tanstack_route_pattern_unresolved",
        message: `TanStack Router declaration ${declaration.name} has no statically closed parent/path identity`,
        path: declaration.relativePath,
        profile_id: PROFILE_ID,
        evidence: semanticEvidence(declaration.relativePath, spanFor(input.sources.get(declaration.relativePath) ?? "", declaration.node), "tanstack_route_pattern_unresolved"),
        properties: { framework_semantic_issue: true },
      });
      continue;
    }
    const base = packageBaseFor(declaration.relativePath);
    const pattern = patternOf(base, position.url);
    const owner = input.ownerForPath(declaration.relativePath);
    const declared = routeNode(
      framework,
      owner,
      pattern,
      declaration.kind === "root" ? "tanstack-code-root-route" : "tanstack-code-route",
      `${framework}:${owner.locator}:code:${rootNameFor(declaration)}`,
      declaration.relativePath,
      {
        registration_status: registered.get(key)!,
        // The URL does not name a pathless layout or tell the routes below it from others.
        ...(position.id === position.url ? {} : { route_id: position.id }),
      },
    );
    // Two files can each declare the route that one position holds, for example behind a flag.
    const node = nodes.get(declared.id) ?? addNode(declared);
    const semantic = { node, relativePath: declaration.relativePath, declaration, entry: null, pattern };
    declarationRoutes.set(key, semantic);
    routeForDeclaration.set(declaration, semantic);
    appendRoute(semantic);
    const file = input.fileNode(declaration.relativePath);
    if (file) addRelation(
      file,
      [node],
      "route_entry",
      pattern,
      declaration.relativePath,
      spanFor(input.sources.get(declaration.relativePath) ?? "", declaration.call),
      condition("server", { "tanstack.route_source": "code" }),
      "server",
      "tanstack_code_route_entry",
    );
  }

  for (const declaration of declarations.values()) {
    if (declaration.kind === "code" && !registered.has(declarationKey(declaration.relativePath, declaration.name))) addDiagnostic({
      severity: "info",
      code: "web.tanstack_route_declaration_unregistered",
      message: `TanStack Router declaration ${declaration.name} is not reachable from a statically closed addChildren registration and was not emitted as an actual route`,
      path: declaration.relativePath,
      profile_id: PROFILE_ID,
      evidence: semanticEvidence(declaration.relativePath, spanFor(input.sources.get(declaration.relativePath) ?? "", declaration.node), "tanstack_unregistered_declaration"),
      properties: { framework_semantic_issue: true },
    });
  }

  const codeRouteNamed = (relativePath: string, name: string | null): SemanticRoute | undefined => {
    const declaration = name === null ? undefined : declarationNamed(relativePath, name);
    return declaration && declarationRoutes.get(declarationKey(declaration.relativePath, declaration.name));
  };
  for (const registration of registrations) {
    const parent = codeRouteNamed(registration.relativePath, registration.parentName);
    const registrationSpan = spanFor(input.sources.get(registration.relativePath) ?? "", registration.node);
    if (!parent) continue;
    if (registration.status === "unresolved") {
      const unknown = input.unknownTarget();
      addRelation(
        parent.node,
        [unknown],
        "parent_route",
        "<runtime-children>",
        registration.relativePath,
        registrationSpan,
        condition("server", { "tanstack.parent_basis": "registered" }),
        "server",
        "tanstack_add_children_unresolved",
        "unresolved",
        registration.reason,
      );
      addDiagnostic({
        severity: "warning",
        code: "web.tanstack_route_registration_unresolved",
        message: "TanStack Router addChildren uses a loop or runtime-derived collection; registration was retained as unresolved",
        path: registration.relativePath,
        profile_id: PROFILE_ID,
        evidence: semanticEvidence(registration.relativePath, registrationSpan, "tanstack_add_children_unresolved"),
        properties: { framework_semantic_issue: true },
      });
      continue;
    }
    for (const childName of registration.childNames) {
      const child = codeRouteNamed(registration.relativePath, childName);
      if (!child) continue;
      const status: ResolutionStatus = registration.status;
      addRelation(
        child.node,
        [parent.node],
        "parent_route",
        parent.pattern,
        registration.relativePath,
        registrationSpan,
        condition("server", { "tanstack.parent_basis": "registered", "tanstack.registration": status }),
        "server",
        "tanstack_add_children_registration",
        status,
        registration.reason,
        status === "candidates" ? "finite-conditional-route-reference-set-v1" : null,
      );
      const declaration = child.declaration;
      // One child can be registered below several parents, but it declares one.
      const declaredParentRoute = declaration && codeRouteNamed(declaration.relativePath, declaration.parentName);
      if (declaration?.parentNode && declaredParentRoute) addRelation(
        child.node,
        [declaredParentRoute.node],
        "parent_route",
        declaredParentRoute.pattern,
        declaration.relativePath,
        spanFor(input.sources.get(declaration.relativePath) ?? "", declaration.parentNode),
        condition("server", { "tanstack.parent_basis": "declared" }),
        "server",
        "tanstack_declared_parent",
      );
    }
  }

  const contextRouteNode = (entry: RouteEntry): GraphNode | null => {
    const sourceFile = input.contextSourceFiles.get(entry.relativeFile);
    if (!sourceFile) return null;
    const declarations = routeDeclarations(entry.relativeFile, sourceFile, importBindings(sourceFile));
    const node = fileRouteNode(entry, fileRouteDeclaration(entry, declarations));
    // A parent without a literal route ID shares its node with a child of the same URL.
    return nodes.get(node.id) ?? addNode(node);
  };
  // File routes nest by route ID. The URL cannot tell pathless layouts, groups
  // and the root apart.
  for (const [entry, route] of fileRoutes) {
    const parent = input.routeTree.parentOf(entry);
    if (parent.status === "none") continue;
    const parentNode = parent.entry === null ? null : fileRoutes.get(parent.entry)?.node ?? contextRouteNode(parent.entry);
    if (parentNode?.id === route.node.id) continue;
    addRelation(
      route.node,
      [parentNode ?? input.unknownTarget()],
      "parent_route",
      parent.entry?.pattern ?? "<root-route>",
      route.relativePath,
      entrySpan(entry),
      condition("server", { "tanstack.parent_basis": "route-id" }),
      "server",
      "tanstack_file_route_parent",
      parentNode === null ? "unresolved" : "resolved",
      parentNode !== null ? null : parent.entry === null ? "tanstack_root_route_not_found" : "tanstack_parent_route_source_unavailable",
      null,
      { generated_tree_corroborated: parent.entry !== null && isGeneratedParent(entry, parent.entry) },
    );
  }

  const codeLinks = frameworkCodeLinkEmitter({ sites, edges }, PROFILE_ID, (relativePath) => input.fileNode(relativePath), semanticEvidence, "TanStack Router semantic collector");
  const componentCache = new Map<string, GraphNode>();
  const componentOf = (symbol: GraphNode, kind: string): GraphNode | null => {
    const cacheKey = `${symbol.id}\0${kind}`;
    const cached = componentCache.get(cacheKey);
    if (cached) return cached;
    // A class is a type, and only a symbol can be the definition of a component.
    const definition = symbol.kind === "symbol" ? symbol : null;
    const component = componentNode(framework, symbol, kind, definition && symbol.id);
    if (!component) return null;
    componentCache.set(cacheKey, component);
    const added = addNode(component);
    emitFrameworkCodeLinks(codeLinks, added, definition);
    return added;
  };
  const isLazyRouteComponent = (relativePath: string, value: Node): boolean => (
    isCallExpression(value) && isIdentifier(value.expression)
      && bindingsByPath.get(relativePath)?.get(value.expression.text) === "lazyRouteComponent"
  );
  /** `found` is the reason when there is no target. */
  const resolutionOf = (found: GraphNode | string): { target: GraphNode; status: ResolutionStatus; reason: string | null } => (
    typeof found === "string" ? { target: input.unknownTarget(), status: "unresolved", reason: found } : { target: found, status: "resolved", reason: null }
  );
  const lazyModuleKey = (relativePath: string, specifier: string): string => `${relativePath}\0${specifier}`;
  const lazyModules = new Map(input.dependencies.sites
    .filter(({ evidence, status }) => evidence.occurrenceKind === "dynamic_import" && status === "resolved")
    .flatMap(({ evidence, specifier, targets }) => targets.map((target) => [lazyModuleKey(evidence.relativePath, specifier), target] as const)));
  const lazyModuleNode = (relativePath: string, specifier: string | null): GraphNode | null => {
    const target = lazyModules.get(lazyModuleKey(relativePath, specifier ?? ""));
    return target?.kind === "file" ? input.fileNode(target.relativePath) : null;
  };
  /** Links a route to the modules from which it loads its component on demand. */
  const addLazyModules = (route: SemanticRoute, relativePath: string, expression: Node): void => {
    for (const { node, specifier } of dynamicImports(expression)) {
      const { target, status, reason } = resolutionOf(lazyModuleNode(relativePath, specifier) ?? "tanstack_lazy_module_file_not_determined");
      addRelation(
        route.node,
        [target],
        "loads",
        specifier || "<dynamic-import>",
        relativePath,
        spanFor(input.sources.get(relativePath)!, node),
        condition("browser", { "tanstack.component": "lazy" }),
        "browser",
        "tanstack_lazy_module",
        status,
        reason,
      );
    }
  };
  for (const { routeName, relativePath, call } of lazyCalls) {
    const declaration = declarationNamed(relativePath, routeName);
    const route = declaration && routeForDeclaration.get(declaration);
    if (route) addLazyModules(route, relativePath, call.arguments[0] ?? call);
  }
  /** Links a route to the component that `value` names. `component` is the reason when there is none. */
  const addRendered = (route: SemanticRoute, { relativePath, kind }: RouteDeclaration, option: ComponentOption, value: Node, component: GraphNode | string): void => {
    const { target, status, reason } = resolutionOf(component);
    const [loading, prefix] = kind === "lazy-file" ? ["lazy", "lazy"] as const : ["eager", "route"] as const;
    const optionCondition = option === "component" ? {} : { "tanstack.component_option": option };
    addRelation(
      route.node,
      [target],
      "renders",
      status === "resolved" ? target.display_name : `<${option}>`,
      relativePath,
      spanFor(input.sources.get(relativePath)!, value),
      condition("browser", { "tanstack.component": loading, ...optionCondition }),
      "browser",
      `tanstack_${prefix}_${snakeCase(option)}`,
      status,
      reason,
    );
  };
  const rootSite = (relativePath: string, value: Node): ImportSite | undefined => {
    const root = memberRootName(value);
    return root ? importSites.get(fileNameKey({ relativePath, name: root.text })) : undefined;
  };
  /** Whether a value like `Outlet` or `React.Fragment` comes from a package, whose code is not in the graph. */
  const isExternal = (relativePath: string, value: Node): boolean => rootSite(relativePath, value)?.status === "external";
  /** Whether a tag is a member of an object, such as `<Theme.Provider>`. Only a member of a module is a component with a definition. */
  const isObjectMember = (relativePath: string, tag: Node): boolean => (
    !isIdentifier(tag) && rootSite(relativePath, tag)?.bindingKind !== "namespace"
  );
  const addComponent = (route: SemanticRoute, declaration: RouteDeclaration, option: ComponentOption, value: Node): void => {
    const { relativePath } = declaration;
    const componentKind = declaration.kind === "lazy-file" ? "tanstack-lazy-route-component" : "tanstack-route-component";
    const componentFor = (named: Node): GraphNode | string => {
      const symbol = valueDefinition(relativePath, named);
      // Only the unit of a file can say where its components are declared.
      if (symbol && !input.sourceFiles.has(String(symbol.properties.source_path))) return "tanstack_route_component_in_another_unit";
      return (symbol && componentOf(symbol, componentKind)) ?? "tanstack_route_component_definition_unresolved";
    };
    const component = componentFor(value);
    if (typeof component !== "string" || !isFunctionLikeDeclaration(value)) {
      addRendered(route, declaration, option, value, component);
      return;
    }
    // A function without a name has no component of its own, so the route renders what the function renders.
    for (const tag of componentTags(value)) {
      if (!isExternal(relativePath, tag) && !isObjectMember(relativePath, tag)) addRendered(route, declaration, option, tag, componentFor(tag));
    }
  };
  const addHook = (route: SemanticRoute, { relativePath }: RouteDeclaration, option: string, kind: string, value: Node): void => {
    const { target, status, reason } = resolutionOf(functionDefinition(relativePath, value) ?? "tanstack_route_hook_definition_unresolved");
    addRelation(
      route.node,
      [target],
      kind,
      option,
      relativePath,
      spanFor(input.sources.get(relativePath) ?? "", value),
      condition("server", { "tanstack.hook": option }),
      "server",
      `tanstack_${snakeCase(option)}`,
      status,
      reason,
    );
  };
  for (const [declaration, route] of routeForDeclaration) {
    const { options, relativePath } = declaration;
    if (!options) continue;
    const ownOption = (option: string): Node | null => {
      const value = routeOption(options, option);
      return value && !isExternal(relativePath, value) ? value : null;
    };
    for (const option of COMPONENT_OPTIONS) {
      const value = ownOption(option);
      if (value && isLazyRouteComponent(relativePath, value)) addLazyModules(route, relativePath, value);
      else if (value) addComponent(route, declaration, option, value);
    }
    for (const [option, kind] of HOOK_OPTIONS) {
      const value = ownOption(option);
      if (value) addHook(route, declaration, option, kind, value);
    }
  }

  const virtualRoute = ({ type, routeId, url }: VirtualRoute, { relativePath }: VirtualRouteSource): SemanticRoute => {
    const base = packageBaseFor(relativePath);
    const owner = input.ownerForPath(relativePath);
    const pattern = patternOf(base, url);
    const node = addNode(routeNode(
      framework,
      owner,
      pattern,
      type === "root" ? "tanstack-virtual-root-route" : "tanstack-virtual-route",
      // A package can have a tree for each of its configs.
      `${framework}:${owner.locator}:virtual:${relativePath}`,
      relativePath,
      { virtual_config: true, ...(routeId === url ? {} : { route_id: routeId }) },
    ));
    return { node, relativePath, declaration: null, entry: null, pattern };
  };
  const virtualRouteFile = ({ file }: VirtualRoute, source: VirtualRouteSource): GraphNode | null => {
    if (!file) return null;
    // The unit of this package does not rerun when a file of another package changes.
    const owner = input.ownerForPath(source.relativePath);
    return source.routesDirectories
      .map((directory) => path.posix.join(directory, file.path))
      .filter((candidate) => input.ownerForPath(candidate) === owner)
      .map((candidate) => input.repositoryFileNode(candidate))
      .find((candidate) => candidate !== null) ?? null;
  };
  const addVirtualRouteFile = (route: GraphNode, { path: file, node }: VirtualRouteFile, target: GraphNode | null, relativePath: string): void => {
    const [status, reason] = target ? ["resolved", null] as const : ["unresolved", "tanstack_virtual_route_file_not_in_package"] as const;
    addRelation(
      route,
      [target ?? input.unknownTarget()],
      "loads",
      file || "<virtual-file>",
      relativePath,
      spanFor(input.sources.get(relativePath)!, node),
      condition("server", { "tanstack.hook": "virtual-file" }),
      "server",
      "tanstack_virtual_route_file",
      status,
      reason,
    );
  };
  const routePatterns = new Set([
    ...input.entries.filter(isTanStackFileRoute).map(({ relativeFile, pattern }) => `${relativeFile}\0${pattern}`),
    ...generatedOnlyEntries.map(packagePattern),
  ]);
  /** The generator leaves out a route without a file. The file route or the generated route of a virtual route stands for it. */
  const isNavigable = ({ isPathless, file: stated }: VirtualRoute, { pattern, relativePath }: SemanticRoute, file: GraphNode | null): boolean => {
    if (isPathless || !stated) return false;
    return ![String(file?.properties.path), input.ownerForPath(relativePath).id].some((scope) => routePatterns.has(`${scope}\0${pattern}`));
  };
  const addVirtualParent = ({ node, relativePath }: SemanticRoute, parent: VirtualParent, span: Span): void => {
    const { route: { type, routeId }, semantic: { node: parentNode, pattern } } = parent;
    // The index of `route("/")` has the ID and the URL of that route.
    if (parentNode.id === node.id) return;
    // Tells the root from a `route("/")` below it.
    const parentId = type === "root" ? "__root__" : routeId;
    addRelation(
      node,
      [parentNode],
      "parent_route",
      pattern,
      relativePath,
      span,
      condition("server", { "tanstack.parent_basis": "virtual-registration", "tanstack.parent_route_id": parentId }),
      "server",
      "tanstack_virtual_parent_registration",
    );
  };
  /** The URLs of the virtual routes, by package and route ID. */
  const virtualUrls: Array<[string, string]> = [];
  /** Adds one route of a virtual tree with the routes below it. */
  const addVirtualRoute = (route: VirtualRoute, parent: VirtualParent | null, source: VirtualRouteSource): void => {
    const { relativePath } = source;
    const semantic = virtualRoute(route, source);
    virtualUrls.push([`${input.ownerForPath(relativePath).id}\0${route.routeId}`, route.url]);
    const span = spanFor(input.sources.get(relativePath)!, route.node);
    const file = virtualRouteFile(route, source);
    if (isNavigable(route, semantic, file)) appendRoute(semantic);
    addRelation(
      input.repositoryFileNode(relativePath)!,
      [semantic.node],
      "route_entry",
      semantic.pattern,
      relativePath,
      span,
      // Two places of a tree can share the expression of a route, and even the ID: `layout("app")` and `route("/_app")`.
      condition("server", { "tanstack.route_source": "virtual", "tanstack.route_id": route.routeId, "tanstack.route_url": route.url }),
      "server",
      "tanstack_virtual_route_entry",
    );
    if (parent) addVirtualParent(semantic, parent, span);
    if (route.file) addVirtualRouteFile(semantic.node, route.file, file, relativePath);
    route.children.forEach((child) => { addVirtualRoute(child, { route, semantic }, source); });
  };
  for (const source of input.virtualRouteSources) {
    const { relativePath } = source;
    const sourceFile = input.sourceFiles.get(relativePath);
    if (!sourceFile || !input.routeFiles.has(relativePath)) continue;
    const { routes, problems } = readVirtualRoutes(sourceFile, source);
    for (const route of routes) addVirtualRoute(route, null, source);
    for (const { node, message } of problems) addDiagnostic({
      severity: "warning",
      code: "web.static_config_unresolved",
      message: `TanStack virtual route config ${message}`,
      path: relativePath,
      profile_id: PROFILE_ID,
      evidence: semanticEvidence(relativePath, spanFor(input.sources.get(relativePath) ?? "", node), "tanstack_virtual_route_unresolved"),
      properties: { framework_semantic_issue: true },
    });
  }

  const routeTargets = (value: string, relativePath: string): SemanticRoute[] => {
    const owner = input.ownerForPath(relativePath);
    const exact = routesByPattern.get(withBase(packageBaseFor(relativePath), value)) ?? routesByPattern.get(normalizeUrl(value));
    return exact?.filter((candidate) => candidate.node.properties.package_locator === owner.locator)
      .sort((left, right) => compareUtf8(left.node.id, right.node.id)) ?? [];
  };
  const navigationSource = (relativePath: string, node: Node): GraphNode | null => {
    const definition = definitionNodeOf(containingDefinitions(relativePath, node)[0]);
    return definition ?? routesByPath.get(relativePath)?.sort((left, right) => compareUtf8(left.node.id, right.node.id))[0]?.node ?? null;
  };
  /** The origin is the URL on which a relative target is based. */
  const addNavigation = ({ relativePath, place, target, kind, occurrence }: Omit<Navigation, "origin" | "node">, origin: string | null, source: GraphNode | null): void => {
    if (!source) return;
    const sourceText = input.sources.get(relativePath) ?? "";
    // As the hooks that throw a redirect, such as `beforeLoad`.
    const environment = occurrence.startsWith("tanstack_redirect") ? "server" : "browser";
    const values = target ? literalTargets(target) : [null];
    const branches = values.map((value) => {
      const path = value === null ? null : resolveNavigationPath(origin, value);
      return path === null ? [] : routeTargets(path, relativePath);
    });
    // A branch without a known route can lead anywhere.
    const known = branches.every((routes) => routes.length > 0) ? branches.flat() : [];
    const targets = [...new Map(known.map((route) => [route.node.id, route.node])).values()];
    if (targets.length === 0) addRelation(
      source,
      [input.unknownTarget()],
      kind,
      navigationSpecifier(values),
      relativePath,
      spanFor(sourceText, place),
      condition(environment, { "tanstack.navigation": kind }),
      environment,
      occurrence,
      "unresolved",
      values.includes(null) ? "tanstack_navigation_non_literal" : "tanstack_navigation_target_not_found",
    );
    else addRelation(
      source,
      targets,
      kind,
      navigationSpecifier(values),
      relativePath,
      spanFor(sourceText, place),
      condition(environment, { "tanstack.navigation": kind }),
      environment,
      occurrence,
      targets.length > 1 ? "candidates" : "resolved",
      targets.length > 1 ? "tanstack_navigation_literal_union" : null,
      targets.length > 1 ? "finite-literal-route-set-v1" : null,
    );
  };
  /** The one route that a mask names. `/posts` is not its index route `/posts/`. */
  const maskSource = (from: string, relativePath: string): SemanticRoute | null => {
    const routes = routeTargets(from, relativePath);
    const pattern = patternOf(packageBaseFor(relativePath), from);
    const named = routes.length === 1 ? routes : routes.filter((route) => route.pattern === pattern && isOwnUrl(route));
    const main = named.length === 1 ? named : named.filter((route) => !isLazyHalf(route));
    return main.length === 1 ? main[0]! : null;
  };
  // The router ignores the `from` of the mask when it resolves the target. It starts from that of the navigation, which can be anywhere.
  for (const mask of maskCalls) {
    const optionOf = (name: string): Expression | null => mask.options && propertyExpression(mask.options, name);
    const from = literal(optionOf("from"));
    const to = optionOf("to");
    const source = from ? maskSource(from, mask.relativePath) : null;
    if (source && to) addNavigation({ relativePath: mask.relativePath, place: to, target: to, kind: "masks_to", occurrence: "tanstack_route_mask" }, null, source.node);
    else addDiagnostic({
      severity: "warning",
      code: "web.tanstack_route_mask_unresolved",
      message: `TanStack Router createRouteMask from ${from ?? "<dynamic-route>"} does not state a target for exactly one route of its analysis unit`,
      path: mask.relativePath,
      profile_id: PROFILE_ID,
      evidence: semanticEvidence(mask.relativePath, spanFor(input.sources.get(mask.relativePath) ?? "", mask.call), "tanstack_route_mask_unresolved"),
      properties: { framework_semantic_issue: true },
    });
  }
  const routeIdKey = (relativePath: string, routeId: string): string => `${input.ownerForPath(relativePath).id}\0${routeId}`;
  const urlsByRouteId = (isKind: (route: RouteDeclaration) => boolean, urlOf: (position: RoutePosition) => string): Array<[string, string]> => (
    [...declarations.values()].filter(isKind).flatMap((route) => {
      const position = declarationPosition(route, []);
      return position ? [[routeIdKey(route.relativePath, position.id), urlOf(position)]] : [];
    })
  );
  const isCodeRoute = ({ kind }: RouteDeclaration): boolean => kind === "code";
  /** The ID says nothing about the URL of a code route with a custom ID, and of a virtual route such as `route("/_internal")`. */
  const virtualIds = new Set(virtualUrls.map(([key]) => key));
  /** The virtual routes with a URL that their ID does not show. It hides the URL of a `physical` file below them too. */
  const customUrls = virtualUrls.filter(([key, url]) => normalizeUrl(tanStackRouteUrl(key.split("\0")[1]!)) !== normalizeUrl(url));
  const isIdOfUrl = ([key]: readonly [string, string]): boolean => !virtualIds.has(key) && !customUrls.some(([parent]) => key.startsWith(`${parent}/`));
  const statedUrls = withoutConflicts([
    ...urlsByRouteId((route) => !isCodeRoute(route), ({ url }) => url).filter(isIdOfUrl),
    ...virtualUrls,
    ...urlsByRouteId(isCodeRoute, ({ url }) => url),
  ]);
  /** Null for a route that these files do not declare, or declare twice. */
  const routeIdUrl = (routeId: string, relativePath: string): string | null => statedUrls.get(routeIdKey(relativePath, routeId)) ?? null;
  const declaredUrl = (route: RouteDeclaration): string | null => {
    const position = declarationPosition(route, []);
    return position && (isCodeRoute(route) ? position.url : routeIdUrl(position.id, route.relativePath));
  };
  /** The URL of the route on which a relative target is based, without the base path. */
  const originUrl = (origin: NavigationOrigin, relativePath: string): string | null => {
    if (origin.kind === "path") return origin.path;
    if (origin.kind === "route-id") return routeIdUrl(origin.routeId, relativePath);
    return origin.kind === "route" ? declaredUrl(declarations.get(fileNameKey(origin.route))!) : null;
  };
  const navigationsIn = navigationReader({
    sourceFiles: input.sourceFiles,
    routerImports,
    declarationOf,
    isRoute: (name) => declarations.has(fileNameKey(name)),
  });
  for (const relativePath of input.sourceFiles.keys()) {
    if (!inPackageScope(relativePath)) continue;
    for (const navigation of navigationsIn(relativePath)) {
      const origin = navigation.origin && originUrl(navigation.origin, relativePath);
      addNavigation(navigation, origin, navigationSource(relativePath, navigation.node));
    }
  }

  // `createRoute` can make the exported route of a file, which no tree has to register.
  const exportedFileRoute = (route: RouteDeclaration): SemanticRoute | undefined => (
    [...fileRoutes.values()].find(({ entry, relativePath }) => relativePath === route.relativePath && entry?.routeVariable === route.name)
  );
  const declaredRoutes = [...declarations.values()].map((route) => ({
    node: (routeForDeclaration.get(route) ?? exportedFileRoute(route))?.node ?? null,
    relativePath: route.relativePath,
    name: route.name,
    kind: route.kind,
    parentName: route.parentName,
    declaration: route.node,
    options: route.options,
  }));
  const treeRouteIds = new Map([...fileRoutes].map(([entry, { node }]) => [node.id, entry.treeRouteId ?? ""]));
  const leftLayouts = new Map([...fileRoutes].map(([entry, { node }]) => [node.id, brokenOutLayouts(entry)]));
  return { ...frameworkSemanticResult({ nodes, sites, edges }, diagnostics), declaredRoutes, treeRouteIds, leftLayouts };
}
