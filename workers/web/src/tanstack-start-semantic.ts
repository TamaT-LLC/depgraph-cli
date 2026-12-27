import path from "node:path";
import { nodeSourceSpan as spanFor } from "./source-positions";
import {
  isCallExpression,
  isComputedPropertyName,
  isIdentifier,
  isObjectLiteralExpression,
  isPropertyAssignment,
  isSpreadAssignment,
  type CallExpression,
  type Expression,
  type Node,
  type ObjectLiteralElementLike,
  type ObjectLiteralExpression,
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
import { appendGroupedItem } from "./semantic-validation-utils";
import { effectiveExpression, effectiveItem, canSetName, literal, namedImports, propertyExpression, propertyName, setsName, unwrap, visit, withoutTypes } from "./tanstack-ast";
import { CALLED, type ChainStep } from "./tanstack-call-chain";
import { declarationFinder, declaredValue, declaringStatement, exportedNames, fileNameKey, type FileName, type ModuleFile } from "./tanstack-module-names";
import { isLocalName } from "./tanstack-scope";
import { collectTanStackRouterSemanticDelta, type DeclaredRoute, type TanStackRouterSemanticInput } from "./tanstack-router-semantic";
import { asObject, chainDeclarations, listItems, returnedObject, routeHandlers, type ChainDeclaration } from "./tanstack-start-syntax";
import type { TypeScriptRawDefinition } from "./typescript-semantic";
import {
  compareUtf8,
  conditionStates,
  preferredWebEnvironment,
  PROFILE_ID,
  type Condition,
  type Diagnostic,
  type Evidence,
  type GraphEdge,
  type GraphNode,
  type JsonValue,
  type ResolutionStatus,
} from "./types";
import type { PackageRecord } from "./workspace";

const FRAMEWORK = "tanstack-start" as const;
const EXTRACTOR = "tanstack-start-static-adapter";
const ROOT_ROUTE_KINDS: ReadonlySet<JsonValue | undefined> = new Set(["tanstack-file-root-route", "tanstack-code-root-route"]);
/** The chain that each function of Start begins. */
const STARTED_CHAINS: ReadonlyMap<string | undefined, StartedChain> = new Map<string, StartedChain>([
  ["createServerFn", { factory: "createServerFn", defaultType: "function", steps: [] }],
  ["createMiddleware", { factory: "createMiddleware", defaultType: "function", steps: [] }],
  ["createCsrfMiddleware", { factory: "createMiddleware", defaultType: "request", steps: [] }],
]);
/** The options of `createStart` that hold middleware. */
const GLOBAL_MIDDLEWARE = ["requestMiddleware", "functionMiddleware"];
const START_MODULES = new Set(["@tanstack/react-start", "@tanstack/start"]);

type Span = {
  start_line: number;
  start_column: number;
  end_line: number;
  end_column: number;
};

interface StartStep extends ChainStep {
  relativePath: string;
  /** Whether the step is one of the declaration that this one starts from. */
  isInherited: boolean;
}

/** A chain with the steps of the declarations that it starts from. */
interface StartedChain {
  factory: "createServerFn" | "createMiddleware";
  /** The type of middleware that does not state one. */
  defaultType: string;
  steps: StartStep[];
}

interface ServerFunctionDeclaration extends FileName {
  factoryCall: CallExpression;
  sourceSymbol: GraphNode | null;
  handler: Expression;
  handlerNode: GraphNode | null;
  steps: readonly StartStep[];
  node: GraphNode;
}

interface MiddlewareDeclaration extends FileName {
  /** Whether each call makes the middleware: `allow("admin")`. */
  isFunction: boolean;
  steps: readonly StartStep[];
  node: GraphNode;
}

/** A route and the file that states it. */
interface ItemMeaning {
  chain: ChainDeclaration | undefined;
  declaration: MiddlewareDeclaration | undefined;
  added: MiddlewareItem[] | null;
}

interface RouteRecord {
  relativePath: string;
  node: GraphNode;
}

/** An item of a list of middleware. */
interface MiddlewareItem {
  relativePath: string;
  expression: Expression;
  isInherited: boolean;
}

interface MiddlewareUse extends MiddlewareItem {
  declaration: MiddlewareDeclaration;
}

/** Where a list of middleware is written. */
interface MiddlewarePlace {
  label: string;
  scope: string;
  /** The scope of the items that a factory adds, where it is told apart. */
  inheritedScope?: string;
  occurrence: string;
  condition?: Record<string, string>;
}

const DEPENDENCY_PLACE: MiddlewarePlace = { label: "dependency", scope: "middleware", inheritedScope: "middleware-inherited", occurrence: "tanstack_start_middleware_dependency" };
const HANDLER_PLACE: MiddlewarePlace = { label: "handler", scope: "handler", inheritedScope: "handler-inherited", occurrence: "tanstack_start_handler_middleware" };
const ROUTE_PLACE: MiddlewarePlace = { label: "route", scope: "route-direct", occurrence: "tanstack_start_route_middleware" };
const INHERITED_ROOT_PLACE: MiddlewarePlace = { label: "route", scope: "route-inherited-root", occurrence: "tanstack_start_inherited_root_middleware" };
const INHERITED_LAYOUT_PLACE: MiddlewarePlace = { label: "route", scope: "route-inherited-layout", occurrence: "tanstack_start_inherited_layout_middleware" };
const REQUEST_PLACE: MiddlewarePlace = { label: "request", scope: "global-request", occurrence: "tanstack_start_global_request_middleware" };
const FUNCTION_PLACE: MiddlewarePlace = { label: "function", scope: "global-function", occurrence: "tanstack_start_global_function_middleware" };

const isRootRoute = ({ properties }: GraphNode): boolean => ROOT_ROUTE_KINDS.has(properties.route_kind);

const lastSegment = (route: JsonValue | undefined): string => String(route ?? "").split("/").at(-1)!;

/** The segment of a layout that the URL leaves out, or an empty text. */
function pathlessSegment(routeId: JsonValue | undefined, pattern: JsonValue | undefined): string {
  const segment = lastSegment(routeId);
  // `posts_` only leaves the layout `posts`. The URL has it without the underscore.
  return segment.replace(/_$/u, "") === lastSegment(pattern) ? "" : segment;
}

/** The pathless layouts that a route leaves: `_auth` for the ID `/_auth_/public`. */
function brokenOutLayouts(treeRouteId: string | undefined): string[] {
  return (treeRouteId ?? "").split("/").slice(1).filter((segment) => /^_.+_$/u.test(segment)).map((segment) => segment.slice(0, -1));
}

/** The place of the middleware that a route takes from one above it. */
function inheritedPlace(route: GraphNode, treeRouteId: string | undefined): MiddlewarePlace {
  if (isRootRoute(route)) return INHERITED_ROOT_PLACE;
  const layout = pathlessSegment(treeRouteId ?? route.properties.route_id, route.properties.route_pattern);
  return layout ? {
    label: "route",
    scope: "route-inherited-pathless",
    occurrence: "tanstack_start_inherited_pathless_middleware",
    condition: { "tanstack.start.pathless_layout": layout },
  } : INHERITED_LAYOUT_PLACE;
}

export interface TanStackStartSemanticInput extends TanStackRouterSemanticInput {
  moduleFile: ModuleFile;
}

export interface TanStackStartSemanticResult {
  delta: FrameworkSemanticDelta;
  diagnostics: Array<Omit<Diagnostic, "id">>;
}

function evidence(
  relativePath: string,
  span: Span,
  occurrenceKind: string,
  properties: Record<string, JsonValue> = {},
): Evidence[] {
  const common = {
    extractor: EXTRACTOR,
    extractor_version: WEB_FRAMEWORK_SEMANTIC_EXTRACTOR_VERSION,
    path: relativePath,
    ...span,
  };
  const shared: Record<string, JsonValue> = {
    profile_id: PROFILE_ID,
    framework: FRAMEWORK,
    occurrence_kind: occurrenceKind,
    ...properties,
  };
  return [
    { kind: "semantic", ...common, properties: { ...shared, contract_version: WEB_FRAMEWORK_SEMANTIC_CAPABILITY } },
    { kind: "source", ...common, properties: shared },
  ];
}

function identifierText(expression: Expression | null | undefined): string | null {
  if (!expression) return null;
  const value = unwrap(expression);
  return isIdentifier(value) ? value.text : null;
}

/** The name of an expression, unless the code around it declares the name for something else. */
function topLevelName(expression: Expression | undefined): string | null {
  const name = identifierText(expression);
  return name !== null && isLocalName(expression!, name) ? null : name;
}

/** The functions that the router calls to load a route. `loader` can also be an object with a `handler`. */
function routeHooks(options: ObjectLiteralExpression | null): Expression[] {
  const loader = propertyExpression(options, "loader");
  const handler = loader && isObjectLiteralExpression(loader) ? propertyExpression(loader, "handler") : loader;
  return [handler, propertyExpression(options, "beforeLoad")].filter((value) => value !== null);
}

function stepNamed<Step extends ChainStep>(steps: readonly Step[], ...names: string[]): Step | undefined {
  return steps.findLast(({ name }) => names.includes(name));
}

/** The object that a step gets as its options. */
function optionsOf(step: ChainStep | undefined): ObjectLiteralExpression | null {
  const options = step?.call.arguments[0];
  return options && isObjectLiteralExpression(options) ? options : null;
}

/** The items that can replace a member of an object, or add it where there is none. */
function replacementsOf({ properties }: ObjectLiteralExpression, name: string): Node[] {
  return properties.slice(properties.findLastIndex((item) => setsName(item, name)) + 1).filter((item) => canSetName(item, name));
}

/** The method of an object: undefined without one, null where only running the code tells it. */
function methodOf(object: ObjectLiteralExpression): string | null | undefined {
  const method = effectiveItem(object, "method");
  return method && (isPropertyAssignment(method) ? literal(withoutTypes(method.initializer)) : null);
}

function statedMethod({ call: { arguments: [options] } }: ChainStep): string | null | undefined {
  if (!options) return undefined;
  const value = withoutTypes(options);
  return isObjectLiteralExpression(value) ? methodOf(value) : literal(value);
}

/** The last options with a method win: `authedFn({ method: "POST" })` changes the method of its factory. */
function httpMethod(steps: readonly ChainStep[]): string | null {
  const methods = steps.filter(({ name }) => name === CALLED).map(statedMethod);
  const last = methods.findLast((method) => method !== undefined);
  return last === undefined ? "GET" : last && last.toUpperCase();
}

function itemsIn(relativePath: string, list: Expression | null | undefined, isInherited = false): MiddlewareItem[] {
  return listItems(list).map((expression) => ({ relativePath, expression, isInherited }));
}

/** Each `middleware()` of a server function adds to those before it. That of middleware replaces them. */
function middlewareItems({ factory, steps }: { factory: StartedChain["factory"]; steps: readonly StartStep[] }): MiddlewareItem[] {
  return steps
    .filter(({ name }) => name === "middleware")
    .slice(factory === "createMiddleware" ? -1 : 0)
    .flatMap(({ call, relativePath, isInherited }) => itemsIn(relativePath, call.arguments[0], isInherited));
}

/** The name that an item uses, called or not. It is empty for other expressions. */
function usedName({ expression }: MiddlewareItem): { name: string; isCalled: boolean } {
  const value = withoutTypes(expression);
  const isCalled = isCallExpression(value);
  return { name: identifierText(isCalled ? value.expression : value) ?? "", isCalled };
}

function serverFunctionNode(
  owner: PackageRecord,
  symbol: GraphNode | null,
  relativePath: string,
  name: string,
  method: string | null,
  handler: GraphNode | null,
  validator: GraphNode | null,
  declarationSpan: Span,
): GraphNode {
  const semanticResolver = symbol?.properties.resolver_identity;
  const resolverIdentity = typeof semanticResolver === "string" && semanticResolver.length > 0
    ? semanticResolver
    : `tanstack-start-static:${JSON.stringify([owner.locator, relativePath, name, "server-function"])}`;
  const environment = preferredWebEnvironment("server");
  const serverFunctionKind = "tanstack-start-server-function";
  const canonicalIdentity: Record<string, JsonValue> = {
    framework: FRAMEWORK,
    package_locator: owner.locator,
    server_function_kind: serverFunctionKind,
    environment,
    resolver_identity: resolverIdentity,
  };
  const id = stableId("server_function", canonicalIdentity);
  return {
    id,
    kind: "server_function",
    locator: `server-function://tanstack-start/${encodeURIComponent(owner.locator)}/${id}`,
    display_name: name,
    properties: {
      framework: FRAMEWORK,
      package_locator: owner.locator,
      server_function_kind: serverFunctionKind,
      environment,
      profile_id: PROFILE_ID,
      canonical_identity: canonicalIdentity,
      resolver_identity: resolverIdentity,
      source_path: relativePath,
      // Static identities have no TypeScript symbol span; the declaration
      // anchors their declared_in site instead.
      source_span: symbol?.properties.source_span ?? declarationSpan,
      typescript_definition_id: symbol?.id ?? null,
      static_definition_identity: symbol === null,
      http_method: method,
      handler_definition_id: handler?.id ?? null,
      validator_definition_id: validator?.id ?? null,
      production_rpc_id: null,
      production_rpc_id_status: "build-unobserved",
      build_boundary_reason: "tanstack_start_internal_virtual_module_unobserved",
    },
  };
}

function middlewareNode(
  owner: PackageRecord,
  symbol: GraphNode | null,
  relativePath: string,
  name: string,
  scope: string,
  handler: GraphNode | null,
): GraphNode {
  const semanticResolver = symbol?.properties.resolver_identity;
  const resolverIdentity = typeof semanticResolver === "string" && semanticResolver.length > 0
    ? semanticResolver
    : `tanstack-start-static:${JSON.stringify([owner.locator, relativePath, name, "middleware", scope])}`;
  const environment = preferredWebEnvironment("server");
  const middlewareKind = `tanstack-start-${scope}-middleware`;
  const canonicalIdentity: Record<string, JsonValue> = {
    framework: FRAMEWORK,
    package_locator: owner.locator,
    middleware_kind: middlewareKind,
    environment,
    resolver_identity: resolverIdentity,
    scope,
  };
  const id = stableId("middleware", canonicalIdentity);
  return {
    id,
    kind: "middleware",
    locator: `middleware://tanstack-start/${encodeURIComponent(owner.locator)}/${id}`,
    display_name: name,
    properties: {
      framework: FRAMEWORK,
      package_locator: owner.locator,
      middleware_kind: middlewareKind,
      environment,
      profile_id: PROFILE_ID,
      canonical_identity: canonicalIdentity,
      resolver_identity: resolverIdentity,
      scope,
      source_path: relativePath,
      source_span: symbol?.properties.source_span ?? null,
      typescript_definition_id: symbol?.id ?? null,
      static_definition_identity: symbol === null,
      handler_definition_id: handler?.id ?? null,
    },
  };
}

function breakoutMiddlewareNode(owner: PackageRecord, relativePath: string, layout: string): GraphNode {
  const environment = preferredWebEnvironment("server");
  const scope = `route:${relativePath}`;
  const resolverIdentity = `${owner.locator}#${relativePath}#middleware-breakout:${layout}`;
  const middlewareKind = "tanstack-start-middleware-breakout";
  const canonicalIdentity: Record<string, JsonValue> = {
    framework: FRAMEWORK,
    package_locator: owner.locator,
    middleware_kind: middlewareKind,
    environment,
    resolver_identity: resolverIdentity,
    scope,
  };
  const id = stableId("middleware", canonicalIdentity);
  return {
    id,
    kind: "middleware",
    locator: `middleware://tanstack-start/${encodeURIComponent(owner.locator)}/${id}`,
    display_name: `middleware-breakout:${layout}`,
    properties: {
      framework: FRAMEWORK,
      package_locator: owner.locator,
      middleware_kind: middlewareKind,
      environment,
      profile_id: PROFILE_ID,
      canonical_identity: canonicalIdentity,
      resolver_identity: resolverIdentity,
      scope,
      source_path: relativePath,
      inherited_from: layout,
      middleware_inheritance: "break-out",
    },
  };
}

interface VersionBound {
  operator: string | null;
  version: string;
}

function isVersionOne({ version }: VersionBound): boolean {
  return /^v?0*1(?!\d)/iu.test(version);
}

function isBelowVersionTwo({ operator, version }: VersionBound): boolean {
  return operator === "<" && /^v?2(?:\.0){0,2}$/iu.test(version);
}

function targetsSupportedMajor(range: string): boolean {
  const versionPattern = "v?\\d+(?:\\.(?:\\d+|x|\\*)){0,2}(?:-[0-9A-Za-z.-]+)?";
  const parseAlternative = (value: string): VersionBound[] | null => {
    const normalized = value
      .replace(/^([~^=])\s+/u, "$1")
      .replace(/(>=|<=|>|<)\s+/gu, "$1")
      .trim();
    const simple = normalized.match(new RegExp(`^([~^=])?(${versionPattern})$`, "iu"));
    if (simple?.[2]) return [{ operator: simple[1] ?? null, version: simple[2] }];
    const hyphen = normalized.match(new RegExp(`^(${versionPattern})\\s+-\\s+(${versionPattern})$`, "iu"));
    if (hyphen?.[1] && hyphen[2]) return [
      { operator: null, version: hyphen[1] },
      { operator: null, version: hyphen[2] },
    ];
    const comparators = normalized.split(/[\s,]+/u).filter(Boolean).map((part) => (
      part.match(new RegExp(`^(>=|<=|>|<)(${versionPattern})$`, "iu"))
    ));
    if (comparators.length === 0 || comparators.some((token) => !token?.[1] || !token[2])) return null;
    return comparators.map((token) => ({ operator: token![1]!, version: token![2]! }));
  };
  const alternatives = range.trim().split("||").map((value) => value.trim()).filter(Boolean);
  if (alternatives.length === 0) return false;
  return alternatives.every((alternative) => {
    const tokens = parseAlternative(alternative) ?? [];
    return tokens.some(isVersionOne) && tokens.every((token) => isVersionOne(token) || isBelowVersionTwo(token));
  });
}

function supportedVersion(owner: PackageRecord): boolean {
  const range = owner.dependencies.get("@tanstack/react-start")?.range
    ?? owner.dependencies.get("@tanstack/start")?.range;
  return typeof range === "string" && targetsSupportedMajor(range);
}

export function collectTanStackStartSemanticDelta(
  input: TanStackStartSemanticInput,
): TanStackStartSemanticResult {
  const routeResult = collectTanStackRouterSemanticDelta(input);
  const nodes = new Map(routeResult.delta.nodes.map((node) => [node.id, node]));
  const sites = new Map(routeResult.delta.sites.map((site) => [site.id, site]));
  const edges = new Map(routeResult.delta.edges.map((edge) => [edge.id, edge]));
  const diagnostics = [...routeResult.diagnostics];
  const addNode = (node: GraphNode): GraphNode => {
    const existing = nodes.get(node.id);
    if (existing && JSON.stringify(existing) !== JSON.stringify(node)) throw new Error(`TanStack Start collector produced conflicting node ${node.id}`);
    nodes.set(node.id, existing ?? node);
    return existing ?? node;
  };
  const addDiagnostic = (diagnostic: Omit<Diagnostic, "id">): void => {
    if (!diagnostics.some((item) => item.code === diagnostic.code && item.path === diagnostic.path && item.message === diagnostic.message)) diagnostics.push(diagnostic);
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
    const relationEvidence = evidence(relativePath, span, occurrenceKind, { ...properties, ...(algorithm ? { algorithm } : {}) });
    emitFrameworkSemanticRelation(
      { sites, edges },
      {
        source, targets: targetsValue, kind, specifier, relativePath, span,
        condition: relationCondition, environment: preferredWebEnvironment(environment),
        profileId: PROFILE_ID, resolutionStatus: status, precision: null, reason,
        evidence: relationEvidence, generated: false,
      },
      { conflictSubject: "TanStack Start collector", emptyTargetSubject: "TanStack Start relation" },
    );
  };

  const codeLinks = frameworkCodeLinkEmitter({ sites, edges }, PROFILE_ID, (relativePath) => input.fileNode(relativePath), evidence, "TanStack Start collector");
  const definitionsByPath = new Map<string, TypeScriptRawDefinition[]>();
  for (const definition of input.definitions.definitions) {
    if (definition.graphKind !== "symbol") continue;
    const values = definitionsByPath.get(definition.relativePath) ?? [];
    values.push(definition);
    definitionsByPath.set(definition.relativePath, values);
  }
  const definitionsIn = (relativePath: string, { pos, end }: Node): TypeScriptRawDefinition[] => (
    (definitionsByPath.get(relativePath) ?? []).filter(({ startOffset, endOffset }) => startOffset >= pos && endOffset <= end)
  );
  /** The definition of a top-level name. A method or an inner function can have the same name. */
  const definitionNamed = (relativePath: string, name: string): TypeScriptRawDefinition | null => {
    const sourceFile = input.sourceFiles.get(relativePath);
    const statement = sourceFile && declaringStatement(sourceFile, name);
    if (!statement) return null;
    return definitionsIn(relativePath, statement)
      .filter(({ displayName }) => displayName === name)
      .sort((left, right) => (right.endOffset - right.startOffset) - (left.endOffset - left.startOffset) || compareUtf8(left.key, right.key))[0] ?? null;
  };
  /** The definitions around a node, from the inside out. */
  const containingDefinitions = (relativePath: string, node: Node): TypeScriptRawDefinition[] => {
    const sourceFile = input.sourceFiles.get(relativePath);
    if (!sourceFile) return [];
    const start = node.getStart(sourceFile);
    const end = node.getEnd();
    return (definitionsByPath.get(relativePath) ?? [])
      .filter((definition) => definition.startOffset <= start && definition.endOffset >= end)
      .sort((left, right) => (left.endOffset - left.startOffset) - (right.endOffset - right.startOffset) || compareUtf8(left.key, right.key));
  };
  const moduleInitializerFor = (relativePath: string): GraphNode | null => {
    const definition = (definitionsByPath.get(relativePath) ?? []).find((candidate) => (
      candidate.semanticKind === "generated_module_initializer"
      || candidate.displayName.endsWith(" module initializer")
    ));
    return definition ? input.definitionNode(definition.key) : null;
  };

  const owners = new Map([...input.routeFiles].map((relativePath) => {
    const owner = input.ownerForPath(relativePath);
    return [owner.locator, owner];
  }));
  for (const owner of owners.values()) {
    if (supportedVersion(owner)) continue;
    addDiagnostic({
      severity: "warning",
      code: "web.tanstack_start_version_unsupported",
      message: `TanStack Start server-function semantics are unsupported for declared version ${owner.dependencies.get("@tanstack/react-start")?.range ?? owner.dependencies.get("@tanstack/start")?.range ?? "unknown"}`,
      path: owner.manifestPath,
      profile_id: PROFILE_ID,
      properties: { framework_semantic_issue: true },
    });
  }
  const supportedOwners = new Set([...owners.values()].filter(supportedVersion).map((owner) => owner.locator));

  const serverFunctions = new Map<string, ServerFunctionDeclaration>();
  const middleware = new Map<string, MiddlewareDeclaration>();
  const supportedSourceFiles = new Map([...input.sourceFiles].filter(([relativePath]) => supportedOwners.has(input.ownerForPath(relativePath).locator)));
  const startImports = new Map([...supportedSourceFiles].map(([relativePath, sourceFile]) => [relativePath, namedImports(sourceFile, START_MODULES)]));
  const chains = [...supportedSourceFiles].flatMap(([relativePath, sourceFile]) => chainDeclarations(relativePath, sourceFile));
  const chainByName = new Map(chains.map((chain) => [fileNameKey(chain), chain]));
  const declarationOf = declarationFinder(supportedSourceFiles, input.moduleFile);
  const declared = <Declaration>(declarations: ReadonlyMap<string, Declaration>, used: FileName): Declaration | undefined => {
    const reference = declarationOf(used);
    return reference ? declarations.get(fileNameKey(reference)) : undefined;
  };
  /** The function that runs on the server. Before `.handler()` existed, it was the second argument: `createServerFn("GET", fn)`. */
  const handlerOf = (chain: ChainDeclaration): Expression | undefined => {
    const step = stepNamed(chain.steps, "handler");
    if (step) return step.call.arguments[0];
    return startFactory(chain) === "createServerFn" ? chain.steps[0]?.call.arguments[1] : undefined;
  };
  /** Whether other chains can start from this one. */
  const isExtensible = (chain: ChainDeclaration): boolean => chain.isConstant && !handlerOf(chain);
  const factoryOf = ({ relativePath, root: name }: ChainDeclaration): ChainDeclaration | null => {
    const factory = declared(chainByName, { relativePath, name });
    return factory && isExtensible(factory) ? factory : null;
  };
  const startFactory = ({ relativePath, root }: ChainDeclaration): string | undefined => startImports.get(relativePath)?.get(root);
  const makesServerFunctions = ({ isFunction }: ChainDeclaration, { factory }: StartedChain): boolean => isFunction && factory === "createServerFn";
  const extensionsOf = Map.groupBy(chains, factoryOf);
  /** The Start API that each chain comes from, also through other declarations. */
  const startedFrom = new Map<ChainDeclaration, StartedChain>();
  const addStarted = (chain: ChainDeclaration, base: StartedChain | undefined): void => {
    // The arguments of a function that makes server functions are not the options of one, so it is not read.
    if (base && !makesServerFunctions(chain, base)) startedFrom.set(chain, base);
  };
  for (const chain of chains) addStarted(chain, STARTED_CHAINS.get(startFactory(chain)));
  for (const [factory, base] of startedFrom) for (const chain of extensionsOf.get(factory) ?? []) addStarted(chain, base);
  /** Reads a chain together with the declarations that it starts from. Null when it does not come from a Start API. */
  const startedChain = (chain: ChainDeclaration): StartedChain | null => {
    const base = startedFrom.get(chain);
    if (!base) return null;
    const line = [chain];
    while (!STARTED_CHAINS.has(startFactory(line.at(-1)!))) line.push(factoryOf(line.at(-1)!)!);
    const steps = line.reverse().flatMap((declaration) => (
      declaration.steps.map((step) => ({ ...step, relativePath: declaration.relativePath, isInherited: declaration !== chain }))
    ));
    return { ...base, steps };
  };
  const spanIn = (relativePath: string, node: Node): Span => spanFor(input.sources.get(relativePath) ?? "", node);
  const definitionNode = (definition: TypeScriptRawDefinition | null): GraphNode | null => (definition ? input.definitionNode(definition.key) : null);
  const importedDefinition = (used: FileName): TypeScriptRawDefinition | null => {
    const found = declarationOf(used);
    return found && definitionNamed(found.relativePath, found.name);
  };
  /** The definition that an expression names or that is around it. */
  const definitionAt = (relativePath: string, node: Node): TypeScriptRawDefinition | null => {
    if (!isIdentifier(node)) return containingDefinitions(relativePath, node)[0] ?? null;
    return isLocalName(node, node.text) ? null : importedDefinition({ relativePath, name: node.text });
  };
  const definitionNodeOf = (relativePath: string, expression: Expression | undefined): GraphNode | null => (
    expression ? definitionNode(definitionAt(relativePath, unwrap(expression))) : null
  );
  /** The places that have a warning. The same text can be true of several places in a file. */
  const warnedPlaces = new Set<string>();
  const warnAt = (relativePath: string, node: Node, code: string, message: string, occurrenceKind: string): void => {
    const span = spanIn(relativePath, node);
    const place = JSON.stringify([relativePath, span, code, message]);
    if (!warnedPlaces.has(place)) diagnostics.push({
      severity: "warning",
      code,
      message,
      path: relativePath,
      profile_id: PROFILE_ID,
      evidence: evidence(relativePath, span, occurrenceKind),
      properties: { framework_semantic_issue: true },
    });
    warnedPlaces.add(place);
  };
  /** Whether a node names a constant like `{ middleware, handler }`, which is no function. */
  const namesObject = (relativePath: string, node: Node): boolean => {
    const found = isIdentifier(node) ? declarationOf({ relativePath, name: node.text }) : null;
    const sourceFile = found && input.sourceFiles.get(found.relativePath);
    return sourceFile ? asObject(declaredValue(sourceFile, found.name)) !== null : false;
  };
  const functionDefinition = (relativePath: string, handler: Node): TypeScriptRawDefinition | null => {
    const definition = definitionAt(relativePath, handler);
    // Of `wrap(run)` only the definition around it is known.
    return isIdentifier(handler) || definition?.endOffset === handler.getEnd() ? definition : null;
  };
  /** The function that a handler names or states in place. */
  const functionNode = (relativePath: string, handler: Node): GraphNode | null => (
    namesObject(relativePath, handler) ? null : definitionNode(functionDefinition(relativePath, handler))
  );
  const addMiddleware = (chain: ChainDeclaration, { steps, defaultType }: StartedChain, symbol: GraphNode | null): void => {
    const { relativePath, name, isFunction } = chain;
    const server = stepNamed(steps, "server");
    const handler = server ? definitionNodeOf(server.relativePath, server.call.arguments[0]) : null;
    const scope = literal(propertyExpression(optionsOf(steps[0]), "type")) ?? defaultType;
    const node = addNode(middlewareNode(input.ownerForPath(relativePath), symbol, relativePath, name, scope, handler));
    middleware.set(fileNameKey(chain), { relativePath, name, isFunction, steps, node });
  };
  const addServerFunction = (chain: ChainDeclaration, steps: readonly StartStep[], handler: Expression, symbol: GraphNode | null): void => {
    const { relativePath, name, declaration } = chain;
    const validator = stepNamed(steps, "validator", "inputValidator");
    const handlerNode = definitionNodeOf(relativePath, handler);
    const node = addNode(serverFunctionNode(
      input.ownerForPath(relativePath),
      symbol,
      relativePath,
      name,
      httpMethod(steps),
      handlerNode,
      validator ? definitionNodeOf(validator.relativePath, validator.call.arguments[0]) : null,
      spanIn(relativePath, declaration),
    ));
    emitFrameworkCodeLinks(codeLinks, node, symbol);
    serverFunctions.set(fileNameKey(chain), {
      relativePath,
      name,
      factoryCall: chain.steps[0]!.call,
      sourceSymbol: symbol ?? moduleInitializerFor(relativePath),
      handler,
      handlerNode,
      steps,
      node,
    });
  };
  for (const chain of chains) {
    const { relativePath, name, declaration } = chain;
    const base = startedFrom.get(chain);
    if (!base) continue;
    const { factory } = base;
    const isMiddleware = factory === "createMiddleware";
    if (!chain.isConstant) {
      warnAt(relativePath, declaration, "web.tanstack_start_mutable_declaration_unsupported",
        `TanStack Start ${factory} declaration ${name} is mutable and was not promoted to a canonical semantic node`,
        "tanstack_start_mutable_declaration_unsupported");
      continue;
    }
    const handler = handlerOf(chain);
    // Without a handler it is a factory, which no code can call as a server function.
    if (!isMiddleware && !handler) continue;
    const symbol = definitionNode(definitionNamed(relativePath, name));
    if (isMiddleware) addMiddleware(chain, startedChain(chain)!, symbol);
    else if (handler) addServerFunction(chain, startedChain(chain)!.steps, handler, symbol);
  }

  /** The middleware that a chain stands for in a list. */
  const middlewareIn = (chain: ChainDeclaration, isCalled: boolean): MiddlewareDeclaration | undefined => {
    const declaration = middleware.get(fileNameKey(chain));
    return declaration?.isFunction === isCalled ? declaration : undefined;
  };
  /** A factory for server functions in a list stands for the middleware that it adds. */
  const factoryItems = (chain: ChainDeclaration): MiddlewareItem[] | null => {
    const started = isExtensible(chain) ? startedChain(chain) : null;
    return started?.factory === "createServerFn" ? middlewareItems(started).map((item) => ({ ...item, isInherited: true })) : null;
  };
  const chainIn = (item: MiddlewareItem): ChainDeclaration | undefined => {
    const { name } = usedName(item);
    return isLocalName(item.expression, name) ? undefined : declared(chainByName, { relativePath: item.relativePath, name });
  };
  /** The declaration that an item names, and the items that a factory adds in its place. */
  const itemMeaning = (item: MiddlewareItem): ItemMeaning => {
    const chain = chainIn(item);
    const declaration = chain && middlewareIn(chain, usedName(item).isCalled);
    return { chain, declaration, added: chain && !declaration ? factoryItems(chain) : null };
  };
  /** The declarations of a list. Reports the items for which the code does not state one. */
  const usesIn = (items: readonly MiddlewareItem[], place: MiddlewarePlace): MiddlewareUse[] => {
    const uses: MiddlewareUse[] = [];
    const queue = [...items];
    // Several lists can hold one factory, and its middleware is the same in each.
    const expanded = new Set<ChainDeclaration>();
    for (const item of queue) {
      const { chain, declaration, added } = itemMeaning(item);
      if (declaration) uses.push({ ...item, declaration });
      else if (!chain || !added) warnUndeclared(item, usedName(item).name || "<dynamic>", place);
      else if (!expanded.has(chain)) queue.push(...added);
      if (chain) expanded.add(chain);
    }
    return uses;
  };
  const warnUndeclared = ({ relativePath, expression }: MiddlewareItem, name: string, { label }: MiddlewarePlace): void => warnAt(
    relativePath, expression, "web.tanstack_start_middleware_unresolved",
    `TanStack Start ${label} middleware ${name} could not be correlated to an immutable createMiddleware declaration`,
    `tanstack_start_${label.replace(" ", "_")}_middleware_unresolved`,
  );
  const addMiddlewareUses = (source: GraphNode, uses: readonly MiddlewareUse[], place: MiddlewarePlace): void => {
    for (const { relativePath, expression, isInherited, declaration } of uses) addRelation(
      source,
      [declaration.node],
      "uses_middleware",
      declaration.name,
      relativePath,
      spanIn(relativePath, expression),
      condition("server", { ...place.condition, "tanstack.start.middleware_scope": (isInherited && place.inheritedScope) || place.scope }),
      "server",
      place.occurrence,
    );
  };
  for (const { node, steps } of middleware.values()) {
    addMiddlewareUses(node, usesIn(middlewareItems({ factory: "createMiddleware", steps }), DEPENDENCY_PLACE), DEPENDENCY_PLACE);
  }

  for (const serverFunction of serverFunctions.values()) {
    const source = input.sources.get(serverFunction.relativePath) ?? "";
    const handler = serverFunction.handlerNode;
    addRelation(
      serverFunction.node,
      [handler ?? input.unknownTarget()],
      "handled_by",
      handler?.display_name ?? "<unresolved-handler>",
      serverFunction.relativePath,
      spanFor(source, serverFunction.handler),
      condition("server", { "tanstack.start.handler": "server-function" }),
      "server",
      "tanstack_start_server_handler",
      handler ? "resolved" : "unresolved",
      handler ? null : "tanstack_start_handler_definition_unresolved",
    );
    addMiddlewareUses(serverFunction.node, usesIn(middlewareItems({ factory: "createServerFn", steps: serverFunction.steps }), HANDLER_PLACE), HANDLER_PLACE);
    if (serverFunction.sourceSymbol) addRelation(
      serverFunction.sourceSymbol,
      [input.unknownTarget()],
      "client_stub_for",
      serverFunction.name,
      serverFunction.relativePath,
      spanFor(source, serverFunction.factoryCall),
      condition("browser", { "tanstack.start.rpc_id": "build-unobserved" }),
      "browser",
      "tanstack_start_build_stub_unobserved",
      "unresolved",
      "tanstack_start_internal_virtual_module_unobserved",
    );
    addDiagnostic({
      severity: "info",
      code: "web.tanstack_start_build_rpc_id_unobserved",
      message: `Production RPC ID and internal virtual client stub for ${serverFunction.name} require build evidence and were not guessed during safe scan`,
      path: serverFunction.relativePath,
      profile_id: PROFILE_ID,
      evidence: evidence(serverFunction.relativePath, spanFor(source, serverFunction.factoryCall), "tanstack_start_build_stub_unobserved"),
      properties: { framework_semantic_issue: true },
    });
  }

  const routeNodesByPath = new Map<string, GraphNode[]>();
  const componentsByDefinitionId = new Map<string, GraphNode>();
  for (const node of nodes.values()) {
    if (node.properties.framework !== FRAMEWORK) continue;
    const sourcePath = node.properties.source_path;
    if (typeof sourcePath === "string" && node.kind === "route") {
      const values = routeNodesByPath.get(sourcePath) ?? [];
      values.push(node);
      routeNodesByPath.set(sourcePath, values);
    }
    if (node.kind === "component" && typeof node.properties.typescript_definition_id === "string") {
      componentsByDefinitionId.set(node.properties.typescript_definition_id, node);
    }
  }

  const { declaredRoutes, treeRouteIds } = routeResult;
  const routeAt = (relativePath: string, node: Node): GraphNode | undefined => {
    const routes = declaredRoutes.filter((route) => route.relativePath === relativePath);
    const containing = routes.find(({ declaration }) => declaration.pos <= node.pos && declaration.end >= node.end);
    if (containing?.node) return containing.node;
    // Code beside several routes belongs to none of them.
    return routes.length > 1 ? undefined : routeNodesByPath.get(relativePath)?.sort((left, right) => compareUtf8(left.id, right.id))[0];
  };
  /** Whether a definition is the variable of a route. The router collector can take it for the component of the route. */
  const holdsRoute = ({ relativePath, endOffset, startOffset }: TypeScriptRawDefinition): boolean => declaredRoutes.some((route) => (
    route.relativePath === relativePath && startOffset < route.declaration.end && endOffset >= route.declaration.end
  ));
  const callerOf = (relativePath: string, node: Node): GraphNode | null => {
    const definitions = containingDefinitions(relativePath, node);
    // A callback belongs to the component around it.
    const component = definitions
      .filter((definition) => !holdsRoute(definition))
      .flatMap((definition) => componentsByDefinitionId.get(definitionNode(definition)?.id ?? "") ?? [])[0];
    return component ?? routeAt(relativePath, node) ?? definitionNode(definitions[0] ?? null);
  };
  /** Adds the call of a server function at `node`, if the expression names one. */
  const addRpcCall = (relativePath: string, expression: Expression | undefined, node: Node): void => {
    const name = topLevelName(expression);
    if (name === null) return;
    const target = declared(serverFunctions, { relativePath, name });
    const caller = target && callerOf(relativePath, node);
    if (caller) addRelation(
      caller,
      [target.node],
      "rpc_call",
      name,
      relativePath,
      spanIn(relativePath, node),
      condition("browser", { "tanstack.start.rpc": "client-call" }),
      "browser",
      "tanstack_start_client_rpc_call",
    );
  };
  for (const [relativePath, sourceFile] of supportedSourceFiles) {
    const imports = startImports.get(relativePath);
    // The hook gives the component a function that calls the server function.
    const isHook = (called: Expression): boolean => imports?.get(topLevelName(called) ?? "") === "useServerFn";
    visit(sourceFile, (node) => {
      if (isCallExpression(node)) addRpcCall(relativePath, isHook(node.expression) ? node.arguments[0] : node.expression, node);
    });
  }

  const addRouteHandlers = (route: GraphNode, relativePath: string, server: Expression | null): void => {
    const { handlers, unread } = routeHandlers(server);
    for (const { method, handler, middleware: list, node, unclear } of handlers) {
      const target = handler && functionNode(relativePath, handler);
      const methodCondition = { "tanstack.start.http_method": method };
      // A method can state only middleware.
      if (handler || unclear.length > 0) addRelation(
        route,
        [target ?? input.unknownTarget()],
        "handled_by",
        target?.display_name ?? "<unresolved-handler>",
        relativePath,
        spanIn(relativePath, handler ?? node),
        condition("server", { ...methodCondition, "tanstack.start.handler": "server-route" }),
        "server",
        "tanstack_start_server_route_handler",
        target ? "resolved" : "unresolved",
        target ? null : "tanstack_start_handler_definition_unresolved",
      );
      const place = { label: "route handler", scope: "route-handler", occurrence: "tanstack_start_route_handler_middleware", condition: methodCondition };
      addMiddlewareUses(route, usesIn(itemsIn(relativePath, list), place), place);
    }
    warnUnread(relativePath, unread);
  };
  const warnUnread = (relativePath: string, unread: readonly Node[]): void => {
    for (const node of unread) warnAt(relativePath, node, "web.tanstack_start_server_handlers_unresolved",
      "TanStack Start server options of a route are not all stated as an object, so handlers or middleware can be missing",
      "tanstack_start_server_handlers_unresolved");
  };
  /** The middleware that the options of a route state, by node ID of the route. */
  const directMiddleware = new Map<string, MiddlewareUse[]>();
  const routesWithPath = new Set<string>();
  for (const { relativePath, declaration, options } of declaredRoutes) {
    if (!supportedSourceFiles.has(relativePath)) continue;
    for (const value of routeHooks(options)) addRpcCall(relativePath, value, value);
    const route = routeAt(relativePath, declaration);
    if (!route) continue;
    const server = effectiveExpression(options, "server");
    const uses = usesIn(itemsIn(relativePath, effectiveExpression(asObject(server), "middleware")), ROUTE_PLACE);
    addMiddlewareUses(route, uses, ROUTE_PLACE);
    for (const use of uses) appendGroupedItem(directMiddleware, route.id, use);
    addRouteHandlers(route, relativePath, server);
    if (options) warnUnread(relativePath, replacementsOf(options, "server"));
    // The URL has the path of a code route, also when its ID differs.
    if (propertyExpression(options, "path")) routesWithPath.add(route.id);
  }

  const routeRecords = [...routeNodesByPath].flatMap(([relativePath, routeNodes]) => routeNodes.map((node) => ({ relativePath, node })));
  const rootRoutes = routeRecords.filter(({ node }) => isRootRoute(node));
  const codeRootInstances = new Set(rootRoutes
    .filter(({ node }) => node.properties.route_kind === "tanstack-code-root-route")
    .map(({ node }) => node.properties.router_instance));
  /** Whether two routes of a file belong to different trees. The code routes below a file root have an instance of their own. */
  const isOtherTree = (root: GraphNode, route: GraphNode): boolean => {
    const [rootInstance, routeInstance] = [root, route].map(({ properties }) => properties.router_instance);
    return rootInstance !== routeInstance && [rootInstance, routeInstance].some((instance) => codeRootInstances.has(instance));
  };
  const parentsOf = new Map<string, GraphNode[]>();
  const parentEdges = [...edges.values()].filter(({ kind, resolution_status: status }) => kind === "parent_route" && status === "resolved");
  const isDeclaredParent = (edge: GraphEdge): boolean => conditionStates(edge.condition, "tanstack.parent_basis", ["declared"]);
  const withDeclaredParent = new Set(parentEdges.filter(isDeclaredParent).map(({ source }) => source));
  for (const edge of parentEdges) {
    const parent = nodes.get(edge.target);
    // The router runs the middleware of `getParentRoute`, also when another route registers the child.
    if (parent && (isDeclaredParent(edge) || !withDeclaredParent.has(edge.source))) appendGroupedItem(parentsOf, edge.source, parent);
  }
  const routesAbove = (route: GraphNode): GraphNode[] => {
    const above = new Set<GraphNode>(parentsOf.get(route.id));
    for (const parent of above) for (const next of parentsOf.get(parent.id) ?? []) above.add(next);
    above.delete(route);
    return [...above];
  };
  /** The roots of the package, for a route whose parents do not lead to one. */
  const likelyRoots = (record: RouteRecord): GraphNode[] => rootRoutes
    .filter((root) => root.node.properties.package_locator === record.node.properties.package_locator)
    .filter((root) => root.relativePath !== record.relativePath || !isOtherTree(root.node, record.node))
    .map(({ node }) => node);
  const routesByName = new Map(declaredRoutes.map((route) => [fileNameKey(route), route]));
  const declaredParentOf = ({ relativePath, parentName }: DeclaredRoute): DeclaredRoute | undefined => (
    parentName === null ? undefined : declared(routesByName, { relativePath, name: parentName })
  );
  /** The route at the end of the `getParentRoute` functions, or null when one of them does not say which route it returns. Only `createRoute` needs one. */
  const topRoute = (route: DeclaredRoute): GraphNode | null => {
    const lineage = new Set([route]);
    for (const child of lineage) {
      const parent = declaredParentOf(child);
      if (parent) lineage.add(parent);
    }
    const top = [...lineage].at(-1)!;
    return top.kind === "code" ? null : top.node;
  };
  const declarationsByNode = Map.groupBy(declaredRoutes, ({ node }) => node);
  /** The roots whose middleware runs before a route. */
  const rootsOf = (record: RouteRecord): GraphNode[] => {
    if (isRootRoute(record.node)) return [];
    const tops = declarationsByNode.get(record.node)?.map(topRoute) ?? [record.node];
    const roots = new Set(tops.flatMap((top) => (top ? [top, ...routesAbove(top)].filter(isRootRoute) : [])));
    return roots.size > 0 ? [...roots] : likelyRoots(record);
  };
  const addBreakout = (record: RouteRecord, sourceFile: Node, breakout: string): void => {
    const boundary = addNode(breakoutMiddlewareNode(input.ownerForPath(record.relativePath), record.relativePath, breakout));
    addRelation(
      record.node,
      [boundary],
      "uses_middleware",
      breakout,
      record.relativePath,
      spanIn(record.relativePath, sourceFile),
      condition("server", { "tanstack.start.middleware_inheritance": "break-out", "tanstack.start.pathless_layout": breakout }),
      "server",
      "tanstack_start_middleware_breakout",
    );
  };
  /** The other files of a route: `posts.tsx` for `posts.lazy.tsx`. */
  const otherHalves = ({ node }: RouteRecord): GraphNode[] => {
    const treeRouteId = treeRouteIds.get(node.id);
    if (!treeRouteId) return [];
    return routeRecords.map((record) => record.node).filter((other) => (
      other !== node && other.properties.package_locator === node.properties.package_locator && treeRouteIds.get(other.id) === treeRouteId
    ));
  };
  for (const record of routeRecords) {
    for (const half of otherHalves(record)) addMiddlewareUses(record.node, directMiddleware.get(half.id) ?? [], ROUTE_PLACE);
    const layouts = routesAbove(record.node).filter((route) => !isRootRoute(route));
    for (const ancestor of [...layouts, ...rootsOf(record)]) {
      const place = routesWithPath.has(ancestor.id) ? INHERITED_LAYOUT_PLACE : inheritedPlace(ancestor, treeRouteIds.get(ancestor.id));
      addMiddlewareUses(record.node, directMiddleware.get(ancestor.id) ?? [], place);
    }
    const sourceFile = input.sourceFiles.get(record.relativePath);
    if (!sourceFile) continue;
    for (const breakout of brokenOutLayouts(treeRouteIds.get(record.node.id))) addBreakout(record, sourceFile, breakout);
  }

  /** Whether a variable keeps the result of `createStart`. A changed one and a function can stand for other options. */
  const isStartInstance = (chain: ChainDeclaration): boolean => (
    chain.isConstant && !chain.isFunction && chain.steps.length === 1 && startFactory(chain) === "createStart"
  );
  // Start loads `startInstance` of `src/start.ts` and runs its middleware around every request of the package.
  for (const [relativePath, sourceFile] of supportedSourceFiles) {
    const { manifestPath, locator } = input.ownerForPath(relativePath);
    if (path.posix.join(path.posix.dirname(manifestPath), "src/start") !== relativePath.replace(/\.[^./]+$/u, "")) continue;
    const instance = new Map(sourceFile.statements.flatMap(exportedNames)).get("startInstance");
    if (instance === undefined) continue;
    const chain = typeof instance === "string" ? chainByName.get(fileNameKey({ relativePath, name: instance })) : undefined;
    const call = chain && isStartInstance(chain) ? chain.steps[0]!.call : undefined;
    const options = returnedObject(call?.arguments[0]);
    if (!options || GLOBAL_MIDDLEWARE.some((name) => effectiveItem(options, name) === null)) warnAt(relativePath, call ?? sourceFile, "web.tanstack_start_instance_unresolved",
      "TanStack Start options of startInstance are not all stated as an object in createStart, so global middleware can be missing",
      "tanstack_start_instance_unresolved");
    const usesOf = (name: string, place: MiddlewarePlace): MiddlewareUse[] => (
      usesIn(itemsIn(relativePath, effectiveExpression(options, name)), place)
    );
    const [requestUses, functionUses] = [usesOf("requestMiddleware", REQUEST_PLACE), usesOf("functionMiddleware", FUNCTION_PLACE)];
    const isInPackage = (sourcePath: string): boolean => input.ownerForPath(sourcePath).locator === locator;
    for (const record of routeRecords) if (isInPackage(record.relativePath)) addMiddlewareUses(record.node, requestUses, REQUEST_PLACE);
    for (const serverFunction of serverFunctions.values()) {
      if (!isInPackage(serverFunction.relativePath)) continue;
      addMiddlewareUses(serverFunction.node, requestUses, REQUEST_PLACE);
      addMiddlewareUses(serverFunction.node, functionUses, FUNCTION_PLACE);
    }
  }

  return frameworkSemanticResult({ nodes, sites, edges }, diagnostics);
}
