import path from "node:path";
import { nodeSourceSpan as spanFor } from "./source-positions";
import {
  isArrayLiteralExpression,
  isCallExpression,
  isComputedPropertyName,
  isIdentifier,
  isObjectLiteralExpression,
  isPropertyAssignment,
  isSpreadAssignment,
  isVariableStatement,
  NodeFlags,
  type CallExpression,
  type Expression,
  type Node,
  type ObjectLiteralElementLike,
  type ObjectLiteralExpression,
  type SourceFile,
  type VariableDeclaration,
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
import { literal, namedImports, property, propertyExpression, propertyName, unwrap, visit, withoutTypes } from "./tanstack-ast";
import { CALLED, callChain, type CallChain, type ChainStep } from "./tanstack-call-chain";
import { declarationFinder, fileNameKey, type FileName, type ModuleFile } from "./tanstack-module-names";
import { appendGroupedItem } from "./semantic-validation-utils";
import { isLocalName } from "./tanstack-scope";
import { collectTanStackRouterSemanticDelta, type DeclaredRoute, type TanStackRouterSemanticInput } from "./tanstack-router-semantic";
import type { TypeScriptRawDefinition } from "./typescript-semantic";
import {
  compareUtf8,
  preferredWebEnvironment,
  PROFILE_ID,
  type Condition,
  type Diagnostic,
  type Evidence,
  type GraphNode,
  type JsonValue,
  type ResolutionStatus,
} from "./types";
import type { PackageRecord } from "./workspace";

const FRAMEWORK = "tanstack-start" as const;
const EXTRACTOR = "tanstack-start-static-adapter";
const START_MODULES = new Set(["@tanstack/react-start", "@tanstack/start"]);

type Span = {
  start_line: number;
  start_column: number;
  end_line: number;
  end_column: number;
};

/** A variable whose value is a chain of calls. */
interface ChainDeclaration extends FileName, CallChain {
  declaration: VariableDeclaration;
  isConstant: boolean;
}

interface ServerFunctionStep extends ChainStep {
  relativePath: string;
  /** Whether the step is one of the factory that made the function. */
  isInherited: boolean;
}

interface MiddlewareReference extends FileName {
  node: Node;
  isInherited: boolean;
}

interface ServerFunctionDeclaration extends FileName {
  factoryCall: CallExpression;
  sourceSymbol: GraphNode | null;
  handler: Expression;
  handlerNode: GraphNode | null;
  middleware: MiddlewareReference[];
  node: GraphNode;
}

interface MiddlewareDeclaration extends FileName {
  node: GraphNode;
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

interface RouteRecord {
  relativePath: string;
  node: GraphNode;
}

const ROOT_ROUTE_KINDS: ReadonlySet<unknown> = new Set(["tanstack-file-root-route", "tanstack-code-root-route"]);

const isRootRoute = ({ properties }: GraphNode): boolean => ROOT_ROUTE_KINDS.has(properties.route_kind);

/** The name of an expression, unless the code around it declares the name for something else. */
function topLevelName(expression: Expression | undefined): string | null {
  const name = identifierText(expression);
  return name !== null && isLocalName(expression!, name) ? null : name;
}

/** The variables of a file that a chain of calls initializes. */
function chainDeclarations(relativePath: string, sourceFile: SourceFile): ChainDeclaration[] {
  return sourceFile.statements.filter(isVariableStatement).flatMap(({ declarationList }) => declarationList.declarations.flatMap((declaration) => {
    const { name, initializer } = declaration;
    const value = initializer && unwrap(initializer);
    const chain = value && isCallExpression(value) ? callChain(value) : null;
    return chain && isIdentifier(name)
      ? [{ ...chain, relativePath, name: name.text, declaration, isConstant: (declarationList.flags & NodeFlags.Const) !== 0 }]
      : [];
  }));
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

/** The function that runs on the server. Before `.handler()` existed, it was the second argument: `createServerFn("GET", fn)`. */
function handlerOf(steps: readonly ChainStep[]): Expression | undefined {
  const step = stepNamed(steps, "handler");
  return step ? step.call.arguments[0] : steps[0]?.call.arguments[1];
}

/** Whether an item is the method, or a spread or a computed name that can replace one before it. */
function canSetMethod(item: ObjectLiteralElementLike): boolean {
  if (isSpreadAssignment(item)) return true;
  return (propertyName(item.name) ?? (isComputedPropertyName(item.name) ? "method" : null)) === "method";
}

/** The method of an object: undefined without one, null where only running the code tells it. */
function methodOf({ properties }: ObjectLiteralExpression): string | null | undefined {
  const method = properties.findLast(canSetMethod);
  return method && (isPropertyAssignment(method) && propertyName(method.name) ? literal(withoutTypes(method.initializer)) : null);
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

/** Each `middleware()` of a chain adds to those before it. */
function middlewareReferences(steps: readonly ServerFunctionStep[]): MiddlewareReference[] {
  return steps.filter(({ name }) => name === "middleware").flatMap(({ call, relativePath, isInherited }) => {
    const list = call.arguments[0];
    const items = list && isArrayLiteralExpression(list) ? [...list.elements] : [];
    return items.filter(isIdentifier).map((node) => ({ relativePath, name: node.text, node, isInherited }));
  });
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
  const definitionNamed = (relativePath: string, name: string): TypeScriptRawDefinition | null => (
    (definitionsByPath.get(relativePath) ?? [])
      .filter((definition) => definition.displayName === name)
      .sort((left, right) => (left.endOffset - left.startOffset) - (right.endOffset - right.startOffset) || compareUtf8(left.key, right.key))[0] ?? null
  );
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
  const factoryOf = ({ relativePath, root: name }: ChainDeclaration): ChainDeclaration | null => {
    const factory = declared(chainByName, { relativePath, name });
    return factory?.isConstant && !handlerOf(factory.steps) ? factory : null;
  };
  const startFactory = ({ relativePath, root }: ChainDeclaration): string | undefined => startImports.get(relativePath)?.get(root);
  const startsServerFunction = (chain: ChainDeclaration): boolean => startFactory(chain) === "createServerFn";
  const extensionsOf = Map.groupBy(chains, factoryOf);
  /** The chains that start from `createServerFn`, also through factories. */
  const serverFunctionChains = new Set(chains.filter(startsServerFunction));
  for (const factory of serverFunctionChains) for (const chain of extensionsOf.get(factory) ?? []) serverFunctionChains.add(chain);
  /** The steps of a server function, after those of the factories that it starts from. */
  const serverFunctionSteps = (chain: ChainDeclaration): ServerFunctionStep[] => {
    const line = [chain];
    while (!startsServerFunction(line.at(-1)!)) line.push(factoryOf(line.at(-1)!)!);
    return line.reverse().flatMap((declaration) => (
      declaration.steps.map((step) => ({ ...step, relativePath: declaration.relativePath, isInherited: declaration !== chain }))
    ));
  };
  const spanIn = (relativePath: string, node: Node): Span => spanFor(input.sources.get(relativePath) ?? "", node);
  const definitionNode = (definition: TypeScriptRawDefinition | null): GraphNode | null => (definition ? input.definitionNode(definition.key) : null);
  const definitionNodeOf = (relativePath: string, expression: Expression | undefined): GraphNode | null => {
    if (!expression) return null;
    const name = identifierText(expression);
    return definitionNode(name ? definitionNamed(relativePath, name) : containingDefinitions(relativePath, expression)[0] ?? null);
  };
  const addMiddleware = (chain: ChainDeclaration, symbol: GraphNode | null): void => {
    const { relativePath, name, steps } = chain;
    const handler = definitionNodeOf(relativePath, stepNamed(steps, "server")?.call.arguments[0]);
    const scope = literal(propertyExpression(optionsOf(steps[0]), "type")) ?? "function";
    const node = addNode(middlewareNode(input.ownerForPath(relativePath), symbol, relativePath, name, scope, handler));
    middleware.set(fileNameKey(chain), { relativePath, name, node });
  };
  const addServerFunction = (chain: ChainDeclaration, steps: readonly ServerFunctionStep[], handler: Expression, symbol: GraphNode | null): void => {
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
      middleware: middlewareReferences(steps),
      node,
    });
  };
  for (const chain of chains) {
    const { relativePath, name, declaration } = chain;
    const isMiddleware = startFactory(chain) === "createMiddleware";
    if (!isMiddleware && !serverFunctionChains.has(chain)) continue;
    if (!chain.isConstant) {
      const factory = isMiddleware ? "createMiddleware" : "createServerFn";
      addDiagnostic({
        severity: "warning",
        code: "web.tanstack_start_mutable_declaration_unsupported",
        message: `TanStack Start ${factory} declaration ${name} is mutable and was not promoted to a canonical semantic node`,
        path: relativePath,
        profile_id: PROFILE_ID,
        evidence: evidence(relativePath, spanIn(relativePath, declaration), "tanstack_start_mutable_declaration_unsupported"),
        properties: { framework_semantic_issue: true },
      });
      continue;
    }
    const symbol = definitionNode(definitionNamed(relativePath, name));
    // Without a handler it is a factory, which no code can call as a server function.
    const handler = handlerOf(chain.steps);
    if (isMiddleware) addMiddleware(chain, symbol);
    else if (handler) addServerFunction(chain, serverFunctionSteps(chain), handler, symbol);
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
    for (const reference of serverFunction.middleware) {
      const target = declared(middleware, reference);
      const span = spanIn(reference.relativePath, reference.node);
      if (!target) {
        addDiagnostic({
          severity: "warning",
          code: "web.tanstack_start_middleware_unresolved",
          message: `TanStack Start handler middleware ${reference.name} could not be correlated to an immutable createMiddleware declaration`,
          path: reference.relativePath,
          profile_id: PROFILE_ID,
          evidence: evidence(reference.relativePath, span, "tanstack_start_handler_middleware_unresolved"),
          properties: { framework_semantic_issue: true },
        });
        continue;
      }
      addRelation(
        serverFunction.node,
        [target.node],
        "uses_middleware",
        reference.name,
        reference.relativePath,
        span,
        condition("server", { "tanstack.start.middleware_scope": reference.isInherited ? "handler-inherited" : "handler" }),
        "server",
        "tanstack_start_handler_middleware",
      );
    }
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

  const { declaredRoutes } = routeResult;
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

  /** The middleware that the options of a route state, by node ID of the route. */
  const directMiddleware = new Map<string, Array<{ declaration: MiddlewareDeclaration; relativePath: string; span: Span }>>();
  for (const { relativePath, declaration, options } of declaredRoutes) {
    if (!supportedSourceFiles.has(relativePath)) continue;
    for (const value of routeHooks(options)) addRpcCall(relativePath, value, value);
    const route = routeAt(relativePath, declaration);
    if (!route) continue;
    const server = propertyExpression(options, "server");
    const serverOptions = server && isObjectLiteralExpression(server) ? server : null;
    const middlewareExpression = propertyExpression(serverOptions, "middleware");
    if (!middlewareExpression || !isArrayLiteralExpression(middlewareExpression)) continue;
    for (const item of middlewareExpression.elements) {
      if (!isIdentifier(item)) continue;
      const target = declared(middleware, { relativePath, name: item.text });
      const span = spanIn(relativePath, item);
      if (!target) {
        addDiagnostic({
          severity: "warning",
          code: "web.tanstack_start_middleware_unresolved",
          message: `TanStack Start route middleware ${item.text} could not be correlated to an immutable createMiddleware declaration`,
          path: relativePath,
          profile_id: PROFILE_ID,
          evidence: evidence(relativePath, span, "tanstack_start_route_middleware_unresolved"),
          properties: { framework_semantic_issue: true },
        });
        continue;
      }
      addRelation(
        route,
        [target.node],
        "uses_middleware",
        item.text,
        relativePath,
        span,
        condition("server", { "tanstack.start.middleware_scope": "route-direct" }),
        "server",
        "tanstack_start_route_middleware",
      );
      const values = directMiddleware.get(route.id) ?? [];
      values.push({ declaration: target, relativePath, span });
      directMiddleware.set(route.id, values);
    }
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
  /** The roots of the package, for a route whose parents do not lead to one. */
  const likelyRoots = (record: RouteRecord): GraphNode[] => rootRoutes
    .filter((root) => root.node.properties.package_locator === record.node.properties.package_locator)
    .filter((root) => root.relativePath !== record.relativePath || !isOtherTree(root.node, record.node))
    .map(({ node }) => node);
  const parentsOf = new Map<string, GraphNode[]>();
  for (const { kind, resolution_status: status, source, target } of edges.values()) {
    const parent = nodes.get(target);
    if (parent && kind === "parent_route" && status === "resolved") appendGroupedItem(parentsOf, source, parent);
  }
  const rootsAbove = (route: GraphNode): GraphNode[] => {
    const lineage = new Set([route]);
    for (const child of lineage) for (const parent of parentsOf.get(child.id) ?? []) lineage.add(parent);
    return [...lineage].filter(isRootRoute);
  };
  const routesByName = new Map(declaredRoutes.map((route) => [fileNameKey(route), route]));
  const declaredParentOf = ({ relativePath, parentName }: DeclaredRoute): DeclaredRoute | undefined => {
    const parent = parentName === null ? null : declarationOf({ relativePath, name: parentName });
    return parent ? routesByName.get(fileNameKey(parent)) : undefined;
  };
  /** The route at the end of the `getParentRoute` functions, or null when one of them does not say which route it returns. */
  const topRoute = (route: DeclaredRoute): GraphNode | null => {
    const lineage = new Set([route]);
    for (const child of lineage) {
      const parent = declaredParentOf(child);
      if (parent) lineage.add(parent);
    }
    const top = [...lineage].at(-1)!;
    return property(top.options, "getParentRoute") ? null : top.node;
  };
  const declarationsByNode = Map.groupBy(declaredRoutes, ({ node }) => node);
  /** The roots whose middleware runs before a route. */
  const rootsOf = (record: RouteRecord): GraphNode[] => {
    if (isRootRoute(record.node)) return [];
    const tops = declarationsByNode.get(record.node)?.map(topRoute) ?? [record.node];
    const roots = new Set(tops.flatMap((top) => (top ? rootsAbove(top) : [])));
    return roots.size > 0 ? [...roots] : likelyRoots(record);
  };
  // A layout file can hold other routes. Only the route of the file is the layout.
  const layoutMiddleware = routeRecords
    .filter(({ node }) => String(node.properties.route_kind).startsWith("tanstack-file-"))
    .flatMap(({ node }) => directMiddleware.get(node.id) ?? []);
  for (const record of routeRecords) {
    const source = input.sources.get(record.relativePath) ?? "";
    const sourceFile = input.sourceFiles.get(record.relativePath);
    const anchor = sourceFile ?? null;
    if (!anchor) continue;
    const recordOwner = input.ownerForPath(record.relativePath).locator;
    const recordDirectory = path.posix.dirname(record.relativePath);
    for (const root of rootsOf(record)) {
      for (const inherited of directMiddleware.get(root.id) ?? []) addRelation(
        record.node,
        [inherited.declaration.node],
        "uses_middleware",
        inherited.declaration.name,
        inherited.relativePath,
        inherited.span,
        condition("server", { "tanstack.start.middleware_scope": "route-inherited-root" }),
        "server",
        "tanstack_start_inherited_root_middleware",
      );
    }
    const basename = path.posix.basename(record.relativePath).replace(/\.[^.]+$/u, "");
    const breakout = basename.match(/^(_[^.]+_)\./u)?.[1] ?? null;
    if (breakout) {
      const layout = breakout.slice(0, -1);
      const owner = input.ownerForPath(record.relativePath);
      const boundary = addNode(breakoutMiddlewareNode(owner, record.relativePath, layout));
      addRelation(
        record.node,
        [boundary],
        "uses_middleware",
        layout,
        record.relativePath,
        spanFor(source, anchor),
        condition("server", { "tanstack.start.middleware_inheritance": "break-out" }),
        "server",
        "tanstack_start_middleware_breakout",
      );
      continue;
    }
    for (const inherited of layoutMiddleware) {
      const layoutPath = inherited.relativePath;
      if (input.ownerForPath(layoutPath).locator !== recordOwner
        || path.posix.dirname(layoutPath) !== recordDirectory) continue;
      const layoutStem = path.posix.basename(layoutPath).replace(/\.[^.]+$/u, "");
      if (!layoutStem.startsWith("_") || layoutStem.endsWith("_") || !basename.startsWith(`${layoutStem}.`)) continue;
      addRelation(
        record.node,
        [inherited.declaration.node],
        "uses_middleware",
        inherited.declaration.name,
        layoutPath,
        inherited.span,
        condition("server", { "tanstack.start.middleware_scope": "route-inherited-pathless", "tanstack.start.pathless_layout": layoutStem }),
        "server",
        "tanstack_start_inherited_pathless_middleware",
      );
    }
  }

  return frameworkSemanticResult({ nodes, sites, edges }, diagnostics);
}
