import { appendGroupedItem } from "./semantic-validation-utils";
import { sourceSpan } from "./source-positions";
import {
  SyntaxKind,
  isArrowFunction,
  isBlock,
  isCallExpression,
  isExpressionStatement,
  isExportAssignment,
  isFunctionExpression,
  isIdentifier,
  isImportDeclaration,
  isNamedImports,
  isNoSubstitutionTemplateLiteral,
  isParenthesizedExpression,
  isReturnStatement,
  isStringLiteral,
  isVariableStatement,
  type CallExpression,
  type JsxTagNameExpression,
  type Node,
  type SourceFile,
} from "typescript/unstable/ast";
import {
  WEB_FRAMEWORK_SEMANTIC_CAPABILITY,
  WEB_FRAMEWORK_SEMANTIC_EXTRACTOR_VERSION,
  emitFrameworkSemanticRelation,
  emitFrameworkCodeLinks,
  frameworkCodeLinkEmitter,
  frameworkNodeSpan,
  frameworkSemanticResult,
  type FrameworkSemanticDelta,
} from "./framework-semantic";
import { stableId } from "./ids";
import { componentTags, fileComponents, jsxTagRoot, type FileComponent } from "./next-render-sources";
import { visit } from "./tanstack-ast";
import { compareRouteSource, type RouteEntry } from "./routes";
import type { TypeScriptRawDefinitionDelta } from "./typescript-semantic";
import type { TypeScriptRawDependencyDelta } from "./typescript-dependencies";
import { hasModifier, isImportCallee, transparentCallExpression } from "./typescript-dependency-contract";
import {
  canonicalizeCondition,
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

const NEXT_EXTRACTOR = "next-static-adapter";
const NEXT_HTTP_METHODS = ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"] as const;

type Span = {
  start_line: number;
  start_column: number;
  end_line: number;
  end_column: number;
};

interface SourceMetadata {
  sourceFile: SourceFile;
  directives: Array<{ value: string; span: Span }>;
  runtime: { value: string; span: Span; dynamic: boolean } | null;
}

interface RouteFile {
  entry: RouteEntry;
  owner: PackageRecord;
  routerKind: "app" | "pages" | "root";
  route: GraphNode;
}

/** A component whose tags and `dynamic()` calls render other components. */
interface RenderSource extends Omit<FileComponent, "key"> {
  component: GraphNode;
  relativePath: string;
  /** Null for a component that the files of both routers can render. */
  routerKind: RouteFile["routerKind"] | null;
}

interface RouteContext extends RouteFile {
  components: GraphNode[];
  metadata: SourceMetadata | null;
}

export interface NextSemanticInput {
  /** Entries whose files this analysis unit owns. */
  entries: readonly RouteEntry[];
  /** Every entry of the repository, including those that other units own. */
  repositoryEntries: readonly RouteEntry[];
  sources: ReadonlyMap<string, string>;
  sourceFiles: ReadonlyMap<string, SourceFile>;
  /** The files of this unit that can have components of a Next.js package. */
  componentFiles: readonly string[];
  definitions: TypeScriptRawDefinitionDelta;
  dependencies: TypeScriptRawDependencyDelta;
  definitionNode(key: string): GraphNode | null;
  fileNode(relativePath: string): GraphNode | null;
  owner(entry: RouteEntry): PackageRecord;
  unknownTarget(): GraphNode;
}

export interface NextSemanticResult {
  delta: FrameworkSemanticDelta;
  diagnostics: Array<Omit<Diagnostic, "id">>;
}

type ImportSite = TypeScriptRawDependencyDelta["sites"][number];

/** Whether a render has one certain target. The target of an uncertain import stays a candidate. */
function hasCertainTarget(targets: readonly GraphNode[], imported: ImportSite | null | undefined): boolean {
  return targets.length === 1 && imported?.status !== "candidates";
}

function candidateReason(targets: readonly GraphNode[], imported: ImportSite | null | undefined, ofManyTargets: string): string {
  return targets.length > 1 ? ofManyTargets : imported?.reason ?? ofManyTargets;
}

function spanFor(source: string, startOffset: number, endOffset: number): Span {
  return sourceSpan(source, startOffset, Math.max(startOffset, endOffset));
}

function sourceMetadata(sourceFile: SourceFile, source: string): SourceMetadata {
  const directives: SourceMetadata["directives"] = [];
  for (const statement of sourceFile.statements) {
    if (!isExpressionStatement(statement) || !isStringLiteral(statement.expression)) break;
    const value = statement.expression.text;
    if (value === "use client" || value === "use server" || value === "use cache" || value.startsWith("use cache:")) {
      directives.push({
        value,
        span: spanFor(source, statement.getStart(sourceFile), statement.getEnd()),
      });
    }
  }
  let runtime: SourceMetadata["runtime"] = null;
  for (const statement of sourceFile.statements) {
    if (!isVariableStatement(statement)
      || !statement.modifiers?.some((modifier) => modifier.kind === SyntaxKind.ExportKeyword)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!isIdentifier(declaration.name) || declaration.name.text !== "runtime" || !declaration.initializer) continue;
      const literal = isStringLiteral(declaration.initializer) || isNoSubstitutionTemplateLiteral(declaration.initializer)
        ? declaration.initializer.text
        : null;
      runtime = {
        value: literal ?? "dynamic",
        span: spanFor(source, declaration.getStart(sourceFile), declaration.getEnd()),
        dynamic: literal === null,
      };
    }
  }
  return { sourceFile, directives, runtime };
}

function routeSyntax({ nextRouter }: RouteEntry): {
  groups: string[];
  slots: string[];
  intercepts: string[];
} {
  const segments = nextRouter?.directories ?? [];
  return {
    groups: segments.filter((segment) => /^\([^./][^/]*\)$/u.test(segment)),
    slots: segments.filter((segment) => segment.startsWith("@")),
    intercepts: segments.filter((segment) => /^(?:\(\.\)|\(\.\.\)|\(\.\.\.\))/u.test(segment)),
  };
}

function componentEntryKind(entry: RouteEntry, kind: RouteContext["routerKind"], exportName = "default"): string {
  if (entry.entryKind === "route" || entry.entryKind === "api-route") {
    return `next-${kind}-route-handler-${exportName.toLowerCase()}`;
  }
  return `next-${kind}-${entry.entryKind}`;
}

function routeEntryKind(entry: RouteEntry, kind: RouteContext["routerKind"]): string {
  return `next-${kind}-${entry.entryKind}`;
}

/**
 * The exports that Next calls. Only App Router handlers export one function per
 * HTTP method. A Pages Router API route handles every method in its default export.
 */
export function nextEntryExportNames(entry: RouteEntry): readonly string[] {
  return entry.entryKind === "route" ? NEXT_HTTP_METHODS : ["default"];
}

function isComponentEntry(entry: RouteEntry): boolean {
  return [
    "page", "layout", "template", "loading", "error", "global-error",
    "not-found", "forbidden", "unauthorized", "global-not-found", "default",
    "route", "api-route",
  ].includes(entry.entryKind);
}

function cacheDirective(metadata: SourceMetadata | null): string | null {
  return metadata?.directives.find((directive) => directive.value === "use cache" || directive.value.startsWith("use cache:"))?.value ?? null;
}

function environmentFor(metadata: SourceMetadata | null): string {
  if (metadata?.directives.some((directive) => directive.value === "use client")) {
    return preferredWebEnvironment("browser");
  }
  if (metadata?.directives.some((directive) => directive.value === "use server" || directive.value === "use cache" || directive.value.startsWith("use cache:"))) {
    return preferredWebEnvironment("server");
  }
  return preferredWebEnvironment("server");
}

const routerCondition = (kind: RenderSource["routerKind"]): Condition[] => (kind ? [{ op: "eq", key: "next.router", value: kind }] : []);

function nextCondition(
  environment: string,
  metadata: SourceMetadata | null,
  kind: RouteContext["routerKind"] | null,
  httpMethod: typeof NEXT_HTTP_METHODS[number] | null = null,
): Condition {
  const conditions: Condition[] = [
    { op: "eq", key: "mode", value: "production" },
    { op: "eq", key: "environment", value: environment },
    ...routerCondition(kind),
  ];
  if (metadata?.runtime) conditions.push({ op: "eq", key: "next.runtime", value: metadata.runtime.value });
  const boundary = metadata?.directives.find((directive) => directive.value === "use client" || directive.value === "use server");
  if (boundary) conditions.push({ op: "eq", key: "next.boundary", value: boundary.value });
  const cache = cacheDirective(metadata);
  if (cache) conditions.push({ op: "eq", key: "next.cache", value: cache });
  if (httpMethod) conditions.push({ op: "eq", key: "next.method", value: httpMethod });
  return canonicalizeCondition({ op: "all", conditions });
}

function componentHttpMethod(component: GraphNode): typeof NEXT_HTTP_METHODS[number] | null {
  const componentKind = component.properties.component_kind;
  if (typeof componentKind !== "string") return null;
  return NEXT_HTTP_METHODS.find((method) => componentKind.endsWith(`-${method.toLowerCase()}`)) ?? null;
}

function evidence(
  relativePath: string,
  span: Span,
  occurrenceKind: string,
  properties: Record<string, JsonValue> = {},
): Evidence[] {
  const common = {
    extractor: NEXT_EXTRACTOR,
    extractor_version: WEB_FRAMEWORK_SEMANTIC_EXTRACTOR_VERSION,
    path: relativePath,
    ...span,
  };
  const sharedProperties: Record<string, JsonValue> = {
    profile_id: PROFILE_ID,
    framework: "next",
    occurrence_kind: occurrenceKind,
    ...properties,
  };
  return [
    {
      kind: "semantic",
      ...common,
      properties: {
        ...sharedProperties,
        contract_version: WEB_FRAMEWORK_SEMANTIC_CAPABILITY,
      },
    },
    {
      kind: "source",
      ...common,
      properties: sharedProperties,
    },
  ];
}

function defaultEntrySpan(entry: RouteEntry): Span {
  return {
    start_line: entry.evidence.start_line,
    start_column: entry.evidence.start_column,
    end_line: entry.evidence.end_line,
    end_column: entry.evidence.end_column,
  };
}

function frameworkComponent(
  definition: GraphNode,
  componentKind: string,
  metadata: SourceMetadata | null,
): GraphNode | null {
  const resolverIdentity = definition.properties.resolver_identity;
  const packageLocator = definition.properties.package_locator;
  const sourcePath = definition.properties.source_path;
  if (typeof resolverIdentity !== "string" || resolverIdentity.length === 0
    || typeof packageLocator !== "string" || packageLocator.length === 0
    || typeof sourcePath !== "string" || sourcePath.length === 0) return null;
  const environment = environmentFor(metadata);
  const canonicalIdentity: Record<string, JsonValue> = {
    framework: "next",
    package_locator: packageLocator,
    component_kind: componentKind,
    environment,
    resolver_identity: resolverIdentity,
  };
  const id = stableId("component", canonicalIdentity);
  return {
    id,
    kind: "component",
    locator: `component://next/${encodeURIComponent(packageLocator)}/${id}`,
    display_name: definition.display_name,
    properties: {
      framework: "next",
      package_locator: packageLocator,
      component_kind: componentKind,
      environment,
      profile_id: PROFILE_ID,
      canonical_identity: canonicalIdentity,
      resolver_identity: resolverIdentity,
      source_path: sourcePath,
      source_span: definition.properties.source_span ?? null,
      directives: metadata?.directives.map((directive) => directive.value) ?? [],
      runtime: metadata?.runtime?.value ?? "default",
      runtime_dynamic: metadata?.runtime?.dynamic ?? false,
      ...(cacheDirective(metadata) ? { cache_directive: cacheDirective(metadata)! } : {}),
      // The contract links a component to a symbol. A class is a type, so a
      // class component is reached through its declaring file instead.
      ...(definition.kind === "symbol" ? { typescript_definition_id: definition.id } : {}),
    },
  };
}

/** The environment that loads the file. A directive can move its components to another one. */
function entryEnvironment(entry: RouteEntry): string {
  return preferredWebEnvironment(entry.entryKind === "instrumentation-client" ? "browser" : "server");
}

function frameworkRoute(entry: RouteEntry, owner: PackageRecord, kind: RouteContext["routerKind"]): GraphNode {
  const environment = entryEnvironment(entry);
  const syntax = routeSyntax(entry);
  const routeKind = routeEntryKind(entry, kind);
  const canonicalIdentity: Record<string, JsonValue> = {
    framework: "next",
    package_locator: owner.locator,
    route_kind: routeKind,
    environment,
    router_instance: `next:${owner.locator}:${kind}`,
    route_pattern: entry.pattern,
    ...(syntax.groups.length > 0 ? { route_groups: syntax.groups } : {}),
    ...(syntax.slots.length > 0 ? { parallel_slots: syntax.slots } : {}),
    ...(syntax.intercepts.length > 0 ? { intercepting_segments: syntax.intercepts } : {}),
  };
  const id = stableId("route", canonicalIdentity);
  return {
    id,
    kind: "route",
    locator: `route://next/${encodeURIComponent(owner.locator)}${entry.pattern}#${encodeURIComponent(routeKind)}`,
    display_name: `next:${kind}:${entry.entryKind}:${entry.pattern}`,
    properties: {
      framework: "next",
      package_locator: owner.locator,
      route_kind: routeKind,
      environment,
      profile_id: PROFILE_ID,
      canonical_identity: canonicalIdentity,
      router_instance: canonicalIdentity.router_instance!,
      route_pattern: entry.pattern,
      router_kind: kind,
      source_path: entry.relativeFile,
      route_groups: syntax.groups,
      parallel_slots: syntax.slots,
      intercepting_segments: syntax.intercepts,
    },
  };
}

/**
 * Pairs every entry with its route node. Several files can claim one route,
 * such as `_app.js` next to `_app.tsx`. The order depends only on the entries,
 * so every analysis unit names the node after the same file.
 */
function claimRoutes(entries: readonly RouteEntry[], ownerOf: (entry: RouteEntry) => PackageRecord): RouteFile[] {
  const routes = new Map<string, GraphNode>();
  return entries
    .filter((entry) => entry.framework === "next")
    .sort(compareRouteSource)
    .map((entry) => {
      const owner = ownerOf(entry);
      const kind = entry.nextRouter?.kind ?? "root";
      const claimed = frameworkRoute(entry, owner, kind);
      const route = routes.get(claimed.id) ?? claimed;
      routes.set(route.id, route);
      return { entry, owner, routerKind: kind, route };
    });
}

type RawDefinition = TypeScriptRawDefinitionDelta["definitions"][number];

function isClassDefinition(definition: RawDefinition): boolean {
  return definition.graphKind === "type" && definition.semanticKind === "class";
}

/** A module exports only what it declares itself, not class members or what a function declares. */
function isExportableDefinition(definition: RawDefinition): boolean {
  return definition.owner.kind === "file" && (definition.graphKind === "symbol" || isClassDefinition(definition));
}

function exportProofKey(relativePath: string, exportPath: readonly string[]): string {
  return JSON.stringify([relativePath, exportPath]);
}

/** The kinds of files that Next nests an entry in, nearest first. API routes and layouts have none. */
const WRAPPER_KINDS: ReadonlyMap<string, readonly string[]> = new Map([
  ["pages:_app", ["_document"]],
  ["pages:page", ["_app", "_document"]],
  ["pages:_error", ["_app", "_document"]],
]);

function wrapperKinds({ entry, routerKind }: RouteFile): readonly string[] {
  if (routerKind === "app") return entry.entryKind === "layout" ? [] : ["layout"];
  return WRAPPER_KINDS.get(`${routerKind}:${entry.entryKind}`) ?? [];
}

function wrapperKey({ entry, owner }: RouteFile, entryKind: string, depth: number): string {
  const { root, directories } = entry.nextRouter!;
  return JSON.stringify([owner.locator, entryKind, root, ...directories.slice(0, depth)]);
}

/** The files that can wrap others, by kind and directory. */
function indexWrappers(routes: readonly RouteFile[]): ReadonlyMap<string, RouteFile> {
  return new Map(routes
    .filter(({ entry }) => ["layout", "_app", "_document"].includes(entry.entryKind))
    .map((route) => [wrapperKey(route, route.entry.entryKind, route.entry.nextRouter!.directories.length), route]));
}

function nearestWrapper(child: RouteFile, wrappers: ReadonlyMap<string, RouteFile>): RouteFile | null {
  for (const entryKind of wrapperKinds(child)) {
    for (let depth = child.entry.nextRouter!.directories.length; depth >= 0; depth -= 1) {
      const wrapper = wrappers.get(wrapperKey(child, entryKind, depth));
      if (wrapper !== undefined) return wrapper;
    }
  }
  return null;
}

function directDynamicImport(loader: Node): CallExpression | null {
  if (!isArrowFunction(loader) && !isFunctionExpression(loader)) return null;
  let body: Node = loader.body;
  if (isBlock(body)) {
    const [statement] = body.statements;
    if (body.statements.length !== 1 || !statement || !isReturnStatement(statement)) return null;
    const returned = statement.expression;
    if (!returned) return null;
    body = returned;
  }
  while (isParenthesizedExpression(body)) body = body.expression;
  return isCallExpression(body) && isImportCallee(body.expression) ? body : null;
}

function syntaxExportDefinitionKeys(
  exportName: string,
  sourceFile: SourceFile | undefined,
  localDefinitions: readonly TypeScriptRawDefinitionDelta["definitions"][number][],
): string[] {
  if (!sourceFile) return [];
  const keys = new Set<string>();
  for (const statement of sourceFile.statements) {
    const start = statement.getStart(sourceFile);
    const end = statement.getEnd();
    if (exportName === "default") {
      if (hasModifier(statement, SyntaxKind.ExportKeyword) && hasModifier(statement, SyntaxKind.DefaultKeyword)) {
        for (const definition of localDefinitions) {
          if (definition.startOffset >= start && definition.endOffset <= end) keys.add(definition.key);
        }
      } else if (isExportAssignment(statement) && !statement.isExportEquals) {
        const exported = transparentCallExpression(statement.expression);
        if (isIdentifier(exported)) {
          const exportedName = exported.text;
          for (const definition of localDefinitions.filter((definition) => definition.displayName === exportedName && definition.owner.kind === "file")) {
            keys.add(definition.key);
          }
        } else {
          for (const definition of localDefinitions) {
            if (definition.startOffset >= statement.expression.getStart(sourceFile)
              && definition.endOffset <= statement.expression.getEnd()) keys.add(definition.key);
          }
        }
      }
      continue;
    }
    if (!hasModifier(statement, SyntaxKind.ExportKeyword)) continue;
    for (const definition of localDefinitions) {
      if (definition.displayName === exportName
        && definition.startOffset >= start
        && definition.endOffset <= end) keys.add(definition.key);
    }
  }
  return [...keys].sort(compareUtf8);
}

/** The component's span, unless the entry file re-exports it from another file. */
function entryComponentSpan(component: GraphNode, entry: RouteEntry): Span {
  const isDeclaredInEntry = component.properties.source_path === entry.relativeFile;
  return (isDeclaredInEntry ? frameworkNodeSpan(component) : null) ?? defaultEntrySpan(entry);
}

export function collectNextSemanticDelta(input: NextSemanticInput): NextSemanticResult {
  const nodes = new Map<string, GraphNode>();
  const sites = new Map<string, DependencySite>();
  const edges = new Map<string, GraphEdge>();
  const diagnostics: Array<Omit<Diagnostic, "id">> = [];
  const definitions = new Map(input.definitions.definitions.map((definition) => [definition.key, definition]));
  const definitionsByPath = new Map<string, RawDefinition[]>();
  for (const definition of input.definitions.definitions.filter(isExportableDefinition)) {
    appendGroupedItem(definitionsByPath, definition.relativePath, definition);
  }
  const dependencySitesByImport = new Map<string, TypeScriptRawDependencyDelta["sites"]>();
  const importKey = (relativePath: string, moduleSpecifier: string, importedName: string | null): string => (
    JSON.stringify([relativePath, moduleSpecifier, importedName])
  );
  for (const site of input.dependencies.sites) {
    if (site.moduleSpecifier === null) continue;
    const key = importKey(site.evidence.relativePath, site.moduleSpecifier, site.importedName);
    const correlated = dependencySitesByImport.get(key) ?? [];
    correlated.push(site);
    dependencySitesByImport.set(key, correlated);
  }
  const proofKeys = new Map(input.dependencies.moduleExports.map((proof) => [
    exportProofKey(proof.relativePath, proof.exportPath),
    proof.definitionKeys,
  ]));
  const exportedDefinitionKeys = (relativePath: string, exportName: string): string[] => {
    const proven = proofKeys.get(exportProofKey(relativePath, [exportName])) ?? [];
    return [...new Set([
      ...proven,
      ...syntaxExportDefinitionKeys(
        exportName,
        input.sourceFiles.get(relativePath),
        definitionsByPath.get(relativePath) ?? [],
      ),
    ].filter((key) => {
      const definition = definitions.get(key);
      return definition !== undefined && isExportableDefinition(definition);
    }))].sort(compareUtf8);
  };
  const metadata = new Map<string, SourceMetadata>();
  const metadataFor = (relativePath: string): SourceMetadata | null => {
    const existing = metadata.get(relativePath);
    if (existing) return existing;
    const source = input.sources.get(relativePath);
    const sourceFile = input.sourceFiles.get(relativePath);
    if (source === undefined || sourceFile === undefined) return null;
    const value = sourceMetadata(sourceFile, source);
    metadata.set(relativePath, value);
    return value;
  };
  const diagnosticKeys = new Set<string>();
  const addDiagnostic = (diagnostic: Omit<Diagnostic, "id">): void => {
    const key = JSON.stringify([diagnostic.code, diagnostic.path, diagnostic.message]);
    if (!diagnosticKeys.has(key)) diagnostics.push(diagnostic);
    diagnosticKeys.add(key);
  };
  const addNode = (node: GraphNode): GraphNode => {
    const existing = nodes.get(node.id);
    if (existing && JSON.stringify(existing) !== JSON.stringify(node)) {
      throw new Error(`Next semantic collector produced conflicting node ${node.id}`);
    }
    nodes.set(node.id, existing ?? node);
    return existing ?? node;
  };
  const addRelation = (
    source: GraphNode,
    targetsValue: readonly GraphNode[],
    kind: string,
    specifier: string,
    relativePath: string,
    span: Span,
    condition: Condition,
    environment: string,
    occurrenceKind: string,
    status: ResolutionStatus = "resolved",
    reason: string | null = null,
    algorithm: string | null = null,
    extraEvidence: Record<string, JsonValue> = {},
  ): void => {
    const relationEvidence = evidence(relativePath, span, occurrenceKind, {
      ...extraEvidence,
      ...(algorithm ? { algorithm } : {}),
    });
    emitFrameworkSemanticRelation(
      { sites, edges },
      {
        source, targets: targetsValue, kind, specifier, relativePath, span, condition, environment,
        profileId: PROFILE_ID, resolutionStatus: status, precision: null, reason,
        evidence: relationEvidence, generated: false,
      },
      { conflictSubject: "Next semantic collector", emptyTargetSubject: "Next semantic relation" },
    );
  };
  const codeLinks = frameworkCodeLinkEmitter({ sites, edges }, PROFILE_ID, (relativePath) => input.fileNode(relativePath), evidence, "Next semantic collector");
  const componentByKey = new Map<string, GraphNode>();
  const componentFor = (
    definitionKey: string,
    componentKind: string,
    sourceKind: RenderSource["routerKind"],
  ): GraphNode | null => {
    const cacheKey = `${definitionKey}\0${componentKind}\0${sourceKind}`;
    const existing = componentByKey.get(cacheKey);
    if (existing) return existing;
    const definition = definitions.get(definitionKey);
    const definitionNode = input.definitionNode(definitionKey);
    if (!definition || !definitionNode) return null;
    const component = frameworkComponent(
      definitionNode,
      componentKind,
      metadataFor(definition.relativePath),
    );
    if (!component) return null;
    componentByKey.set(cacheKey, component);
    const added = addNode(component);
    emitFrameworkCodeLinks(codeLinks, added, definitionNode.kind === "symbol" ? definitionNode : null);
    return added;
  };

  /** Another analysis unit can own the file of a definition. Its directives and coverage are not known here. */
  const isDefinedInUnit = (key: string): boolean => {
    const definition = definitions.get(key);
    return definition !== undefined && input.sourceFiles.has(definition.relativePath);
  };

  const contexts: RouteContext[] = [];
  /** The components of the routes by their definition, which another file than the entry can have. */
  const entryComponents = new Map<string, GraphNode[]>();
  const repositoryRoutes = claimRoutes(input.repositoryEntries, input.owner);
  const unitEntries = new Set(input.entries);
  for (const routeFile of repositoryRoutes.filter((candidate) => unitEntries.has(candidate.entry))) {
    const { entry, routerKind: kind } = routeFile;
    const entryMetadata = metadataFor(entry.relativeFile);
    const route = addNode(routeFile.route);
    const exportsHttpMethods = entry.entryKind === "route";
    const components: GraphNode[] = [];
    const exportsInOtherUnits: string[] = [];
    for (const exportName of nextEntryExportNames(entry)) {
      // A page can be a class, but Next calls the default export of an API route.
      const keys = exportedDefinitionKeys(entry.relativeFile, exportName)
        .filter((key) => entry.entryKind !== "api-route" || definitions.get(key)?.graphKind === "symbol");
      if (!keys.every(isDefinedInUnit)) exportsInOtherUnits.push(exportName);
      for (const key of keys.filter(isDefinedInUnit)) {
        const component = componentFor(key, componentEntryKind(entry, kind, exportName), kind);
        if (component) {
          components.push(component);
          appendGroupedItem(entryComponents, key, component);
        }
      }
    }
    const uniqueComponents = [...new Map(components.map((component) => [component.id, component])).values()]
      .sort((left, right) => compareUtf8(left.id, right.id));
    const file = input.fileNode(entry.relativeFile);
    if (!file) throw new Error(`Next semantic route has no inventory file ${entry.relativeFile}`);
    const routeCondition = nextCondition(entryEnvironment(entry), entryMetadata, kind);
    const isLinked = uniqueComponents.length === 1 || (exportsHttpMethods && uniqueComponents.length > 0);
    // `declared_in` leads to the entry file only when that file declares the
    // component of the route. Next loads the file even when it only re-exports or wraps one.
    if (!isLinked || !uniqueComponents.some((component) => component.properties.source_path === entry.relativeFile)) {
      addRelation(
        route,
        [file],
        "loads",
        entry.relativeFile,
        entry.relativeFile,
        defaultEntrySpan(entry),
        routeCondition,
        entryEnvironment(entry),
        "next_route_file_load",
      );
    }
    if (isLinked) {
      for (const component of uniqueComponents) {
        const componentSpan = entryComponentSpan(component, entry);
        const componentCondition = nextCondition(
          component.properties.environment as string,
          entryMetadata,
          kind,
          exportsHttpMethods ? componentHttpMethod(component) : null,
        );
        addRelation(
          component,
          [route],
          "route_entry",
          entry.pattern,
          entry.relativeFile,
          componentSpan,
          componentCondition,
          component.properties.environment as string,
          "next_route_entry",
          "resolved",
          null,
          null,
          { route_kind: route.properties.route_kind as string },
        );
        addRelation(
          route,
          [component],
          "renders",
          component.display_name,
          entry.relativeFile,
          componentSpan,
          componentCondition,
          component.properties.environment as string,
          "next_route_render",
          "resolved",
          null,
          null,
          { route_kind: route.properties.route_kind as string },
        );
      }
    } else {
      addRelation(
        file,
        [route],
        "route_entry",
        entry.pattern,
        entry.relativeFile,
        defaultEntrySpan(entry),
        routeCondition,
        entryEnvironment(entry),
        "next_filesystem_route_entry",
        "resolved",
        null,
        null,
        { route_kind: route.properties.route_kind as string },
      );
      if (isComponentEntry(entry)) {
        addDiagnostic({
          severity: "warning",
          code: "web.next_component_export_unresolved",
          message: uniqueComponents.length > 1
            ? `Next route ${entry.relativeFile} has multiple TypeChecker component export targets; the filesystem route was retained without guessing one entry component`
            : `Next route ${entry.relativeFile} has no canonical TypeChecker component export target; the filesystem route was retained`,
          path: entry.relativeFile,
          profile_id: PROFILE_ID,
          evidence: [evidence(entry.relativeFile, defaultEntrySpan(entry), "next_component_export_unresolved")[1]!],
          properties: { framework_semantic_issue: true },
        });
        if (uniqueComponents.length > 1) {
          addRelation(
            route,
            uniqueComponents,
            "renders",
            entry.relativeFile,
            entry.relativeFile,
            defaultEntrySpan(entry),
            routeCondition,
            entryEnvironment(entry),
            "next_route_render_candidates",
            "candidates",
            "multiple_typechecker_export_targets",
            "next-typechecker-module-export-v1",
          );
        }
      }
    }
    if (components.length > 0 && exportsInOtherUnits.length > 0) {
      addDiagnostic({
        severity: "warning",
        code: "web.next_component_export_unresolved",
        message: `Next route ${entry.relativeFile} re-exports ${exportsInOtherUnits.join(", ")} from a file of another analysis unit; the route has no edge to it`,
        path: entry.relativeFile,
        profile_id: PROFILE_ID,
        evidence: [evidence(entry.relativeFile, defaultEntrySpan(entry), "next_component_export_unresolved")[1]!],
        properties: { framework_semantic_issue: true },
      });
    }
    if (entryMetadata?.runtime?.dynamic) {
      addDiagnostic({
        severity: "warning",
        code: "web.next_dynamic_runtime_config",
        message: `Next runtime export in ${entry.relativeFile} is not a static string literal; the route condition records runtime=dynamic`,
        path: entry.relativeFile,
        profile_id: PROFILE_ID,
        evidence: [evidence(entry.relativeFile, entryMetadata.runtime.span, "next_dynamic_runtime_config")[1]!],
        properties: { framework_semantic_issue: true },
      });
    }
    const clientDirective = entryMetadata?.directives.find((directive) => directive.value === "use client");
    const serverDirective = entryMetadata?.directives.find((directive) => directive.value === "use server");
    if (clientDirective && serverDirective) {
      addDiagnostic({
        severity: "warning",
        code: "web.next_conflicting_boundary_directives",
        message: `Next module ${entry.relativeFile} contains both use client and use server directives; no boundary edge was inferred`,
        path: entry.relativeFile,
        profile_id: PROFILE_ID,
        evidence: [evidence(entry.relativeFile, clientDirective.span, "next_conflicting_boundary_directives")[1]!],
        properties: { framework_semantic_issue: true },
      });
    } else {
      for (const component of uniqueComponents) {
        const directive = clientDirective ?? serverDirective;
        if (!directive) continue;
        const boundaryKind = clientDirective ? "client_boundary" : "server_boundary";
        const componentEnvironment = component.properties.environment as string;
        addRelation(
          component,
          [component],
          boundaryKind,
          directive.value,
          entry.relativeFile,
          directive.span,
          nextCondition(componentEnvironment, entryMetadata, kind),
          componentEnvironment,
          `next_${boundaryKind}_directive`,
          "resolved",
          null,
          null,
          { directive: directive.value },
        );
      }
    }
    contexts.push({ ...routeFile, components: uniqueComponents, metadata: entryMetadata });
  }

  // A wrapper can belong to another analysis unit than the files it wraps.
  const wrappers = indexWrappers(repositoryRoutes);
  for (const child of contexts) {
    const parent = nearestWrapper(child, wrappers);
    if (parent === null) continue;
    addRelation(
      child.route,
      [addNode(parent.route)],
      "parent_route",
      parent.entry.pattern,
      child.entry.relativeFile,
      defaultEntrySpan(child.entry),
      nextCondition(preferredWebEnvironment("server"), child.metadata, child.routerKind),
      preferredWebEnvironment("server"),
      `next_parent_${parent.entry.entryKind.replace("_", "")}`,
    );
  }

  const routeContextByPath = new Map(contexts.map((context) => [context.entry.relativeFile, context]));
  // Only a symbol can implement a component, and a class is a type.
  const canBeComponent = (key: string): boolean => (
    isDefinedInUnit(key) && definitions.get(key)?.graphKind === "symbol"
  );
  const leadsToUnlinkedDefinition = ({ targets }: TypeScriptRawDependencyDelta["sites"][number]): boolean => targets.some((target) => (
    target.kind === "definition" && definitions.has(target.key) && !canBeComponent(target.key)
  ));
  const entryPaths = new Set(repositoryRoutes.map(({ entry }) => entry.relativeFile));
  const renderingFiles = new Set([
    ...contexts.filter(({ components }) => components.length === 1).map(({ entry }) => entry.relativeFile),
    ...input.componentFiles.filter((file) => !entryPaths.has(file)),
  ]);
  const renderedNamesByPath = new Map<string, ReadonlySet<string | null>>();
  // The loop below reports a relative import without a target, but no import by alias or package name.
  for (const site of input.dependencies.sites) {
    const metadataOfSite = renderingFiles.has(site.evidence.relativePath) ? metadataFor(site.evidence.relativePath) : null;
    if (!metadataOfSite) continue;
    if (site.localName === null || site.moduleSpecifier === null || site.moduleSpecifier.startsWith(".") || !leadsToUnlinkedDefinition(site)) continue;
    const { relativePath, startOffset, endOffset } = site.evidence;
    const source = input.sources.get(relativePath) ?? "";
    const renderedNames = renderedNamesByPath.get(relativePath) ?? new Set(componentTags(metadataOfSite.sourceFile).map(jsxTagRoot));
    renderedNamesByPath.set(relativePath, renderedNames);
    if (!renderedNames.has(site.localName)) continue;
    addDiagnostic({
      severity: "warning",
      code: "web.next_component_import_unresolved",
      message: `JSX component import ${site.moduleSpecifier} in ${relativePath} leads to a class or a file of another analysis unit, which the graph cannot link`,
      path: relativePath,
      profile_id: PROFILE_ID,
      evidence: [evidence(relativePath, spanFor(source, startOffset, endOffset), "next_component_import_unresolved")[1]!],
      properties: { framework_semantic_issue: true },
    });
  }
  const componentForImportedDefinition = (key: string, sourceKind: RenderSource["routerKind"]): GraphNode | null => {
    const definition = definitions.get(key);
    if (!definition || !canBeComponent(key)) return null;
    const routeContext = routeContextByPath.get(definition.relativePath);
    const entryKind = routeContext
      ? componentEntryKind(routeContext.entry, routeContext.routerKind)
      : "next-react-component";
    return componentFor(key, entryKind, routeContext?.routerKind ?? sourceKind);
  };
  const importedKeys = new Set(input.dependencies.sites
    .filter(({ localName }) => localName !== null)
    .flatMap(({ targets }) => targets.flatMap((target) => (target.kind === "definition" ? [target.key] : []))));
  /** The nodes of a component: one for each route that has it, and one for the files that import it. */
  const sourceComponents = (key: string): GraphNode[] => {
    const ofRoutes = entryComponents.get(key) ?? [];
    const imported = ofRoutes.length === 0 || importedKeys.has(key) ? componentFor(key, "next-react-component", null) : null;
    return imported ? [...ofRoutes, imported] : ofRoutes;
  };
  /** A function without a name, such as that in `memo(() => <Menu />)`, has no identity that a node could have. */
  const reportUnlinkedComponent = (relativePath: string, { sourceFile }: SourceMetadata, tags: readonly JsxTagNameExpression[]): void => {
    const importedNames = new Set(input.dependencies.sites.filter(({ evidence: { relativePath: file } }) => file === relativePath).map(({ localName }) => localName));
    const tag = tags.find((candidate) => importedNames.has(jsxTagRoot(candidate)));
    if (!tag) return;
    const span = spanFor(input.sources.get(relativePath) ?? "", tag.getStart(sourceFile), tag.getEnd());
    addDiagnostic({
      severity: "warning",
      code: "web.next_component_source_unresolved",
      message: `The component that renders ${jsxTagRoot(tag)} in ${relativePath} is a function without a name, such as that of memo or forwardRef, which the graph cannot link`,
      path: relativePath,
      profile_id: PROFILE_ID,
      evidence: [evidence(relativePath, span, "next_component_source_unresolved")[1]!],
      properties: { framework_semantic_issue: true },
    });
  };
  const renderSources = (relativePath: string): RenderSource[] => {
    const fileMetadata = metadataFor(relativePath);
    if (!fileMetadata) return [];
    return fileComponents(fileMetadata.sourceFile, definitionsByPath.get(relativePath) ?? [], exportedDefinitionKeys(relativePath, "default"))
      .flatMap(({ key, tags, ownsCall }) => {
        const sources = sourceComponents(key);
        if (sources.length === 0) reportUnlinkedComponent(relativePath, fileMetadata, tags);
        return sources.map((component) => ({ component, relativePath, routerKind: null, tags, ownsCall }));
      });
  };
  const entrySources = contexts.filter(({ components }) => components.length === 1).flatMap(({ entry, routerKind, components, metadata }): RenderSource[] => (metadata ? [{
    component: components[0]!, relativePath: entry.relativeFile, routerKind, tags: componentTags(metadata.sourceFile), ownsCall: () => true,
  }] : []));
  const otherSources = input.componentFiles.filter((file) => !entryPaths.has(file)).flatMap((relativePath) => renderSources(relativePath));
  const isFirst = firstTime();
  for (const { component: sourceComponent, relativePath, routerKind, tags, ownsCall } of [...entrySources, ...otherSources]) {
    const source = input.sources.get(relativePath);
    const sourceMeta = metadataFor(relativePath);
    if (source === undefined || sourceMeta === null) continue;
    const jsxUses = new Map<string, Span[]>();
    for (const tag of tags) {
      const name = jsxTagRoot(tag);
      // The root of `<ui.Card>` is an object, and no component.
      if (name && !/^[a-z]/u.test(name)) appendGroupedItem(jsxUses, name, spanFor(source, tag.getStart(sourceMeta.sourceFile), tag.getEnd()));
    }
    const dynamicNames = new Set<string>();
    for (const statement of sourceMeta.sourceFile.statements) {
      if (!isImportDeclaration(statement) || !isStringLiteral(statement.moduleSpecifier)) continue;
      const importedModule = statement.moduleSpecifier.text;
      const clause = statement.importClause;
      if (importedModule === "next/dynamic" && clause?.name) dynamicNames.add(clause.name.text);
      if (!clause) continue;
      const bindings: Array<{ local: string; imported: string; span: Span }> = [];
      if (clause.name) {
        bindings.push({
          local: clause.name.text,
          imported: "default",
          span: spanFor(source, clause.name.getStart(sourceMeta.sourceFile), clause.name.getEnd()),
        });
      }
      if (clause.namedBindings && isNamedImports(clause.namedBindings)) {
        for (const specifier of clause.namedBindings.elements) {
          bindings.push({
            local: specifier.name.text,
            imported: specifier.propertyName?.text ?? specifier.name.text,
            span: spanFor(source, specifier.name.getStart(sourceMeta.sourceFile), specifier.name.getEnd()),
          });
        }
      }
      for (const binding of bindings) {
        const uses = jsxUses.get(binding.local) ?? [];
        if (uses.length === 0) continue;
        const correlated = dependencySitesByImport.get(importKey(
          relativePath,
          importedModule,
          binding.imported,
        )) ?? [];
        const raw = correlated.find((site) => (
          site.evidence.startOffset === positionOffset(source, binding.span.start_line, binding.span.start_column)
        )) ?? correlated[0];
        const targets = raw?.targets
          .filter((target): target is Extract<typeof target, { kind: "definition" }> => target.kind === "definition")
          .map((target) => componentForImportedDefinition(target.key, routerKind))
          .filter((target): target is GraphNode => target !== null) ?? [];
        for (const useSpan of uses) {
          if (targets.length === 0) {
            if (importedModule.startsWith(".")) {
              const unknown = input.unknownTarget();
              addRelation(
                sourceComponent,
                [unknown],
                "renders",
                importedModule,
                relativePath,
                useSpan,
                nextCondition(sourceComponent.properties.environment as string, sourceMeta, routerKind),
                sourceComponent.properties.environment as string,
                "next_import_render_unresolved",
                "unresolved",
                raw?.reason ?? "typescript_component_target_unresolved",
                null,
                { typescript_site_key: raw?.key ?? "missing" },
              );
              addDiagnostic({
                severity: "warning",
                code: "web.next_component_import_unresolved",
                message: `JSX component import ${importedModule} in ${relativePath} has no canonical TypeChecker target`,
                path: relativePath,
                profile_id: PROFILE_ID,
                evidence: [evidence(relativePath, useSpan, "next_component_import_unresolved")[1]!],
                properties: { framework_semantic_issue: true },
              });
            }
            continue;
          }
          const uniqueTargets = [...new Map(targets.map((target) => [target.id, target])).values()]
            .sort((left, right) => compareUtf8(left.id, right.id));
          const status: ResolutionStatus = hasCertainTarget(uniqueTargets, raw) ? "resolved" : "candidates";
          addRelation(
            sourceComponent,
            uniqueTargets,
            "renders",
            importedModule,
            relativePath,
            useSpan,
            nextCondition(sourceComponent.properties.environment as string, sourceMeta, routerKind),
            sourceComponent.properties.environment as string,
            "next_import_render",
            status,
            status === "candidates" ? candidateReason(uniqueTargets, raw, "multiple_typechecker_component_targets") : null,
            status === "candidates" ? "next-typechecker-import-binding-v1" : null,
            { typescript_site_key: raw?.key ?? "missing" },
          );
          // The directive is in the file of the target, so every candidate has its
          // boundary. Without it, a `runtime_boundary` policy would miss the import.
          for (const target of uniqueTargets) {
            const targetPath = target.properties.source_path;
            if (typeof targetPath !== "string" || !isFirst("boundary", sourceComponent.id, target.id)) continue;
            // One anchor has one boundary of a component, so a second target of the file gets its tag as the anchor.
            const anchorFor = (directive: Span): [string, Span] | null => {
              if (isFirst("directive", sourceComponent.id, targetPath)) return [targetPath, directive];
              return isFirst("tag", sourceComponent.id, JSON.stringify(useSpan)) ? [relativePath, useSpan] : null;
            };
            const targetMeta = metadataFor(targetPath);
            const client = targetMeta?.directives.find((directive) => directive.value === "use client");
            const server = targetMeta?.directives.find((directive) => directive.value === "use server");
            const sourceEnvironment = sourceComponent.properties.environment as string;
            const isIntoClient = client !== undefined && sourceEnvironment !== preferredWebEnvironment("browser");
            const crossed = isIntoClient ? client : sourceEnvironment === preferredWebEnvironment("browser") ? server : undefined;
            const anchor = crossed ? anchorFor(crossed.span) : null;
            if (!crossed || !anchor) continue;
            const boundaryKind = isIntoClient ? "client_boundary" : "server_boundary";
            addRelation(
              sourceComponent,
              [target],
              boundaryKind,
              importedModule,
              ...anchor,
              nextCondition(target.properties.environment as string, targetMeta, routerKind),
              target.properties.environment as string,
              `next_${boundaryKind}_import`,
              "resolved",
              null,
              null,
              { directive: crossed.value, typescript_site_key: raw?.key ?? "missing" },
            );
          }
        }
      }
    }
    if (dynamicNames.size === 0) continue;
    visit(sourceMeta.sourceFile, (node) => {
      if (!isCallExpression(node) || !isIdentifier(node.expression) || !dynamicNames.has(node.expression.text) || !ownsCall(node)) return;
      const importCall = node.arguments[0] ? directDynamicImport(node.arguments[0]) : null;
      const anchor = spanFor(source, node.getStart(sourceMeta.sourceFile), node.getEnd());
      if (importCall === null) {
        const unknown = input.unknownTarget();
        addRelation(
          sourceComponent,
          [unknown],
          "renders",
          "next/dynamic",
          relativePath,
          anchor,
          nextCondition(sourceComponent.properties.environment as string, sourceMeta, routerKind),
          sourceComponent.properties.environment as string,
          "next_dynamic_render_unresolved",
          "unresolved",
          "next_dynamic_import_shape_unsupported",
        );
        addDiagnostic({
          severity: "warning",
          code: "web.next_dynamic_import_unresolved",
          message: `next/dynamic in ${relativePath} does not use the supported direct () => import("literal") loader shape`,
          path: relativePath,
          profile_id: PROFILE_ID,
          evidence: [evidence(relativePath, anchor, "next_dynamic_import_unresolved")[1]!],
          properties: { framework_semantic_issue: true },
        });
        return;
      }
      const argument = importCall.arguments[0];
      const moduleSpecifier = argument && (isStringLiteral(argument) || isNoSubstitutionTemplateLiteral(argument))
        ? argument.text
        : null;
      const raw = moduleSpecifier === null ? null : (
        dependencySitesByImport.get(importKey(relativePath, moduleSpecifier, null))
          ?.find((site) => site.evidence.occurrenceKind === "dynamic_import") ?? null
      );
      const definitionKeys: string[] = [];
      if (raw) {
        for (const target of raw.targets) {
          if (target.kind === "definition") definitionKeys.push(target.key);
          if (target.kind === "file") {
            definitionKeys.push(...exportedDefinitionKeys(target.relativePath, "default"));
          }
        }
      }
      const targets = [...new Map(definitionKeys
        .map((key) => componentForImportedDefinition(key, routerKind))
        .filter((target): target is GraphNode => target !== null)
        .map((target) => [target.id, target])).values()]
        .sort((left, right) => compareUtf8(left.id, right.id));
      if (moduleSpecifier === null || targets.length === 0) {
        const unknown = input.unknownTarget();
        addRelation(
          sourceComponent,
          [unknown],
          "renders",
          moduleSpecifier ?? "next/dynamic:<computed>",
          relativePath,
          anchor,
          nextCondition(sourceComponent.properties.environment as string, sourceMeta, routerKind),
          sourceComponent.properties.environment as string,
          "next_dynamic_render_unresolved",
          "unresolved",
          moduleSpecifier === null ? "next_dynamic_non_literal_import" : raw?.reason ?? "next_dynamic_default_export_unresolved",
          null,
          { typescript_site_key: raw?.key ?? "missing" },
        );
        addDiagnostic({
          severity: "warning",
          code: "web.next_dynamic_import_unresolved",
          message: moduleSpecifier === null
            ? `next/dynamic in ${relativePath} uses a computed import specifier`
            : `next/dynamic target ${moduleSpecifier} in ${relativePath} has no canonical default-export component`,
          path: relativePath,
          profile_id: PROFILE_ID,
          evidence: [evidence(relativePath, anchor, "next_dynamic_import_unresolved")[1]!],
          properties: { framework_semantic_issue: true },
        });
        return;
      }
      const status: ResolutionStatus = hasCertainTarget(targets, raw) ? "resolved" : "candidates";
      addRelation(
        sourceComponent,
        targets,
        "renders",
        moduleSpecifier,
        relativePath,
        anchor,
        nextCondition(sourceComponent.properties.environment as string, sourceMeta, routerKind),
        sourceComponent.properties.environment as string,
        "next_dynamic_render",
        status,
        status === "candidates" ? candidateReason(targets, raw, "multiple_dynamic_default_export_targets") : null,
        status === "candidates" ? "next-typechecker-dynamic-import-v1" : null,
        { typescript_site_key: raw?.key ?? "missing" },
      );
    });
  }

  return frameworkSemanticResult({ nodes, sites, edges }, diagnostics);
}

/** Tells whether some values come together for the first time. */
function firstTime(): (...values: string[]) => boolean {
  const seen = new Set<string>();
  return (...values) => {
    const key = values.join("\0");
    const isFirst = !seen.has(key);
    seen.add(key);
    return isFirst;
  };
}

function positionOffset(source: string, line: number, column: number): number {
  let offset = 0;
  for (let currentLine = 1; currentLine < line; currentLine += 1) {
    const newline = source.indexOf("\n", offset);
    if (newline === -1) return source.length;
    offset = newline + 1;
  }
  return Math.min(source.length, offset + Math.max(0, column - 1));
}
