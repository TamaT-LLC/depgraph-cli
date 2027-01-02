import { compilerModuleRequests, externalDeclarationRequests, loadExternalDeclarations } from "./external-declarations";
import { isTypeUseTargetKind, MAX_BINDING_NAME_CHARS } from "./typescript-dependency-contract";
import path from "node:path";
import ts from "typescript";
import { isStyleFile, stylesNamingOtherFiles } from "./style-files";
import { isConfigOf, isMetadataConfig } from "./config-files";
import { hadUnexpectedFailure, isSvgFile, isTypeScriptConfigPath, nodeModulesProbes, nodeModulesReads, normalizeRelative, readJson, readUtf8, readUtf8Within, WEB_SOURCE_EXTENSIONS, type FileInventoryIssue } from "./fs";
import { compareById, contentHash, stableId } from "./ids";
import {
  BASE_URL_REASON,
  canContainJsx,
  extractDependencies,
  extractPotentialTypeScriptModuleSpecifiers,
  isWithoutDefinitions,
  ModuleResolver,
  packageNameOf,
  scanTypeScriptFileOnce,
  type RawDependency,
  type Resolution,
  type ResolutionRequest,
  type ResolvedTarget,
  type TypeScriptPathRequest,
  type TypeScriptSyntaxToken,
  type UnlocatedTargets,
  UNTYPED_ASSET,
} from "./imports";
import { jsdocModules } from "./jsdoc-modules";
import { createModuleReferenceResolver, extractModuleReferences, isModuleReference } from "./module-references";
import { nodeBuiltinCliFlag } from "./node-builtins";
import { NO_SCAN_CACHE, type ScanCache } from "./scan-cache";
import { analysisContentHash } from "./source-fingerprint";
import {
  sourceLineStarts,
  sourcePosition,
  sourceSpan as sourceSpanFromText,
  sourceSpanFromLineStarts as sourceSpan,
} from "./source-positions";
import { NOOP_PROGRESS, type ProgressReporter } from "./progress";
import { buildRouteTree, compareRouteSource, discoverRoutes, isTanStackFileRoute, tanStackDependency, type RouteEntry } from "./routes";
import { mergeTypeScriptDefinitionDelta, type TypeScriptDefinitionDelta } from "./semantic-delta";
import {
  buildFrameworkCompleteness,
  mergeFrameworkSemanticDelta,
  WEB_FRAMEWORK_SEMANTIC_CAPABILITY,
  type FrameworkSemanticDelta,
} from "./framework-semantic";
import { ASTRO_HTTP_METHODS, astroComponentExportNames, collectAstroSemanticDelta } from "./astro-semantic";
import { collectionFiles, contentProjects } from "./astro-content-config";
import { collectNextSemanticDelta, nextEntryExportNames } from "./next-semantic";
import { collectTanStackRouterSemanticDelta, tanStackRouteFiles } from "./tanstack-router-semantic";
import { collectTanStackStartSemanticDelta } from "./tanstack-start-semantic";
import { installedVersions } from "./tanstack-start-version";
import {
  analyzeTypeScriptProject,
  type KeptCompiler,
  TYPESCRIPT_COMPILER_VERSION,
  TYPESCRIPT_SOURCE_EXTENSIONS,
  missingModuleSpecifier,
  type TypeScriptProjectAnalysis,
} from "./typescript-compiler";
import type {
  TypeScriptDefinitionRecords,
  TypeScriptRawDefinition,
  TypeScriptRawDefinitionDelta,
  TypeScriptRawDefinitionEndpoint,
  TypeScriptRawTypeArgumentDescriptor,
} from "./typescript-semantic";
import type {
  TypeScriptDependencyValidationSource,
  TypeScriptRawCallSource,
  TypeScriptRawDependencyDelta,
  TypeScriptRawCallSite,
  TypeScriptRawDependencySite,
  TypeScriptRawDependencyTarget,
} from "./typescript-dependencies";
import {
  canonicalExternalLocator,
  TYPESCRIPT_CLOSED_LOCAL_CALL_FLOW_ALGORITHM,
  TYPESCRIPT_CLOSED_LOCAL_FRESH_INSTANCE_FLOW_ALGORITHM,
  validateTypeScriptRawDependencyDelta,
} from "./typescript-dependencies";
import { unitDefinitionRecords } from "./unit-definitions";
import {
  ADAPTER_VERSION,
  aggregateConditions,
  BASE_PROFILE_ID,
  canonicalizeCondition,
  compareUtf8,
  LOGICAL_PROFILE_ID,
  PROFILE_CONFIG_ISSUE,
  PROFILE_ID,
  setActiveProfileIds,
  WEB_CONDITION,
  WEB_UNIVERSAL_ENVIRONMENT,
  preferredWebEnvironment,
  type Condition,
  type DependencySite,
  type Diagnostic,
  type Evidence,
  type FileCoverage,
  type GraphEdge,
  type GraphNode,
  type JsonValue,
  type ScanModel,
} from "./types";
import {
  canNamePackage,
  discoverWorkspace,
  owningPackage,
  onlyConfiguresDirectory,
  packageProperties,
  selectPackageInstallCandidates,
  type DependencySection,
  type PackageRecord,
  type Workspace,
} from "./workspace";
import { workerEntryFiles } from "./worker-entries";
import {
  analysisUnitLogicalProfileId,
  analysisUnitProfileId,
  type AnalysisUnitStage,
  type AnalysisUnitRequest,
} from "./analysis-unit";

const PARSED_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".astro"]);
/** The declarations that bind or export names of another module. */
const STATIC_MODULE_KINDS: ReadonlySet<string> = new Set(["import", "reexport"]);
const SOURCE_READ_CONCURRENCY = 64;
/** The compiler makes a type for every value of a JSON file. */
const MAX_JSON_MODULE_BYTES = 1024 * 1024;
const MAX_JSON_MODULES_BYTES = 8 * MAX_JSON_MODULE_BYTES;
/** The time of the compiler grows with the square of the depth. */
const MAX_JSON_MODULE_DEPTH = 100;
const MAX_SEMANTIC_OWNERSHIP_DEPTH = 512;
const MAX_SEMANTIC_TYPE_DESCRIPTOR_DEPTH = 64;
const MAX_SEMANTIC_TYPE_DESCRIPTOR_NODES = 2_048;
const MAX_SEMANTIC_RESOLVER_CHARS = 4_096;
const MAX_SEMANTIC_TYPE_DESCRIPTOR_CHARS = 2_048;
const MAX_TYPESCRIPT_REFINEMENT_TARGETS_PER_SITE = 4_096;
/**
 * Bound the number of SourceFile objects requested from the native compiler
 * for one source batch. The Program itself still has the complete context;
 * this cap only protects the JS-side AST transfer/retention boundary.
 */
const MAX_TYPESCRIPT_AST_SOURCE_FILES = 4_096;

type SourceSpan = {
  start_line: number;
  start_column: number;
  end_line: number;
  end_column: number;
};

function rawDependencyTargetKey(target: TypeScriptRawDependencyTarget): string {
  switch (target.kind) {
    case "definition": return `definition:${target.key}`;
    case "file": return `file:${target.relativePath}`;
    case "external": return `external:${target.locator}:${target.displayName}`;
    case "unknown": return "unknown";
  }
}

/** Records the Node.js CLI flag that the target needs, when it is a builtin behind one. */
function withNodeCliFlag(evidence: Evidence, target: ResolvedTarget): Evidence {
  const flag = target.kind === "external_package" ? nodeBuiltinCliFlag(target.locator) : null;
  return flag === null ? evidence : { ...evidence, properties: { ...evidence.properties, node_cli_flag: flag } };
}

function defaultDependencyEnvironment(raw: Pick<RawDependency, "kind" | "edgeKind">): string {
  const isUniversal = raw.edgeKind === "imports" || raw.edgeKind === "reexports" || isModuleReference(raw);
  return isUniversal ? WEB_UNIVERSAL_ENVIRONMENT : preferredWebEnvironment("browser");
}

function appendTargetCondition(map: Map<string, Condition[]>, key: string, condition: Condition): void {
  const values = map.get(key) ?? [];
  values.push(canonicalizeCondition(condition));
  map.set(key, values);
}

function sameRouteSite(existing: DependencySite | undefined, site: DependencySite): existing is DependencySite {
  return existing !== undefined && site.kind === "route_entry"
    && JSON.stringify({ ...existing, evidence: [] }) === JSON.stringify({ ...site, evidence: [] });
}

function mergeEvidence(left: readonly Evidence[], right: readonly Evidence[]): Evidence[] {
  const unique = new Map([...left, ...right].map((item) => [JSON.stringify(item), item]));
  return [...unique.entries()].sort(([leftKey], [rightKey]) => compareUtf8(leftKey, rightKey)).map(([, item]) => item);
}

/** The site evidence property `unlocated_targets`, which core reads. */
type UnlocatedTargetsProperty = {
  packages: Array<{ package_id: string; missing_paths: string[] }>;
  files: string[];
  /** Nothing is left out. */
  complete: boolean;
};

function nothingUnlocated({ packages, files, complete }: UnlocatedTargets): boolean {
  return complete && packages.length + files.length === 0;
}

/**
 * Total for the paths of one site. Core rejects a scan with an event line above
 * 1 MiB.
 */
const MAX_RECORDED_PATHS_BYTES = 16 * 1024;

function packageResolver(packageLocator: string, resolverIdentity: string): string {
  return `definition:${JSON.stringify(["package", packageLocator, resolverIdentity])}`;
}

class GraphBuilder {
  nodes = new Map<string, GraphNode>();
  readonly sites = new Map<string, DependencySite>();
  edges = new Map<string, GraphEdge>();
  readonly diagnostics = new Map<string, Diagnostic>();
  readonly files = new Map<string, FileCoverage>();
  readonly #fileNodesByPath = new Map<string, GraphNode>();
  readonly #typeScriptNodesByDefinitionKey = new Map<string, GraphNode>();
  readonly #workspace: Workspace;
  readonly #entryFiles: ReadonlySet<string>;

  constructor(workspace: Workspace, entryFiles: ReadonlySet<string>) {
    this.#workspace = workspace;
    this.#entryFiles = entryFiles;
  }

  addNode(node: GraphNode): GraphNode {
    const existing = this.nodes.get(node.id);
    if (existing && JSON.stringify(existing) !== JSON.stringify(node)) {
      throw new Error(`conflicting node upsert for ${node.id}`);
    }
    this.nodes.set(node.id, existing ?? node);
    return existing ?? node;
  }

  addSite(site: DependencySite): boolean {
    const existing = this.sites.get(site.id);
    // Generated route trees can describe both a pathless layout and its index
    // with the same fullPath. They share a logical site, but not a source span.
    if (sameRouteSite(existing, site)) {
      const evidence = mergeEvidence(existing.evidence, site.evidence);
      this.sites.set(site.id, { ...existing, evidence });
      return false;
    }
    if (existing && JSON.stringify(existing) !== JSON.stringify(site)) throw new Error(`conflicting site upsert for ${site.id}`);
    this.sites.set(site.id, site);
    return existing === undefined;
  }

  addEdge(edge: GraphEdge): void {
    const existing = this.edges.get(edge.id);
    if (!existing) {
      this.edges.set(edge.id, edge);
      return;
    }
    if (
      existing.source !== edge.source
      || existing.target !== edge.target
      || existing.kind !== edge.kind
      || existing.resolution_status !== edge.resolution_status
    ) throw new Error(`conflicting edge upsert for ${edge.id}`);
    const evidence = mergeEvidence(existing.evidence, edge.evidence);
    this.edges.set(edge.id, { ...existing, evidence });
  }

  /**
   * What an analysis unit leaves out has passed the raw contract, and its graph
   * records are never built. The checks that need the workspace still cover it:
   * an unknown file fails here, and a definition whose identity can exceed a
   * limit is kept, so that building it decides.
   */
  #recordsOfUnit(
    records: TypeScriptDefinitionRecords,
    dependencies: TypeScriptRawDependencyDelta,
    unitPaths: ReadonlySet<string>,
  ): TypeScriptDefinitionRecords {
    const paths = [...new Set(records.definitions.map((definition) => definition.relativePath))];
    const unknown = paths.find((relativePath) => this.fileNodeByRelativePath(relativePath) === null);
    if (unknown !== undefined) throw new Error(`TypeScript semantic definition references unknown file ${unknown}`);
    const locators = new Map(paths.map((relativePath) => (
      [relativePath, owningPackage(this.#workspace, path.join(this.#workspace.root, relativePath)).locator]
    )));
    const isTooLong = (relativePath: string, resolverIdentity: string): boolean => (
      packageResolver(locators.get(relativePath)!, resolverIdentity).length > MAX_SEMANTIC_RESOLVER_CHARS
    );
    return unitDefinitionRecords(records, dependencies, unitPaths, ({ genericOrigin, relativePath, resolverIdentity }) => (
      genericOrigin !== undefined || (resolverIdentity !== null && isTooLong(relativePath, resolverIdentity))
    ));
  }

  mergeTypeScriptSemanticGraph(
    rawDelta: TypeScriptDefinitionRecords,
    dependencyDelta: TypeScriptRawDependencyDelta,
    sources: ReadonlyMap<string, string>,
    /** The files of an analysis unit that emits no other file's definitions. */
    unitPaths: ReadonlySet<string> | null = null,
  ): { nodes: number; relations: number; sites: number; calls: number } {
    const definitions = new Map<string, TypeScriptRawDefinition>();
    const rawResolvers = new Map<string, string>();
    for (const definition of rawDelta.definitions) {
      if (definitions.has(definition.key)) throw new Error(`duplicate TypeScript semantic definition key ${definition.key}`);
      definitions.set(definition.key, definition);
      if (definition.resolverIdentity !== null) {
        const existing = rawResolvers.get(definition.resolverIdentity);
        if (existing !== undefined && existing !== definition.key) {
          throw new Error("duplicate TypeScript semantic canonical resolver");
        }
        rawResolvers.set(definition.resolverIdentity, definition.key);
      }
    }
    const materialized = new Map<string, GraphNode>();
    const materializedIds = new Map<string, string>();
    const visiting = new Set<string>();
    const lineStarts = new Map<string, number[]>();
    const startsFor = (relativePath: string): number[] => {
      const existing = lineStarts.get(relativePath);
      if (existing) return existing;
      const source = sources.get(relativePath);
      if (source === undefined) throw new Error(`TypeScript semantic definition references missing source ${relativePath}`);
      const starts = sourceLineStarts(source);
      lineStarts.set(relativePath, starts);
      return starts;
    };
    const existingFile = (relativePath: string): GraphNode => {
      const node = this.#fileNodesByPath.get(path.resolve(this.#workspace.root, relativePath));
      if (!node) throw new Error(`TypeScript semantic definition references unknown file ${relativePath}`);
      return node;
    };
    const identityPackage = (
      definition: TypeScriptRawDefinition,
      seen = new Set<string>(),
      depth = 0,
    ): PackageRecord => {
      if (depth > MAX_SEMANTIC_OWNERSHIP_DEPTH || seen.has(definition.key)) {
        throw new Error("TypeScript generic origin cycle or depth limit exceeded");
      }
      seen.add(definition.key);
      if (definition.genericOrigin !== undefined) {
        const origin = definitions.get(definition.genericOrigin);
        if (!origin) throw new Error(`generic TypeScript definition ${definition.key} has no origin`);
        return identityPackage(origin, seen, depth + 1);
      }
      return owningPackage(this.#workspace, path.join(this.#workspace.root, definition.relativePath));
    };
    const canonicalResolver = (
      definition: TypeScriptRawDefinition,
      active = new Set<string>(),
      depth = 0,
    ): string => {
      if (depth > MAX_SEMANTIC_OWNERSHIP_DEPTH || active.has(definition.key)) {
        throw new Error("TypeScript canonical resolver cycle or depth limit exceeded");
      }
      active.add(definition.key);
      try {
        if (definition.resolverIdentity === null) throw new Error(`named TypeScript definition ${definition.key} has no resolver identity`);
        let resolver: string;
        if (definition.genericOrigin !== undefined) {
          const origin = definitions.get(definition.genericOrigin);
          if (!origin) throw new Error(`generic TypeScript definition ${definition.key} has no origin`);
          resolver = `generic:${JSON.stringify([
            canonicalResolver(origin, active, depth + 1),
            (definition.typeArguments ?? []).map((argument) => canonicalTypeArgument(argument, {
              nodes: 0,
              activeResolvers: active,
            })),
          ])}`;
        } else {
          const owner = identityPackage(definition);
          resolver = packageResolver(owner.locator, definition.resolverIdentity);
        }
        if (resolver.length > MAX_SEMANTIC_RESOLVER_CHARS) {
          throw new Error("TypeScript canonical resolver exceeds its UTF-16 length limit");
        }
        return resolver;
      } finally {
        active.delete(definition.key);
      }
    };
    const canonicalDefinitionReference = (key: string, activeResolvers = new Set<string>()): string => {
      const definition = definitions.get(key);
      if (!definition) throw new Error(`TypeScript type argument references missing definition ${key}`);
      return definition.resolverIdentity === null
        ? `node:${materializeDefinition(key).id}`
        : canonicalResolver(definition, activeResolvers);
    };
    const canonicalTypeArgument = (
      descriptor: TypeScriptRawTypeArgumentDescriptor,
      budget: { nodes: number; activeResolvers: Set<string> },
      depth = 0,
    ): JsonValue => {
      budget.nodes += 1;
      if (
        depth > MAX_SEMANTIC_TYPE_DESCRIPTOR_DEPTH
        || budget.nodes > MAX_SEMANTIC_TYPE_DESCRIPTOR_NODES
      ) throw new Error("TypeScript semantic type descriptor depth or node limit exceeded");
      let result: JsonValue;
      switch (descriptor.kind) {
        case "intrinsic":
          result = { kind: "intrinsic", name: descriptor.name };
          break;
        case "literal":
          result = { kind: "literal", value_kind: descriptor.valueKind, value: descriptor.value };
          break;
        case "definition":
          result = {
            kind: "definition",
            resolver_identity: canonicalDefinitionReference(descriptor.key, budget.activeResolvers),
          };
          break;
        case "type_parameter":
          result = {
            kind: "type_parameter",
            owner: canonicalDefinitionReference(descriptor.owner, budget.activeResolvers),
            index: descriptor.index,
            name: descriptor.name,
          };
          break;
        case "application":
          result = {
            kind: "application",
            target: canonicalTypeArgument(descriptor.target, budget, depth + 1),
            type_arguments: descriptor.typeArguments.map((argument) => canonicalTypeArgument(argument, budget, depth + 1)),
          };
          break;
        case "union":
        case "intersection":
          result = {
            kind: descriptor.kind,
            members: descriptor.members
              .map((member) => canonicalTypeArgument(member, budget, depth + 1))
              .sort((left, right) => {
                const leftKey = JSON.stringify(left);
                const rightKey = JSON.stringify(right);
                return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
              }),
          };
          break;
      }
      if (JSON.stringify(result).length > MAX_SEMANTIC_TYPE_DESCRIPTOR_CHARS) {
        throw new Error("TypeScript canonical type descriptor exceeds its UTF-16 length limit");
      }
      return result;
    };
    const resolveEndpoint = (endpoint: TypeScriptRawDefinitionEndpoint, depth = 0): GraphNode => (
      endpoint.kind === "file" ? existingFile(endpoint.relativePath) : materializeDefinition(endpoint.key, depth + 1)
    );
    const materializeDefinition = (key: string, depth = 0): GraphNode => {
      if (depth > MAX_SEMANTIC_OWNERSHIP_DEPTH) {
        throw new Error("TypeScript semantic definition ownership depth limit exceeded");
      }
      const existing = materialized.get(key);
      if (existing) return existing;
      if (visiting.has(key)) throw new Error(`TypeScript semantic definition ownership cycle at ${key}`);
      const definition = definitions.get(key);
      if (!definition) throw new Error(`TypeScript semantic definition is missing ${key}`);
      visiting.add(key);
      try {
        const ownerPackage = identityPackage(definition);
        const span = sourceSpan(startsFor(definition.relativePath), definition.startOffset, definition.endOffset);
        let canonicalIdentity: Record<string, JsonValue>;
        let resolverIdentity: string | null = null;
        if (definition.graphKind === "type") {
          resolverIdentity = canonicalResolver(definition);
          canonicalIdentity = {
            language: definition.language,
            package_locator: ownerPackage.locator,
            type_kind: definition.semanticKind,
            resolver_identity: resolverIdentity,
          };
          if (definition.genericOrigin !== undefined) {
            const origin = definitions.get(definition.genericOrigin);
            if (!origin) throw new Error(`generic TypeScript definition ${key} has no origin`);
            canonicalIdentity.generic_origin = canonicalResolver(origin);
            canonicalIdentity.type_arguments = (definition.typeArguments ?? []).map((argument) => canonicalTypeArgument(argument, {
              nodes: 0,
              activeResolvers: new Set(),
            }));
          }
        } else if (definition.identityKind === "named") {
          resolverIdentity = canonicalResolver(definition);
          canonicalIdentity = {
            language: definition.language,
            package_locator: ownerPackage.locator,
            symbol_kind: definition.semanticKind,
            identity_kind: "named",
            resolver_identity: resolverIdentity,
          };
        } else if (definition.identityKind === "local" || definition.identityKind === "anonymous") {
          const origin = resolveEndpoint(definition.owner, depth);
          if (definition.identityKind === "local" && origin.kind !== "symbol") {
            throw new Error(`local TypeScript definition ${key} has a non-symbol enclosing owner`);
          }
          canonicalIdentity = {
            language: definition.language,
            package_locator: ownerPackage.locator,
            symbol_kind: definition.semanticKind,
            identity_kind: definition.identityKind,
            ...(definition.identityKind === "local" ? { enclosing_symbol: origin.id } : { generated_from: origin.id }),
            relative_path: definition.relativePath,
            span,
          };
        } else {
          throw new Error(`TypeScript symbol ${key} has an invalid identity kind`);
        }
        const id = stableId(definition.graphKind, canonicalIdentity);
        const file = existingFile(definition.relativePath);
        const node: GraphNode = {
          id,
          kind: definition.graphKind,
          locator: `${definition.language}-${definition.graphKind}:${id}`,
          display_name: definition.displayName,
          properties: {
            language: definition.language,
            package_locator: ownerPackage.locator,
            package_id: ownerPackage.id,
            [definition.graphKind === "symbol" ? "symbol_kind" : "type_kind"]: definition.semanticKind,
            canonical_identity: canonicalIdentity,
            profile_id: PROFILE_ID,
            source_path: definition.relativePath,
            source_span: span,
            generated: file.properties.generated === true,
            ...(definition.exported === true ? { exported: true } : {}),
            typescript_provenance: "typescript-native-typechecker",
            ...(resolverIdentity === null ? {} : { resolver_identity: resolverIdentity }),
            ...(definition.genericOrigin === undefined ? {} : {
              generic_origin: canonicalIdentity.generic_origin!,
              type_arguments: canonicalIdentity.type_arguments!,
            }),
          },
        };
        const existingKey = materializedIds.get(node.id);
        if (existingKey !== undefined && existingKey !== key) {
          throw new Error("TypeScript semantic definitions collided on a canonical node ID");
        }
        materializedIds.set(node.id, key);
        materialized.set(key, node);
        return node;
      } finally {
        visiting.delete(key);
      }
    };

    const records = unitPaths === null ? rawDelta : this.#recordsOfUnit(rawDelta, dependencyDelta, unitPaths);
    const definitionNodes = records.definitions.map((definition) => materializeDefinition(definition.key));
    const definitionEdges = records.relations.map((relation): GraphEdge => {
      const source = resolveEndpoint(relation.source);
      const target = materializeDefinition(relation.target);
      const span = sourceSpan(
        startsFor(relation.evidence.relativePath),
        relation.evidence.startOffset,
        relation.evidence.endOffset,
      );
      const evidence: Evidence = {
        kind: "semantic",
        extractor: "typescript-native-typechecker",
        extractor_version: TYPESCRIPT_COMPILER_VERSION,
        path: relation.evidence.relativePath,
        ...span,
        detail: relation.evidence.detail,
        properties: {
          backend: "typescript-native-compiler",
          compiler_source: "bundled",
          compiler_version: TYPESCRIPT_COMPILER_VERSION,
          analysis_mode: "semantic-import-type-call-graph",
          profile_id: PROFILE_ID,
          project_code_executed: false,
          relation_kind: relation.kind,
        },
      };
      const id = stableId("edge", {
        condition: WEB_CONDITION,
        kind: relation.kind,
        profile_id: LOGICAL_PROFILE_ID,
        source: source.id,
        target: target.id,
        path: evidence.path,
        span,
      });
      return {
        id,
        source: source.id,
        target: target.id,
        kind: relation.kind,
        site_id: null,
        phase: "semantic",
        environment: "any",
        profile_id: PROFILE_ID,
        condition: WEB_CONDITION,
        resolution_status: "resolved",
        precision: "exact",
        generated: existingFile(relation.evidence.relativePath).properties.generated === true,
        evidence: [evidence],
      };
    });
    const moduleInitializers = new Map<string, GraphNode>();
    const moduleInitializerNodes: GraphNode[] = [];
    const moduleInitializerEdges: GraphEdge[] = [];
    const moduleInitializerPathSet = new Set<string>();
    for (const call of dependencyDelta.calls) {
      if (call.source.kind === "module_initializer") moduleInitializerPathSet.add(call.source.relativePath);
    }
    const moduleInitializerPaths = [...moduleInitializerPathSet].sort(compareUtf8);
    for (const relativePath of moduleInitializerPaths) {
      const file = existingFile(relativePath);
      const languageValue = file.properties.language;
      if (languageValue !== "typescript" && languageValue !== "javascript") {
        throw new Error(`TypeScript module initializer has unsupported source language ${String(languageValue)}`);
      }
      const sourceText = sources.get(relativePath);
      if (sourceText === undefined) throw new Error(`TypeScript module initializer references missing source ${relativePath}`);
      const ownerPackage = owningPackage(this.#workspace, path.join(this.#workspace.root, relativePath));
      const span = sourceSpan(startsFor(relativePath), 0, sourceText.length);
      const canonicalIdentity: Record<string, JsonValue> = {
        language: languageValue,
        package_locator: ownerPackage.locator,
        symbol_kind: "generated_module_initializer",
        identity_kind: "generated",
        generated_from: file.id,
        relative_path: relativePath,
        span,
      };
      const id = stableId("symbol", canonicalIdentity);
      const node: GraphNode = {
        id,
        kind: "symbol",
        locator: `${languageValue}-symbol:${id}`,
        display_name: `${relativePath} module initializer`,
        properties: {
          language: languageValue,
          package_locator: ownerPackage.locator,
          package_id: ownerPackage.id,
          symbol_kind: "generated_module_initializer",
          canonical_identity: canonicalIdentity,
          profile_id: PROFILE_ID,
          source_path: relativePath,
          source_span: span,
          generated: true,
          typescript_provenance: "typescript-native-typechecker",
        },
      };
      moduleInitializers.set(relativePath, node);
      moduleInitializerNodes.push(node);
      const evidence: Evidence = {
        kind: "semantic",
        extractor: "typescript-native-typechecker",
        extractor_version: TYPESCRIPT_COMPILER_VERSION,
        path: relativePath,
        ...span,
        detail: "TypeChecker module initializer execution scope",
        properties: {
          backend: "typescript-native-compiler",
          compiler_source: "bundled",
          compiler_version: TYPESCRIPT_COMPILER_VERSION,
          analysis_mode: "semantic-import-type-call-graph",
          profile_id: PROFILE_ID,
          project_code_executed: false,
          relation_kind: "declares",
        },
      };
      moduleInitializerEdges.push({
        id: stableId("edge", {
          condition: WEB_CONDITION,
          kind: "declares",
          profile_id: LOGICAL_PROFILE_ID,
          source: file.id,
          target: id,
          path: relativePath,
          span,
        }),
        source: file.id,
        target: id,
        kind: "declares",
        site_id: null,
        phase: "semantic",
        environment: "any",
        profile_id: PROFILE_ID,
        condition: WEB_CONDITION,
        resolution_status: "resolved",
        precision: "exact",
        generated: file.properties.generated === true,
        evidence: [evidence],
      });
    }
    const nodes = [...definitionNodes, ...moduleInitializerNodes];
    const edges = [...definitionEdges, ...moduleInitializerEdges];
    const delta: TypeScriptDefinitionDelta = { nodes, edges };
    const merged = mergeTypeScriptDefinitionDelta(this.nodes, this.edges, delta, {
      profileId: PROFILE_ID,
      compilerVersion: TYPESCRIPT_COMPILER_VERSION,
      identityProfileId: LOGICAL_PROFILE_ID,
    });
    const nextNodes = new Map(merged.nodes);
    const nextSites = new Map(this.sites);
    const nextEdges = new Map(merged.edges);
    const coverageDeltas = new Map<string, Record<"resolved" | "candidates" | "external" | "unresolved", number>>();
    const unknownTarget = (): GraphNode => ({
      id: stableId("unknown", {
        repository: this.#workspace.repositoryIdentity,
        profile: LOGICAL_PROFILE_ID,
        language: "web",
        identity: "unresolved_dependency_target",
      }),
      kind: "unknown_target",
      locator: "unknown://web/unresolved-dependency",
      display_name: "Unresolved web dependency",
      properties: { language: "web", profile_id: PROFILE_ID },
    });
    const externalTarget = (target: Extract<TypeScriptRawDependencyTarget, { kind: "external" }>): GraphNode => {
      const canonicalIdentity = {
        language: "typescript",
        compiler_version: TYPESCRIPT_COMPILER_VERSION,
        locator: target.locator,
      };
      const id = stableId("external", canonicalIdentity);
      return {
        id,
        kind: "external_system",
        locator: `external://typescript/${encodeURIComponent(target.locator)}`,
        // Node identity is package/compiler boundary scoped, not binding
        // scoped. Keep display stable when several imported names share it.
        display_name: target.locator,
        properties: {
          language: "typescript",
          external: true,
          canonical_identity: canonicalIdentity,
          profile_id: PROFILE_ID,
          compiler_version: TYPESCRIPT_COMPILER_VERSION,
        },
      };
    };
    const insertNode = (node: GraphNode): GraphNode => {
      const existing = nextNodes.get(node.id);
      if (existing !== undefined && JSON.stringify(existing) !== JSON.stringify(node)) {
        throw new Error(`TypeScript dependency delta conflicts with node ${node.id}`);
      }
      nextNodes.set(node.id, existing ?? node);
      return existing ?? node;
    };
    const dependencyTarget = (target: TypeScriptRawDependencyTarget): GraphNode => {
      switch (target.kind) {
        case "definition": return materializeDefinition(target.key);
        case "file": return existingFile(target.relativePath);
        case "external": return insertNode(externalTarget(target));
        case "unknown": return insertNode(unknownTarget());
      }
    };
    const endpointPath = (endpoint: TypeScriptRawDefinitionEndpoint): string => (
      endpoint.kind === "file"
        ? endpoint.relativePath
        : definitions.get(endpoint.key)?.relativePath ?? (() => { throw new Error(`dependency source definition is missing ${endpoint.key}`); })()
    );
    const resolveCallSource = (endpoint: TypeScriptRawCallSource): GraphNode => {
      if (endpoint.kind === "definition") return materializeDefinition(endpoint.key);
      if (endpoint.kind === "module_initializer") {
        const initializer = moduleInitializers.get(endpoint.relativePath);
        if (initializer === undefined) throw new Error(`call source module initializer is missing ${endpoint.relativePath}`);
        return initializer;
      }
      throw new Error("TypeScript call source must be a canonical symbol");
    };
    const callSourcePath = (endpoint: TypeScriptRawCallSource): string => {
      if (endpoint.kind === "definition") {
        return definitions.get(endpoint.key)?.relativePath
          ?? (() => { throw new Error(`call source definition is missing ${endpoint.key}`); })();
      }
      if (endpoint.kind === "module_initializer") return endpoint.relativePath;
      throw new Error("TypeScript call source must be a canonical symbol");
    };
    const semanticSites: DependencySite[] = [];
    const semanticEdges: GraphEdge[] = [];
    let previousRawKey = "";
    for (const raw of dependencyDelta.sites) {
      if (previousRawKey !== "" && previousRawKey >= raw.key) throw new Error("TypeScript dependency sites are not in strict canonical order");
      previousRawKey = raw.key;
      const emptyModuleSpecifier = raw.moduleSpecifier === ""
        && raw.kind !== "type_use"
        && raw.specifier === "";
      if ((raw.specifier.length === 0 && !emptyModuleSpecifier) || raw.specifier.length > 2_048) {
        throw new Error("TypeScript dependency site has an invalid specifier");
      }
      if (typeof raw.typeOnly !== "boolean") throw new Error("TypeScript dependency site has an invalid type-only marker");
      if (raw.resolutionMode !== null && raw.resolutionMode !== "import" && raw.resolutionMode !== "require") {
        throw new Error("TypeScript dependency site has an invalid resolution mode");
      }
      if (raw.resolutionMode !== null && (!raw.typeOnly || raw.moduleSpecifier === null)) {
        throw new Error("TypeScript dependency site resolution mode contradicts its occurrence");
      }
      if (raw.resolutionMode !== null && raw.evidence.occurrenceKind === "import_equals") {
        throw new Error("TypeScript import-equals dependency site cannot expose a resolution mode");
      }
      const emptyModuleExportName = raw.importedName === ""
        && raw.exportPath?.length === 1
        && raw.exportPath[0] === ""
        && ["default_import", "named_import", "named_reexport"].includes(raw.evidence.occurrenceKind);
      if (
        (raw.moduleSpecifier !== null && raw.moduleSpecifier.length > 2_048)
        || (raw.importedName !== null && (
          (raw.importedName.length === 0 && !emptyModuleExportName)
          || raw.importedName.length > 512
        ))
        || (raw.localName !== null && (raw.localName.length === 0 || raw.localName.length > MAX_BINDING_NAME_CHARS))
      ) throw new Error("TypeScript dependency binding metadata is invalid");
      if (raw.targets.length === 0) throw new Error("TypeScript dependency site has no target");
      if (raw.targetConditions.length !== raw.targets.length) {
        throw new Error("TypeScript dependency target conditions do not align with targets");
      }
      if (
        JSON.stringify(raw.condition) !== JSON.stringify(canonicalizeCondition(raw.condition))
        || JSON.stringify(raw.condition) !== JSON.stringify(aggregateConditions(raw.targetConditions))
      ) throw new Error("TypeScript dependency site condition is not its canonical target-condition aggregate");
      const expectedEdgeKind = raw.kind === "web_import" ? "imports" : raw.kind === "web_reexport" ? "reexports" : "type_uses";
      if (raw.edgeKind !== expectedEdgeKind) throw new Error("TypeScript dependency site kind and edge kind disagree");
      const source = resolveEndpoint(raw.source);
      const sourcePath = endpointPath(raw.source);
      if (sourcePath !== raw.evidence.relativePath) throw new Error("TypeScript dependency evidence is not anchored to its source endpoint");
      const evidenceSource = sources.get(raw.evidence.relativePath);
      if (
        evidenceSource === undefined
        || !Number.isSafeInteger(raw.evidence.startOffset)
        || !Number.isSafeInteger(raw.evidence.endOffset)
        || raw.evidence.startOffset < 0
        || raw.evidence.endOffset <= raw.evidence.startOffset
        || raw.evidence.endOffset > evidenceSource.length
      ) throw new Error("TypeScript dependency evidence has an invalid source span");
      const concreteTargets = raw.targets.map((target, index) => ({
        node: dependencyTarget(target),
        condition: canonicalizeCondition(raw.targetConditions[index]!),
      })).sort((left, right) => compareById(left.node, right.node));
      for (let index = 1; index < concreteTargets.length; index += 1) {
        if (concreteTargets[index - 1]!.node.id === concreteTargets[index]!.node.id) throw new Error("TypeScript dependency site repeats a target");
      }
      const targetKinds = new Set(concreteTargets.map(({ node }) => node.kind));
      if (
        (raw.status === "resolved" && (raw.precision !== "exact" || concreteTargets.length !== 1 || targetKinds.has("external_system") || targetKinds.has("unknown_target")))
        || (raw.status === "candidates" && (raw.precision !== "overapprox" || concreteTargets.length < 1 || targetKinds.has("external_system") || targetKinds.has("unknown_target")))
        || (raw.status === "external" && (concreteTargets.length !== 1 || !targetKinds.has("external_system") || (raw.precision !== "exact" && raw.precision !== "heuristic")))
        || (raw.status === "unresolved" && (raw.precision !== "heuristic" || concreteTargets.length !== 1 || !targetKinds.has("unknown_target") || !raw.reason))
      ) throw new Error("TypeScript dependency site has an invalid status/precision/target combination");
      if (raw.kind === "type_use" && concreteTargets.some(({ node }) => !isFileWithoutDefinitions(node) && !isTypeUseTargetKind(node.kind, node.properties.type_kind, raw.evidence.occurrenceKind) && node.kind !== "external_system" && node.kind !== "unknown_target")) {
        throw new Error("TypeScript type-use target is not a type or sentinel");
      }
      const span = sourceSpan(startsFor(raw.evidence.relativePath), raw.evidence.startOffset, raw.evidence.endOffset);
      const evidenceProperties = {
        backend: "typescript-native-compiler",
        compiler_source: "bundled",
        compiler_version: TYPESCRIPT_COMPILER_VERSION,
        analysis_mode: "semantic-import-type-call-graph",
        profile_id: PROFILE_ID,
        project_code_executed: false,
        occurrence_kind: raw.evidence.occurrenceKind,
        target_basis: raw.evidence.targetBasis,
        type_only: raw.typeOnly,
        ...(raw.resolutionMode === null ? {} : { resolution_mode: raw.resolutionMode }),
        ...(raw.moduleSpecifier === null ? {} : { module_specifier: raw.moduleSpecifier }),
        ...(raw.importedName === null ? {} : { imported_name: raw.importedName }),
        ...(raw.localName === null ? {} : { local_name: raw.localName }),
      } as const;
      const primary: Evidence = {
        kind: "semantic",
        extractor: "typescript-native-typechecker",
        extractor_version: TYPESCRIPT_COMPILER_VERSION,
        path: raw.evidence.relativePath,
        ...span,
        detail: raw.evidence.detail,
        properties: evidenceProperties,
      };
      const supporting: Evidence = {
        kind: "source",
        extractor: "typescript-native-syntax",
        extractor_version: TYPESCRIPT_COMPILER_VERSION,
        path: raw.evidence.relativePath,
        ...span,
        detail: `syntax occurrence for ${raw.evidence.occurrenceKind}`,
        properties: { profile_id: PROFILE_ID, occurrence_kind: raw.evidence.occurrenceKind },
      };
      const siteId = stableId("site", {
        source: source.id,
        kind: raw.kind,
        profile_id: LOGICAL_PROFILE_ID,
        condition: raw.condition,
        path: primary.path,
        span,
      });
      const site: DependencySite = {
        id: siteId,
        source: source.id,
        kind: raw.kind,
        specifier: raw.specifier,
        resolution_status: raw.status,
        target_ids: concreteTargets.map(({ node }) => node.id),
        profile_id: PROFILE_ID,
        condition: raw.condition,
        precision: raw.precision,
        reason: raw.reason,
        evidence: [primary, supporting],
      };
      const existingSite = nextSites.get(site.id);
      if (existingSite !== undefined && JSON.stringify(existingSite) !== JSON.stringify(site)) throw new Error(`TypeScript dependency delta conflicts with site ${site.id}`);
      nextSites.set(site.id, existingSite ?? site);
      semanticSites.push(site);
      for (const { node: target, condition } of concreteTargets) {
        const edge: GraphEdge = {
          id: stableId("edge", { site_id: siteId, kind: raw.edgeKind, target: target.id }),
          source: source.id,
          target: target.id,
          kind: raw.edgeKind,
          site_id: siteId,
          phase: "semantic",
          environment: "any",
          profile_id: PROFILE_ID,
          condition,
          resolution_status: raw.status,
          precision: raw.precision,
          generated: existingFile(raw.evidence.relativePath).properties.generated === true,
          evidence: [primary, supporting],
        };
        const existingEdge = nextEdges.get(edge.id);
        if (existingEdge !== undefined && JSON.stringify(existingEdge) !== JSON.stringify(edge)) throw new Error(`TypeScript dependency delta conflicts with edge ${edge.id}`);
        nextEdges.set(edge.id, existingEdge ?? edge);
        semanticEdges.push(edge);
      }
      const counts = coverageDeltas.get(raw.evidence.relativePath) ?? { resolved: 0, candidates: 0, external: 0, unresolved: 0 };
      counts[raw.status] += 1;
      coverageDeltas.set(raw.evidence.relativePath, counts);
    }
    let previousCallKey = "";
    const callSites: DependencySite[] = [];
    for (const raw of dependencyDelta.calls) {
      if (previousCallKey !== "" && compareUtf8(previousCallKey, raw.key) >= 0) {
        throw new Error("TypeScript call sites are not in strict canonical order");
      }
      previousCallKey = raw.key;
      if (
        raw.specifier.length === 0
        || raw.specifier.length > 2_048
        || !["function", "method", "constructor", "tagged_template"].includes(raw.callKind)
        || !["direct", "static", "private", "fresh_instance", "super", "external", "dynamic", "open"].includes(raw.dispatch)
        || (raw.moduleSpecifier !== null && (raw.moduleSpecifier.length === 0 || raw.moduleSpecifier.length > 2_048))
      ) throw new Error("TypeScript call site has invalid call metadata");
      if (raw.targets.length === 0 || raw.targetConditions.length !== raw.targets.length) {
        throw new Error("TypeScript call site has no target or unaligned target conditions");
      }
      if (JSON.stringify(raw.condition) !== JSON.stringify(canonicalizeCondition(raw.condition))) {
        throw new Error("TypeScript call site condition is not canonical");
      }
      for (const condition of raw.targetConditions) {
        if (
          JSON.stringify(condition) !== JSON.stringify(canonicalizeCondition(condition))
          || JSON.stringify(raw.condition) !== JSON.stringify(condition)
        ) throw new Error("TypeScript call site and edge conditions disagree");
      }
      const source = resolveCallSource(raw.source);
      if (source.kind !== "symbol") throw new Error("TypeScript call source is not a symbol");
      const sourcePath = callSourcePath(raw.source);
      if (sourcePath !== raw.evidence.relativePath) throw new Error("TypeScript call evidence is not anchored to its caller");
      const evidenceSource = sources.get(raw.evidence.relativePath);
      if (
        evidenceSource === undefined
        || !Number.isSafeInteger(raw.evidence.startOffset)
        || !Number.isSafeInteger(raw.evidence.endOffset)
        || raw.evidence.startOffset < 0
        || raw.evidence.endOffset <= raw.evidence.startOffset
        || raw.evidence.endOffset > evidenceSource.length
      ) throw new Error("TypeScript call evidence has an invalid source span");
      const concreteTargets = raw.targets.map((target, index) => ({
        node: dependencyTarget(target),
        condition: canonicalizeCondition(raw.targetConditions[index]!),
      })).sort((left, right) => compareById(left.node, right.node));
      for (let index = 1; index < concreteTargets.length; index += 1) {
        if (concreteTargets[index - 1]!.node.id === concreteTargets[index]!.node.id) {
          throw new Error("TypeScript call site repeats a target");
        }
      }
      const targetKinds = new Set(concreteTargets.map(({ node }) => node.kind));
      if (
        (raw.status === "resolved" && (
          raw.precision !== "exact"
          || raw.reason !== null
          || raw.algorithm !== null
          || concreteTargets.length !== 1
          || !targetKinds.has("symbol")
          || !["direct", "static", "private", "fresh_instance", "super"].includes(raw.dispatch)
        ))
        || (raw.status === "candidates" && (
          raw.precision !== "overapprox"
          || raw.reason !== null
          || typeof raw.algorithm !== "string"
          || raw.algorithm.length === 0
          || raw.algorithm.length > 2_048
          || targetKinds.size !== 1
          || !targetKinds.has("symbol")
          || !["dynamic", "fresh_instance"].includes(raw.dispatch)
          || (raw.dispatch === "dynamic" && (
            raw.algorithm !== TYPESCRIPT_CLOSED_LOCAL_CALL_FLOW_ALGORITHM
          ))
          || (raw.dispatch === "fresh_instance" && (
            raw.algorithm !== TYPESCRIPT_CLOSED_LOCAL_FRESH_INSTANCE_FLOW_ALGORITHM
            || !["method", "tagged_template"].includes(raw.callKind)
            || !["call_expression", "tagged_template"].includes(raw.evidence.occurrenceKind)
          ))
        ))
        || (raw.status === "external" && (
          raw.algorithm !== null
          || concreteTargets.length !== 1
          || !targetKinds.has("external_system")
          || raw.dispatch !== "external"
          || (raw.precision !== "exact" && raw.precision !== "heuristic")
          || (raw.precision === "exact" ? raw.reason !== null : !raw.reason)
        ))
        || (raw.status === "unresolved" && (
          raw.algorithm !== null
          || concreteTargets.length !== 1
          || !targetKinds.has("unknown_target")
          || raw.precision !== "heuristic"
          || !raw.reason
          || !["dynamic", "open"].includes(raw.dispatch)
        ))
      ) throw new Error("TypeScript call site has an invalid status/precision/target combination");
      const span = sourceSpan(startsFor(raw.evidence.relativePath), raw.evidence.startOffset, raw.evidence.endOffset);
      const evidenceProperties = {
        backend: "typescript-native-compiler",
        compiler_source: "bundled",
        compiler_version: TYPESCRIPT_COMPILER_VERSION,
        analysis_mode: "semantic-import-type-call-graph",
        profile_id: PROFILE_ID,
        project_code_executed: false,
        occurrence_kind: raw.evidence.occurrenceKind,
        target_basis: raw.evidence.targetBasis,
        call_kind: raw.callKind,
        dispatch: raw.dispatch,
        ...(raw.algorithm === null ? {} : { algorithm: raw.algorithm }),
        ...(raw.moduleSpecifier === null ? {} : { module_specifier: raw.moduleSpecifier }),
      } as const;
      const primary: Evidence = {
        kind: "semantic",
        extractor: "typescript-native-typechecker",
        extractor_version: TYPESCRIPT_COMPILER_VERSION,
        path: raw.evidence.relativePath,
        ...span,
        detail: raw.evidence.detail,
        properties: evidenceProperties,
      };
      const supporting: Evidence = {
        kind: "source",
        extractor: "typescript-native-syntax",
        extractor_version: TYPESCRIPT_COMPILER_VERSION,
        path: raw.evidence.relativePath,
        ...span,
        detail: `syntax occurrence for ${raw.evidence.occurrenceKind}`,
        properties: { profile_id: PROFILE_ID, occurrence_kind: raw.evidence.occurrenceKind },
      };
      const siteId = stableId("site", {
        source: source.id,
        kind: "call",
        profile_id: LOGICAL_PROFILE_ID,
        condition: raw.condition,
        path: primary.path,
        span,
      });
      const site: DependencySite = {
        id: siteId,
        source: source.id,
        kind: "call",
        specifier: raw.specifier,
        resolution_status: raw.status,
        target_ids: concreteTargets.map(({ node }) => node.id),
        profile_id: PROFILE_ID,
        condition: raw.condition,
        precision: raw.precision,
        reason: raw.reason,
        evidence: [primary, supporting],
      };
      const existingSite = nextSites.get(site.id);
      if (existingSite !== undefined && JSON.stringify(existingSite) !== JSON.stringify(site)) {
        throw new Error(`TypeScript dependency delta conflicts with call site ${site.id}`);
      }
      nextSites.set(site.id, existingSite ?? site);
      semanticSites.push(site);
      callSites.push(site);
      const edgeKind = raw.status === "candidates" ? "may_call" : "calls";
      for (const { node: target, condition } of concreteTargets) {
        const edge: GraphEdge = {
          id: stableId("edge", { site_id: siteId, kind: edgeKind, target: target.id }),
          source: source.id,
          target: target.id,
          kind: edgeKind,
          site_id: siteId,
          phase: "semantic",
          environment: "any",
          profile_id: PROFILE_ID,
          condition,
          resolution_status: raw.status,
          precision: raw.precision,
          generated: existingFile(raw.evidence.relativePath).properties.generated === true,
          evidence: [primary, supporting],
        };
        const existingEdge = nextEdges.get(edge.id);
        if (existingEdge !== undefined && JSON.stringify(existingEdge) !== JSON.stringify(edge)) {
          throw new Error(`TypeScript dependency delta conflicts with call edge ${edge.id}`);
        }
        nextEdges.set(edge.id, existingEdge ?? edge);
        semanticEdges.push(edge);
      }
      const counts = coverageDeltas.get(raw.evidence.relativePath) ?? { resolved: 0, candidates: 0, external: 0, unresolved: 0 };
      counts[raw.status] += 1;
      coverageDeltas.set(raw.evidence.relativePath, counts);
    }
    const nextFiles = new Map([...this.files].map(([relativePath, coverage]) => [relativePath, { ...coverage }]));
    for (const [relativePath, counts] of coverageDeltas) {
      const coverage = nextFiles.get(relativePath);
      if (!coverage) throw new Error(`semantic coverage missing for ${relativePath}`);
      const total = counts.resolved + counts.candidates + counts.external + counts.unresolved;
      coverage.expected_sites += total;
      coverage.produced_sites += total;
      coverage.resolved += counts.resolved;
      coverage.candidates += counts.candidates;
      coverage.external += counts.external;
      coverage.unresolved += counts.unresolved;
    }
    // Swap all graph maps and coverage counters only after every node/site/edge
    // has passed validation. A late dependency failure therefore preserves the
    // complete pre-existing syntax graph and ledger.
    this.nodes = nextNodes;
    this.sites.clear();
    for (const [id, site] of nextSites) this.sites.set(id, site);
    this.edges = nextEdges;
    this.files.clear();
    for (const [relativePath, coverage] of nextFiles) this.files.set(relativePath, coverage);
    this.#typeScriptNodesByDefinitionKey.clear();
    for (const [key, node] of materialized) this.#typeScriptNodesByDefinitionKey.set(key, node);
    return {
      nodes: nodes.length,
      relations: edges.length + semanticEdges.length,
      sites: semanticSites.length,
      calls: callSites.length,
    };
  }

  typeScriptDefinitionNode(key: string): GraphNode | null {
    return this.#typeScriptNodesByDefinitionKey.get(key) ?? null;
  }

  fileNodeByRelativePath(relativePath: string): GraphNode | null {
    return this.#fileNodesByPath.get(path.resolve(this.#workspace.root, relativePath)) ?? null;
  }

  mergeFrameworkSemanticGraph(delta: FrameworkSemanticDelta): { nodes: number; sites: number; edges: number } {
    const merged = mergeFrameworkSemanticDelta(
      this.nodes,
      this.sites,
      this.edges,
      delta,
      {
        profileId: PROFILE_ID,
        identityProfileId: LOGICAL_PROFILE_ID,
        capability: WEB_FRAMEWORK_SEMANTIC_CAPABILITY,
      },
    );
    const nextFiles = new Map([...this.files].map(([relativePath, coverage]) => [relativePath, { ...coverage }]));
    for (const site of delta.sites) {
      const relativePath = site.evidence[0]?.path;
      const coverage = relativePath ? nextFiles.get(relativePath) : undefined;
      if (!coverage) throw new Error(`framework semantic coverage missing for ${relativePath ?? "<missing>"}`);
      coverage.expected_sites += 1;
      coverage.produced_sites += 1;
      coverage[site.resolution_status] += 1;
    }
    this.nodes = merged.nodes;
    this.sites.clear();
    for (const [id, site] of merged.sites) this.sites.set(id, site);
    this.edges = merged.edges;
    this.files.clear();
    for (const [relativePath, coverage] of nextFiles) this.files.set(relativePath, coverage);
    return { nodes: delta.nodes.length, sites: delta.sites.length, edges: delta.edges.length };
  }

  addDiagnostic(diagnostic: Omit<Diagnostic, "id">): void {
    const id = stableId("diagnostic", {
      repository: this.#workspace.repositoryIdentity,
      code: diagnostic.code,
      message: diagnostic.message,
      path: diagnostic.path,
      profile: diagnostic.profile_id === PROFILE_ID ? LOGICAL_PROFILE_ID : diagnostic.profile_id,
      evidence: (diagnostic.evidence ?? []).map((evidence) => ({
        kind: evidence.kind,
        extractor: evidence.extractor,
        extractor_version: evidence.extractor_version,
        path: evidence.path,
        start_line: evidence.start_line,
        start_column: evidence.start_column,
        end_line: evidence.end_line,
        end_column: evidence.end_column,
      })),
    });
    this.diagnostics.set(id, { id, ...diagnostic });
  }

  fileNode(absoluteFile: string, generated = false): GraphNode {
    const absolute = path.resolve(absoluteFile);
    const existing = this.#fileNodesByPath.get(absolute);
    if (existing) return existing;
    const relative = normalizeRelative(path.relative(this.#workspace.root, absolute));
    const owner = owningPackage(this.#workspace, absolute);
    const extension = path.extname(relative).toLowerCase();
    const id = stableId("file", {
      repository: this.#workspace.repositoryIdentity,
      workspace: owner.relativePath,
      package: owner.locator,
      path: relative,
      profile: BASE_PROFILE_ID,
      language: "web",
    });
    const node: GraphNode = {
      id,
      kind: "file",
      locator: `file://${relative}`,
      display_name: relative,
      properties: {
        path: relative,
        extension,
        language: extension === ".astro" ? "astro" : [".ts", ".tsx", ".mts", ".cts"].includes(extension) ? "typescript" : [".js", ".jsx", ".mjs", ".cjs"].includes(extension) ? "javascript" : "data",
        profile_id: PROFILE_ID,
        package_id: owner.id,
        package_locator: owner.locator,
        generated,
        ...(this.#entryFiles.has(absolute) ? { entry_point: true } : {}),
      },
    };
    this.#fileNodesByPath.set(absolute, node);
    return this.addNode(node);
  }

  unknownNode(): GraphNode {
    return this.addNode({
      id: stableId("unknown", {
        repository: this.#workspace.repositoryIdentity,
        profile: LOGICAL_PROFILE_ID,
        language: "web",
        identity: "unresolved_dependency_target",
      }),
      kind: "unknown_target",
      locator: "unknown://web/unresolved-dependency",
      display_name: "Unresolved web dependency",
      properties: { language: "web", profile_id: PROFILE_ID },
    });
  }

  targetNode(target: ResolvedTarget): GraphNode {
    if (target.kind === "file") return this.fileNode(target.absolutePath);
    if (target.kind === "workspace_package") return this.nodes.get(target.package.id) ?? this.addPackageNode(target.package);
    const id = stableId("package", {
      manager: target.locator.split(":", 1)[0] ?? this.#workspace.manager,
      locator: target.locator,
      profile: LOGICAL_PROFILE_ID,
      language: "web",
    });
    return this.addNode({
      id,
      kind: "external_system",
      locator: `package://${target.locator}`,
      display_name: target.name,
      properties: {
        name: target.name,
        version: target.version,
        package_manager: target.locator.split(":", 1)[0] ?? this.#workspace.manager,
        locator: target.locator,
        workspace: false,
        external: true,
      },
    });
  }

  addPackageNode(record: PackageRecord): GraphNode {
    return this.addNode({
      id: record.id,
      kind: "package_instance",
      locator: `package://${record.locator}`,
      display_name: record.name,
      properties: packageProperties(record, record.manager),
    });
  }

  routeNodeId(entry: RouteEntry, owner: PackageRecord): string {
    return stableId("route", {
      repository: this.#workspace.repositoryIdentity,
      workspace: owner.relativePath,
      package: owner.locator,
      framework: entry.framework,
      router_instance: owner.id,
      pattern: entry.pattern,
      ...(entry.routeId === undefined ? {} : { route_id: entry.routeId }),
      environment: preferredWebEnvironment("server"),
      profile: LOGICAL_PROFILE_ID,
    });
  }

  /**
   * `sourcePath` is the repository-relative file core health reads as the
   * route's location (hotspot location and Git churn). Several entries can
   * share one route node, so the caller passes the same preferred file for all
   * of them; see `compareRouteSource`.
   */
  routeNode(entry: RouteEntry, owner: PackageRecord, sourcePath: string): GraphNode {
    const environment = preferredWebEnvironment("server");
    const id = this.routeNodeId(entry, owner);
    return this.addNode({
      id,
      kind: "route",
      locator: `route://${entry.framework}/${owner.name}${entry.routeId ?? entry.pattern}`,
      display_name: `${entry.framework}:${entry.pattern}`,
      properties: {
        framework: entry.framework,
        pattern: entry.pattern,
        ...(entry.routeId === undefined ? {} : { route_id: entry.routeId }),
        router_instance: owner.id,
        package_id: owner.id,
        environment,
        source_path: sourcePath,
      },
    });
  }

  structureEdge(source: GraphNode, target: GraphNode, kind: string, evidence: Evidence, generated = false): void {
    const id = stableId("edge", {
      repository: this.#workspace.repositoryIdentity,
      source: source.id,
      target: target.id,
      kind,
      profile: LOGICAL_PROFILE_ID,
      site: null,
    });
    this.addEdge({
      id,
      source: source.id,
      target: target.id,
      kind,
      site_id: null,
      phase: "source",
      environment: WEB_UNIVERSAL_ENVIRONMENT,
      profile_id: PROFILE_ID,
      condition: WEB_CONDITION,
      resolution_status: "resolved",
      precision: "exact",
      generated,
      evidence: [evidence],
    });
  }

  /**
   * Records in the evidence where the reference leads without an edge: the
   * packages, whose nodes this adds to the graph, the paths that no file has,
   * and the files that were found, whose packages core finds. Core then reports
   * the architecture rules that it could not evaluate for the reference. Paths
   * beyond the limit are left out, and `complete` is then false.
   */
  withUnlocatedTargets(evidence: Evidence, { unlocated }: Resolution): Evidence {
    if (unlocated === undefined || nothingUnlocated(unlocated)) return evidence;
    let remainingBytes = MAX_RECORDED_PATHS_BYTES;
    // The first path that does not fit ends the lists after it.
    const takeBytesOf = (recordedPath: string): boolean => {
      remainingBytes -= Buffer.byteLength(recordedPath);
      return remainingBytes >= 0;
    };
    const files = unlocated.files.filter(takeBytesOf);
    const packages = unlocated.packages.map((entry) => ({
      package_id: this.targetNode({ kind: "workspace_package", package: entry.package }).id,
      missing_paths: entry.missingPaths.filter(takeBytesOf),
    }));
    const property: UnlocatedTargetsProperty = { packages, files, complete: unlocated.complete && remainingBytes >= 0 };
    return { ...evidence, properties: { ...evidence.properties, unlocated_targets: property } };
  }

  dependency(
    source: GraphNode,
    raw: Pick<RawDependency, "kind" | "edgeKind" | "specifier" | "evidence" | "environment">,
    resolution: Resolution,
    generated = false,
  ): void {
    const condition = resolution.condition ?? WEB_CONDITION;
    const targets = resolution.targets.map((target, index) => ({
      node: this.targetNode(target),
      condition: resolution.targetConditions?.[index] ?? condition,
      evidence: withNodeCliFlag(raw.evidence, target),
    }));
    if (resolution.status === "unresolved") targets.push({ node: this.unknownNode(), condition, evidence: raw.evidence });
    targets.sort((left, right) => compareById(left.node, right.node));
    const siteId = stableId("site", {
      repository: this.#workspace.repositoryIdentity,
      source: source.id,
      kind: raw.kind,
      specifier: raw.specifier,
      profile: LOGICAL_PROFILE_ID,
      path: raw.evidence.path,
      start_line: raw.evidence.start_line,
      start_column: raw.evidence.start_column,
    });
    this.addSite({
      id: siteId,
      source: source.id,
      kind: raw.kind,
      specifier: raw.specifier,
      resolution_status: resolution.status,
      target_ids: targets.map((target) => target.node.id),
      profile_id: PROFILE_ID,
      condition,
      precision: resolution.precision,
      reason: resolution.reason,
      evidence: [this.withUnlocatedTargets(raw.evidence, resolution)],
    });
    for (const target of targets) {
      const edgeId = stableId("edge", {
        repository: this.#workspace.repositoryIdentity,
        source: source.id,
        target: target.node.id,
        kind: raw.edgeKind,
        profile: LOGICAL_PROFILE_ID,
        site: siteId,
      });
      this.addEdge({
        id: edgeId,
        source: source.id,
        target: target.node.id,
        kind: raw.edgeKind,
        site_id: siteId,
        phase: "source",
        environment: raw.environment ?? defaultDependencyEnvironment(raw),
        profile_id: PROFILE_ID,
        condition: target.condition,
        resolution_status: resolution.status,
        precision: resolution.precision,
        generated,
        evidence: [target.evidence],
      });
    }
  }

  ensureCoverage(fileNode: GraphNode, pathValue: string): FileCoverage {
    let coverage = this.files.get(pathValue);
    if (!coverage) {
      coverage = {
        file_id: fileNode.id,
        path: pathValue,
        expected_sites: 0,
        produced_sites: 0,
        skipped_sites: 0,
        resolved: 0,
        candidates: 0,
        external: 0,
        unresolved: 0,
        unsupported_syntax: 0,
      };
      this.files.set(pathValue, coverage);
    }
    return coverage;
  }

  countSite(pathValue: string, status: Resolution["status"]): void {
    const coverage = this.files.get(pathValue);
    if (!coverage) throw new Error(`coverage missing for ${pathValue}`);
    coverage.expected_sites += 1;
    coverage.produced_sites += 1;
    coverage[status] += 1;
  }
}

function sourceEvidence(pathValue: string, extractor: string, detail?: string): Evidence {
  return {
    kind: "source",
    extractor,
    extractor_version: ADAPTER_VERSION,
    path: pathValue,
    start_line: 1,
    start_column: 1,
    end_line: 1,
    end_column: 1,
    ...(detail ? { detail } : {}),
  };
}

function syntaxEvidence(source: string, pathValue: string, startOffset: number, endOffset: number): Evidence {
  const span = sourceSpanFromText(source, startOffset, endOffset);
  return {
    kind: "source",
    extractor: "typescript-native-syntax",
    extractor_version: "7.0.2",
    path: pathValue,
    ...span,
  };
}

function semanticEvidence(source: string, pathValue: string, startOffset: number, endOffset: number): Evidence {
  const syntax = syntaxEvidence(source, pathValue, startOffset, endOffset);
  return {
    ...syntax,
    kind: "semantic",
    extractor: "typescript-native-typechecker",
  };
}

export function buildTypeScriptDependencyValidationSources(
  sources: ReadonlyMap<string, string>,
  analysis: TypeScriptProjectAnalysis,
): TypeScriptDependencyValidationSource[] {
  return [...sources]
    .sort(([left], [right]) => compareUtf8(left, right))
    .map(([relativePath, text]) => {
      const diagnostics = analysis.get(relativePath);
      const importTypeModuleSpans = analysis.importTypeModuleSpans.get(relativePath);
      const moduleCallSpans = analysis.moduleCallSpans.get(relativePath);
      const nonLiteralModuleSpans = analysis.nonLiteralModuleSpans.get(relativePath);
      const typeUseSpans = analysis.typeUseSpans.get(relativePath);
      const callSpans = analysis.callSpans.get(relativePath);
      if (
        diagnostics === undefined
        || importTypeModuleSpans === undefined
        || moduleCallSpans === undefined
        || nonLiteralModuleSpans === undefined
        || typeUseSpans === undefined
        || callSpans === undefined
      ) {
        throw new Error(`TypeScript dependency validation context is missing for ${relativePath}`);
      }
      return {
        relativePath,
        text,
        syntacticallyValid: diagnostics.length === 0,
        importTypeModuleSpans: importTypeModuleSpans.map((spanValue) => ({ ...spanValue })),
        moduleCallSpans: moduleCallSpans.map((spanValue) => ({ ...spanValue })),
        nonLiteralModuleSpans: nonLiteralModuleSpans.map((spanValue) => ({
          ...spanValue,
          bindingScope: spanValue.bindingScope === null ? null : { ...spanValue.bindingScope },
          resolutionModeProof: spanValue.resolutionModeProof === null ? null : { ...spanValue.resolutionModeProof },
        })),
        typeUseSpans: typeUseSpans.map((spanValue) => ({ ...spanValue })),
        callSpans: callSpans.map((spanValue) => ({ ...spanValue })),
      };
    });
}

/**
 * A semantic site cannot have files and packages as its candidates. When projects
 * disagree, the files stay, and the site stays open for the packages.
 */
function withoutPackagesBesideFiles(resolution: Resolution): Resolution {
  const kept = [...resolution.targets.keys()].filter((index) => resolution.targets[index]!.kind === "file");
  const { targetConditions } = resolution;
  if (!resolution.mayHaveOtherTargets || targetConditions === undefined || kept.length === 0) return resolution;
  return {
    ...resolution,
    targets: kept.map((index) => resolution.targets[index]!),
    targetConditions: kept.map((index) => targetConditions[index]!),
  };
}

/** Whether the target is one that the compiler proved, such as a method of the standard library. */
function isProvenExternal(target: TypeScriptRawDependencyTarget): boolean {
  return target.kind === "external" && canonicalExternalLocator(target.locator);
}

/** Whether the call has an external target only because of the specifier of an import. */
function isCallToAssumedPackage({ status, targets }: TypeScriptRawCallSite): boolean {
  return status === "external" && !targets.some(isProvenExternal);
}

/** Whether an import that is not certain is known to lead to no package. */
function namesNoPackage({ moduleSpecifier, reason }: TypeScriptRawDependencySite): boolean {
  if (moduleSpecifier === null) return false;
  return !canNamePackage(packageNameOf(moduleSpecifier)) || (reason ?? "").split(",").includes(BASE_URL_REASON);
}

/** Whether the import leads to no definition that is certain, and to no package. */
function isUncertainWithoutPackage({ status, targets }: TypeScriptRawDependencySite): boolean {
  return status === "unresolved" || (status === "candidates" && targets.every(({ kind }) => kind !== "external"));
}

/** Whether the import leads to files such as JSON, which no name of a package can change. */
function leadsToFilesWithoutDefinitions({ targets }: TypeScriptRawDependencySite): boolean {
  return targets.every((target) => target.kind === "file" && isWithoutDefinitions(target.relativePath));
}

/** Identifies what a specifier means in one file. */
function importKey(relativePath: string, moduleSpecifier: string | null): string {
  return JSON.stringify([relativePath, moduleSpecifier]);
}

/** When no import of a specifier is certain and none can lead to a package, a call through its binding leads to no package either. */
function withoutCallsToImpossiblePackages(
  calls: readonly TypeScriptRawCallSite[],
  sites: readonly TypeScriptRawDependencySite[],
): TypeScriptRawCallSite[] {
  const imports = Map.groupBy(sites, (site) => importKey(site.evidence.relativePath, site.moduleSpecifier));
  // Only the modules that no import settles, with the reason of the first one.
  const uncertain = new Map([...imports]
    .filter(([, ofModule]) => ofModule.every((site) => leadsToFilesWithoutDefinitions(site) || (isUncertainWithoutPackage(site) && namesNoPackage(site))))
    .map(([key, ofModule]) => [key, ofModule[0]!.reason ?? "module_export_not_proven"]));
  return calls.map((call) => {
    const reason = isCallToAssumedPackage(call) ? uncertain.get(importKey(call.evidence.relativePath, call.moduleSpecifier)) : undefined;
    if (reason === undefined) return call;
    return unresolvedCall(call, reason);
  });
}

function unresolvedCall(call: TypeScriptRawCallSite, reason: string | null): TypeScriptRawCallSite {
  return {
    ...call,
    dispatch: "dynamic",
    status: "unresolved",
    precision: "heuristic",
    reason,
    targets: [{ kind: "unknown" }],
    targetConditions: [call.condition],
    evidence: { ...call.evidence, targetBasis: "unresolved" },
  };
}

/** What gives a type to a file that is not a source. */
interface TypedModules {
  root: string;
  jsonModules: ReadonlyMap<string, string>;
  ambientSpecifiers: ReadonlySet<string>;
}

/** Drops the JSON files that the compiler did not get, such as one that is too large. */
function withoutUntypedJson(resolution: Resolution, { root, jsonModules }: TypedModules): Resolution {
  const files = resolution.targets.filter(isJsonFile).map(({ absolutePath }) => normalizeRelative(path.relative(root, absolutePath)));
  return files.every((file) => jsonModules.has(file)) ? resolution : UNTYPED_ASSET;
}

/** The resolution of an import for its types, with the files that the compiler got a type for in another way than from a source. */
async function resolveTypedModule(
  resolver: ModuleResolver,
  request: ResolutionRequest,
  source: string,
  owner: PackageRecord,
  typedModules: TypedModules,
): Promise<Resolution> {
  const resolution = withoutUntypedJson(await resolver.resolve(request, source, owner), typedModules);
  if (resolution.targets.length > 0 || !typedModules.ambientSpecifiers.has(request.specifier)) return resolution;
  return await resolveDeclaredAsset(resolver, request, source, owner, resolution);
}

/** Where an import that matches `declare module "*.txt"` leads. The declaration for `./a.ts?raw` does not describe the exports of `a.ts`. */
async function resolveDeclaredAsset(
  resolver: ModuleResolver,
  request: ResolutionRequest,
  source: string,
  owner: PackageRecord,
  fallback: Resolution,
): Promise<Resolution> {
  const resolution = await resolver.resolve({ ...request, typeOnly: false, useTypesCondition: false }, source, owner);
  const isAsset = resolution.targets.every((target) => target.kind === "file" && isWithoutDefinitions(target.absolutePath));
  return isAsset && resolution.targets.length > 0 ? resolution : fallback;
}

/** Only the types of an import can lead to a file, so the syntax stage may not have added it. */
function addFileTargets(graph: GraphBuilder, root: string, { sites }: TypeScriptRawDependencyDelta): void {
  for (const target of sites.flatMap(({ targets }) => targets)) {
    if (target.kind === "file") graph.fileNode(path.resolve(root, ...target.relativePath.split("/")));
  }
}

async function refineTypeScriptDependencyDelta(
  delta: TypeScriptRawDependencyDelta,
  definitions: TypeScriptRawDefinitionDelta,
  resolver: ModuleResolver,
  workspace: Workspace,
  root: string,
  sources: ReadonlyMap<string, string>,
  validationSources: readonly TypeScriptDependencyValidationSource[],
  repositoryModulePaths: ReadonlySet<string>,
  jsonModules: ReadonlyMap<string, string>,
  preScannedTokensByPath?: ReadonlyMap<string, readonly TypeScriptSyntaxToken[]>,
): Promise<TypeScriptRawDependencyDelta> {
  const typedModules = { root, jsonModules, ambientSpecifiers: delta.ambientSpecifiers ?? new Set<string>() };
  const definitionByKey = new Map(definitions.definitions.map((definition) => [definition.key, definition]));
  const moduleExportProofs = new Map(delta.moduleExports.map((proof) => [
    JSON.stringify([proof.relativePath, proof.exportPath]),
    proof.definitionKeys,
  ]));
  const refined: TypeScriptRawDependencySite[] = [];
  // The compiler may have read another file for these imports.
  const suffixedImports = new Set<string>();
  for (const site of delta.sites) {
    const source = sources.get(site.evidence.relativePath);
    if (source === undefined || !site.evidence.occurrenceKind) {
      refined.push(site);
      continue;
    }
    const moduleSpecifier = site.moduleSpecifier ?? site.specifier;
    const imported = site.importedName;
    const importEqualsOrigin = site.bindingKind === "import_equals"
      && (
        site.evidence.occurrenceKind === "import_equals"
        || site.bindingOrigin !== null
      );
    // Public resolutionMode records only an explicit resolution-mode
    // attribute. Import-equals still requires the CommonJS resolver phase,
    // so retain that implicit syntax fact only inside refinement.
    const effectiveResolutionMode = importEqualsOrigin ? "require" : site.resolutionMode;
    if (
      site.reason === "syntax_invalid"
      || site.reason === "invalid_resolution_mode"
      || site.reason === "duplicate_resolution_mode"
      || site.reason === "invalid_resolution_mode_syntax"
      || site.reason === "resolution_mode_attribute_required"
      || site.reason === "resolution_mode_requires_single_attribute"
      || site.reason === "resolution_mode_requires_type_only"
      || site.reason === "ambiguous_binding_provenance"
      || site.reason === "missing_module_specifier"
    ) {
      refined.push(site);
      continue;
    }
    if (site.kind === "type_use" && site.moduleSpecifier === null) {
      refined.push(site);
      continue;
    }
    if (moduleSpecifier.length === 0 || site.reason === "computed_module_specifier" || site.reason === "non_literal_module_specifier") {
      refined.push(site);
      continue;
    }
    const absoluteSource = path.join(root, ...site.evidence.relativePath.split("/"));
    const owner = owningPackage(workspace, absoluteSource);
    const request = {
      kind: site.evidence.occurrenceKind,
      edgeKind: site.kind === "web_reexport" ? "reexports" : "imports",
      specifier: moduleSpecifier,
      literal: true,
      typeOnly: site.typeOnly,
      // TypeScript's semantic module resolver always enables `types` unless
      // noDtsResolution is set; occurrence type-only-ness remains separate.
      useTypesCondition: true,
      ...(effectiveResolutionMode === null ? {} : { resolutionMode: effectiveResolutionMode }),
      evidence: syntaxEvidence(source, site.evidence.relativePath, site.evidence.startOffset, site.evidence.endOffset),
    } as const;
    const resolution = withoutPackagesBesideFiles(await resolveTypedModule(resolver, request, absoluteSource, owner, typedModules));
    if (resolution.needsModuleSuffix) suffixedImports.add(importKey(site.evidence.relativePath, site.moduleSpecifier));
    if (resolution.targetConditions !== undefined && resolution.targetConditions.length !== resolution.targets.length) {
      throw new Error("TypeScript module resolution target conditions do not align with targets");
    }
    const resolutionTargetConditions = resolution.targets.map((_, index) => canonicalizeCondition(
      resolution.targetConditions?.[index] ?? resolution.condition ?? site.condition,
    ));
    const resolutionCondition = resolutionTargetConditions.length === 0
      ? canonicalizeCondition(resolution.condition ?? site.condition)
      : aggregateConditions(resolutionTargetConditions);
    const unresolvedCondition = canonicalizeCondition(site.condition);
    const unresolvedSite = (reason: string): TypeScriptRawDependencySite => ({
      ...site,
      status: "unresolved",
      precision: "heuristic",
      reason,
      condition: unresolvedCondition,
      targets: [{ kind: "unknown" }],
      targetConditions: [unresolvedCondition],
      evidence: { ...site.evidence, targetBasis: "unresolved" },
    });
    if (resolution.status === "unresolved") {
      refined.push(unresolvedSite(resolution.reason ?? site.reason ?? "module_target_unresolved"));
      continue;
    }
    if (resolution.precision === "heuristic" && resolution.status !== "external") {
      // A concrete repository target for only part of the active profile is
      // not a complete candidate set. The semantic contract has no mixed
      // concrete+unknown target shape, so fail the whole occurrence closed
      // instead of re-promoting the surviving branch to resolved/exact.
      refined.push(unresolvedSite(resolution.reason ?? "repository_resolution_incomplete"));
      continue;
    }
    const fileTargetConditions = new Map<string, Condition[]>();
    const externalTargetMap = new Map<string, {
      target: Extract<TypeScriptRawDependencyTarget, { kind: "external" }>;
      conditions: Condition[];
    }>();
    let targetLimitExceeded = false;
    for (const [index, target] of resolution.targets.entries()) {
      const targetCondition = resolutionTargetConditions[index]!;
      if (target.kind === "file") {
        const relativePath = normalizeRelative(path.relative(root, target.absolutePath));
        if (!fileTargetConditions.has(relativePath) && fileTargetConditions.size >= MAX_TYPESCRIPT_REFINEMENT_TARGETS_PER_SITE) {
          targetLimitExceeded = true;
          break;
        }
        appendTargetCondition(fileTargetConditions, relativePath, targetCondition);
      } else if (target.kind === "external_package") {
        const locator = target.version === "builtin" ? target.locator : `package:${target.locator}`;
        if (!externalTargetMap.has(locator) && externalTargetMap.size >= MAX_TYPESCRIPT_REFINEMENT_TARGETS_PER_SITE) {
          targetLimitExceeded = true;
          break;
        }
        const existing = externalTargetMap.get(locator);
        if (existing === undefined) {
          externalTargetMap.set(locator, {
            target: { kind: "external", locator, displayName: target.locator },
            conditions: [targetCondition],
          });
        } else {
          existing.conditions.push(targetCondition);
        }
      }
    }
    if (targetLimitExceeded) {
      refined.push(unresolvedSite("typescript_refinement_target_limit_exceeded"));
      continue;
    }
    const fileTargets = [...fileTargetConditions.keys()].sort(compareUtf8);
    const externalTargets = [...externalTargetMap.values()]
      .sort((left, right) => compareUtf8(left.target.locator, right.target.locator));
    let conditionedTargets: Array<{ target: TypeScriptRawDependencyTarget; condition: Condition }>;
    let emptyTargetReason = "repository_binding_not_canonical";
    // The definitions of the graph come from sources, so JSON and the like have none.
    const moduleLevel = (fileTargets.length > 0 && fileTargets.every(isWithoutDefinitions)) || site.kind !== "type_use" && (
      imported === null
      || ["namespace_import", "side_effect_import", "empty_import", "import_equals", "namespace_reexport", "empty_reexport", "export_star", "require_call", "dynamic_import", "import_type"]
        .includes(site.evidence.occurrenceKind)
    );
    if (moduleLevel) {
      conditionedTargets = [
        ...fileTargets.map((relativePath) => ({
          target: { kind: "file" as const, relativePath },
          condition: aggregateConditions(fileTargetConditions.get(relativePath)!),
        })),
        ...externalTargets.map(({ target, conditions }) => ({
          target,
          condition: aggregateConditions(conditions),
        })),
      ];
    } else {
      const compilerGraphKind = site.targets
        .filter((target): target is Extract<TypeScriptRawDependencyTarget, { kind: "definition" }> => target.kind === "definition")
        .map((target) => definitionByKey.get(target.key)?.graphKind)
        .find((value): value is "symbol" | "type" => value !== undefined);
      const compilerDefinitions = [...new Map(site.targets
        .filter((target): target is Extract<TypeScriptRawDependencyTarget, { kind: "definition" }> => target.kind === "definition")
        .map((target) => [target.key, target])).values()];
      const canonicalImportEqualsRoot = site.exportPath?.length === 0
        && imported === "="
        && site.bindingKind === "import_equals"
        && site.bindingOrigin !== null
        && effectiveResolutionMode === "require"
        && (site.kind === "type_use" || site.evidence.occurrenceKind === "named_reexport");
      if (externalTargets.length > 0) {
        if (fileTargets.length > 0 || externalTargets.length > 1) {
          conditionedTargets = [];
          emptyTargetReason = "mixed_or_multiple_external_targets";
        } else {
          conditionedTargets = externalTargets.map(({ target, conditions }) => ({
            target,
            condition: aggregateConditions(conditions),
          }));
        }
      } else if (fileTargets.length > 0 && canonicalImportEqualsRoot) {
        const conditionsByDefinition = new Map<string, Condition[]>();
        let completeProof = true;
        const preferredGraphKind = site.evidence.occurrenceKind === "type_query" ? "symbol" : site.kind === "type_use" || site.typeOnly ? "type" : "symbol";
        for (const relativePath of fileTargets) {
          const allKeys = moduleExportProofs.get(JSON.stringify([relativePath, []])) ?? [];
          const preferredKeys = allKeys.filter((key) => definitionByKey.get(key)?.graphKind === preferredGraphKind);
          const keys = preferredKeys.length > 0
            ? preferredKeys
            : site.kind === "type_use" ? [] : allKeys;
          if (keys.length === 0) completeProof = false;
          for (const key of keys) {
            for (const condition of fileTargetConditions.get(relativePath) ?? []) {
              appendTargetCondition(conditionsByDefinition, key, condition);
            }
          }
        }
        conditionedTargets = completeProof
          ? [...conditionsByDefinition].sort(([left], [right]) => compareUtf8(left, right)).map(([key, conditions]) => ({
            target: { kind: "definition" as const, key },
            condition: aggregateConditions(conditions),
          }))
          : [];
        if (!completeProof) emptyTargetReason = "import_equals_target_not_correlated";
      } else if (fileTargets.length > 0 && site.exportPath !== null && site.exportPath.length > 0) {
        const provenByFile: string[][] = [];
        const conditionsByDefinition = new Map<string, Condition[]>();
        let completeProof = true;
        const preferredGraphKind = compilerGraphKind ?? (site.evidence.occurrenceKind === "type_query" ? "symbol" : site.kind === "type_use" || site.typeOnly ? "type" : "symbol");
        for (const relativePath of fileTargets) {
          const allKeys = moduleExportProofs.get(JSON.stringify([relativePath, site.exportPath])) ?? [];
          const preferredKeys = allKeys.filter((key) => definitionByKey.get(key)?.graphKind === preferredGraphKind);
          const keys = preferredKeys.length > 0
            ? preferredKeys
            : site.kind === "type_use" ? [] : allKeys;
          if (keys.length === 0) completeProof = false;
          provenByFile.push(keys);
          for (const key of keys) {
            for (const condition of fileTargetConditions.get(relativePath) ?? []) {
              appendTargetCondition(conditionsByDefinition, key, condition);
            }
          }
        }
        const provenKeys = [...new Set(provenByFile.flat())].sort(compareUtf8);
        if (completeProof) {
          conditionedTargets = provenKeys.map((key) => ({
            target: { kind: "definition" as const, key },
            condition: aggregateConditions(conditionsByDefinition.get(key)!),
          }));
        } else {
          conditionedTargets = [];
          emptyTargetReason = "module_export_not_proven";
        }
      } else {
        conditionedTargets = [];
        emptyTargetReason = site.exportPath === null || site.exportPath.length === 0
          ? "repository_binding_not_canonical"
          : "module_export_not_proven";
      }
    }
    conditionedTargets.sort((left, right) => compareUtf8(
      rawDependencyTargetKey(left.target),
      rawDependencyTargetKey(right.target),
    ));
    const targets = conditionedTargets.map(({ target }) => target);
    const targetConditions = conditionedTargets.map(({ condition }) => canonicalizeCondition(condition));
    const hasRepository = targets.some((target) => target.kind === "definition" || target.kind === "file");
    const hasExternal = targets.some((target) => target.kind === "external");
    if (targets.length === 0 || (hasRepository && hasExternal) || (hasExternal && targets.length !== 1)) {
      refined.push(unresolvedSite(targets.length === 0 ? emptyTargetReason : "mixed_or_multiple_external_targets"));
      continue;
    }
    const condition = aggregateConditions(targetConditions);
    const isCandidate = targets.length > 1 || resolution.mayHaveOtherTargets === true;
    const status = hasExternal ? "external" : isCandidate ? "candidates" : "resolved";
    const precision = hasExternal
      ? resolution.precision === "exact" ? "exact" : "heuristic"
      : isCandidate ? "overapprox" : "exact";
    refined.push({
      ...site,
      status,
      precision,
      reason: status === "resolved" || (status === "external" && precision === "exact")
        ? null
        : resolution.reason ?? site.reason,
      condition,
      targets,
      targetConditions,
      evidence: {
        ...site.evidence,
        targetBasis: hasExternal ? "external_boundary" : targets[0]?.kind === "definition" ? "canonical_definition" : "repository_module",
      },
    });
  }
  const calls = withoutCallsToImpossiblePackages(delta.calls, refined).map((call) => (
    suffixedImports.has(importKey(call.evidence.relativePath, call.moduleSpecifier)) && !call.targets.some(isProvenExternal)
      ? unresolvedCall(call, "tsconfig_module_suffix_not_followed")
      : call
  ));
  const result = { ...delta, sites: refined, calls };
  validateTypeScriptRawDependencyDelta(
    result,
    definitions,
    validationSources,
    repositoryModulePaths,
    preScannedTokensByPath,
  );
  return result;
}

function lineEvidence(source: string | null, pathValue: string, token: string, extractor: string, detail?: string, section?: string): Evidence {
  if (source === null) return sourceEvidence(pathValue, extractor, detail);
  const sectionIndex = section === undefined ? 0 : Math.max(0, source.indexOf(`"${section}"`));
  const index = source.indexOf(`"${token}"`, sectionIndex);
  const { line, column } = index < 0 ? { line: 1, column: 1 } : sourcePosition(source, index);
  return {
    kind: "source",
    extractor,
    extractor_version: ADAPTER_VERSION,
    path: pathValue,
    start_line: line,
    start_column: column,
    end_line: line,
    end_column: column + token.length + 2,
    ...(detail ? { detail } : {}),
  };
}

function packageDependencyResolution(workspace: Workspace, owner: PackageRecord, name: string, range: string): Resolution {
  const selection = selectPackageInstallCandidates(workspace, owner, name, range);
  const targets: ResolvedTarget[] = [
    ...selection.workspacePackages.map((record) => ({ kind: "workspace_package" as const, package: record })),
    ...selection.externalInstances.map((instance) => ({
      kind: "external_package" as const,
      name: instance.name ?? name,
      version: instance.version,
      locator: instance.locator,
    })),
  ];
  if (targets.length === 0) {
    return { status: "unresolved", precision: "heuristic", targets: [], reason: selection.reason ?? "package_target_not_found" };
  }
  const hasWorkspace = selection.workspacePackages.length > 0;
  const hasExternal = selection.externalInstances.length > 0;
  return {
    status: targets.length > 1 || (hasWorkspace && hasExternal) ? "candidates" : hasWorkspace ? "resolved" : "external",
    precision: selection.precision,
    targets,
    reason: selection.reason,
  };
}

function packageDependencySiteKind(section: DependencySection): string {
  if (section === "peerDependencies") return "package_peer_dependency";
  if (section === "optionalDependencies") return "package_optional_dependency";
  return "package_dependency";
}

function coverageForPath(graph: GraphBuilder, root: string, pathValue: string): FileCoverage | null {
  const absolute = path.resolve(root, pathValue);
  const relative = path.relative(root, absolute);
  if (relative.startsWith("..") || path.isAbsolute(relative)) return null;
  const node = graph.fileNode(absolute);
  return graph.ensureCoverage(node, pathValue);
}

function recordSkippedInterpretation(graph: GraphBuilder, root: string, pathValue: string): void {
  const coverage = coverageForPath(graph, root, pathValue);
  if (coverage === null) return;
  coverage.expected_sites += 1;
  coverage.skipped_sites += 1;
  coverage.unsupported_syntax += 1;
}

function metadataFiles(allFiles: string[], root: string): string[] {
  return allFiles
    .filter((file) => {
      const name = path.basename(file);
      return name === "package.json"
        || /^(?:pnpm-workspace\.(?:yaml|yml)|pnpm-lock\.yaml|yarn\.lock|bun\.lock|bun\.lockb|package-lock\.json|npm-shrinkwrap\.json|\.pnp\.data\.json|\.pnp\.cjs)$/u.test(name)
        || isTypeScriptConfigPath(name)
        || isMetadataConfig(name);
    })
    .map((file) => normalizeRelative(path.relative(root, file)))
    .sort();
}

function configFiles(allFiles: string[], root: string): string[] {
  return allFiles
    .filter((file) => isConfigOf(file, ["next", "astro", "vite", "tanstack", "webpack", "rollup"]) || path.basename(file) === ".pnp.cjs")
    .map((file) => normalizeRelative(path.relative(root, file)))
    .sort();
}

function modelNodePath(node: GraphNode): string | null {
  const sourcePath = node.properties.source_path;
  if (typeof sourcePath === "string") return sourcePath;
  const filePath = node.properties.path;
  if (typeof filePath === "string") return filePath;
  return null;
}

function coverageStatistics(
  files: readonly FileCoverage[],
  sites: readonly DependencySite[],
): {
  counts: { resolved: number; candidates: number; external: number; unresolved: number };
  unsupportedSyntax: number;
  skipped: number;
} {
  const counts = { resolved: 0, candidates: 0, external: 0, unresolved: 0 };
  for (const site of sites) counts[site.resolution_status] += 1;
  return {
    counts,
    unsupportedSyntax: files.reduce((sum, file) => sum + file.unsupported_syntax, 0),
    skipped: files.reduce((sum, file) => sum + file.skipped_sites, 0),
  };
}

function baseCoverage(
  files: readonly FileCoverage[],
  sites: readonly DependencySite[],
  statistics: ReturnType<typeof coverageStatistics>,
  projectCodeExecuted: boolean,
) {
  return {
    profiles: 1,
    files_discovered: files.length,
    files_analyzed: files.filter((file) => file.skipped_sites === 0).length,
    files_skipped: files.filter((file) => file.skipped_sites > 0).length,
    dependency_sites: sites.length,
    ...statistics.counts,
    unsupported_syntax: statistics.unsupportedSyntax,
    project_code_executed: projectCodeExecuted,
  };
}

/**
 * Project a complete repository scan onto one unit/chunk. Compiler context is
 * deliberately collected before this projection, so semantic targets from a
 * sibling source remain available while ownership and coverage stay bounded
 * to the requested batch.
 */
function hasFileHashes(node: GraphNode): boolean {
  return typeof node.properties.content_hash === "string" && typeof node.properties.analysis_hash === "string";
}

/** Whether the node is a file that the graph takes no definitions from, such as JSON. */
function isFileWithoutDefinitions(node: GraphNode): boolean {
  return node.kind === "file" && isWithoutDefinitions(String(node.properties.path));
}

function isUnhashedFileNode(node: GraphNode): boolean {
  return node.kind === "file" && !hasFileHashes(node);
}

function resolveAnalysisHash(
  source: string,
  sourcePath: string,
  analysisHashByPath?: ReadonlyMap<string, string>,
): string {
  const cached = analysisHashByPath?.get(sourcePath);
  return cached === undefined ? analysisContentHash(source, sourcePath) : cached;
}

function hydrateFileNodeWitness(
  node: GraphNode,
  sources: ReadonlyMap<string, string>,
  analysisHashByPath?: ReadonlyMap<string, string>,
): void {
  if (!isUnhashedFileNode(node)) return;
  const sourcePath = node.properties.path as string;
  const source = sources.get(sourcePath);
  if (source === undefined) return;
  // Imported context files and their owning batch must attest the same
  // bytes. Hashing an existing context source adds no AST or file coverage.
  node.properties.content_hash = contentHash(source);
  node.properties.analysis_hash = resolveAnalysisHash(source, sourcePath, analysisHashByPath);
}

function hydrateAnalysisFileWitnesses(
  nodes: Iterable<GraphNode>,
  sources: ReadonlyMap<string, string>,
  analysisHashByPath?: ReadonlyMap<string, string>,
): void {
  for (const node of nodes) hydrateFileNodeWitness(node, sources, analysisHashByPath);
}

async function readAnalysisFileWitnesses(
  root: string,
  nodes: Iterable<GraphNode>,
  sources: Map<string, string>,
): Promise<void> {
  // A syntax batch reads its own bodies only. Direct import targets still
  // need the same content identity as their owning batch, but no target AST,
  // transitive import closure, or file coverage is needed for this witness.
  const paths = [...nodes]
    .filter(isUnhashedFileNode)
    .map((node) => node.properties.path)
    .filter((value): value is string => typeof value === "string"
      && PARSED_EXTENSIONS.has(path.extname(value).toLowerCase())
      && !sources.has(value));
  for (let offset = 0; offset < paths.length; offset += SOURCE_READ_CONCURRENCY) {
    const batch = paths.slice(offset, offset + SOURCE_READ_CONCURRENCY);
    const contents = await readUtf8Batch(root, batch.map((relative) => path.join(root, relative)));
    contents.forEach((source, index) => {
      if (source !== null) sources.set(batch[index]!, source);
    });
  }
}

type AnalysisUnitSiteCounts = {
  expected: number;
  produced: number;
  resolved: number;
  candidates: number;
  external: number;
  unresolved: number;
};

type AnalysisUnitCoverageStatistics = ReturnType<typeof coverageStatistics>;

interface AnalysisUnitProjectionRecords {
  ownedPaths: ReadonlySet<string>;
  nodes: GraphNode[];
  sites: DependencySite[];
  edges: GraphEdge[];
}

function analysisUnitSemanticEvidence(evidence: readonly Evidence[]): boolean {
  return evidence.some((item) => item.kind === "semantic");
}

function analysisUnitEvidenceOwned(evidence: readonly Evidence[], ownedPaths: ReadonlySet<string>): boolean {
  return evidence.some((item) => ownedPaths.has(item.path));
}

function analysisUnitStageSites(
  model: ScanModel,
  request: AnalysisUnitRequest,
  ownedPaths: ReadonlySet<string>,
): DependencySite[] {
  return model.sites.filter((site) => {
    if (!analysisUnitEvidenceOwned(site.evidence, ownedPaths)) return false;
    return request.stage === "semantic"
      ? analysisUnitSemanticEvidence(site.evidence)
      : !analysisUnitSemanticEvidence(site.evidence);
  });
}

function analysisUnitStageEdges(
  model: ScanModel,
  request: AnalysisUnitRequest,
  ownedPaths: ReadonlySet<string>,
  sites: readonly DependencySite[],
): GraphEdge[] {
  const retainedSiteIds = new Set(sites.map((site) => site.id));
  return model.edges.filter((edge) => {
    if (edge.kind === "contains") return analysisUnitEvidenceOwned(edge.evidence, ownedPaths);
    if (edge.site_id !== null && retainedSiteIds.has(edge.site_id)) return true;
    if (!analysisUnitEvidenceOwned(edge.evidence, ownedPaths)) return false;
    return request.stage === "semantic" ? edge.phase === "semantic" : edge.phase !== "semantic";
  });
}

function analysisUnitWorkspacePathIsOwned(workspacePath: unknown, ownedPaths: ReadonlySet<string>): boolean {
  if (typeof workspacePath !== "string") return false;
  if (workspacePath === ".") return true;
  return [...ownedPaths].some((value) => value === workspacePath || value.startsWith(`${workspacePath}/`));
}

function analysisUnitFileNodeIsOwned(node: GraphNode, ownedPaths: ReadonlySet<string>): boolean {
  const nodePath = modelNodePath(node);
  return nodePath !== null && ownedPaths.has(nodePath);
}

type AnalysisUnitNodeOwnership = (node: GraphNode, ownedPaths: ReadonlySet<string>) => boolean;

const ANALYSIS_UNIT_NODE_OWNERSHIP: Partial<Record<GraphNode["kind"], AnalysisUnitNodeOwnership>> = {
  workspace: () => true,
  package_instance: (node, ownedPaths) => analysisUnitWorkspacePathIsOwned(node.properties.workspace_path, ownedPaths),
  file: analysisUnitFileNodeIsOwned,
};

function analysisUnitNodeIsOwned(node: GraphNode, ownedPaths: ReadonlySet<string>): boolean {
  return ANALYSIS_UNIT_NODE_OWNERSHIP[node.kind]?.(node, ownedPaths) ?? false;
}

function analysisUnitOwnedNodeIds(model: ScanModel, ownedPaths: ReadonlySet<string>): Set<string> {
  return new Set(model.nodes.filter((node) => analysisUnitNodeIsOwned(node, ownedPaths)).map((node) => node.id));
}

function unlocatedPackageIds(evidence: readonly Evidence[]): string[] {
  return evidence
    .flatMap((item) => (item.properties?.unlocated_targets as UnlocatedTargetsProperty | undefined)?.packages ?? [])
    .map((item) => item.package_id);
}

/** Site evidence also names packages that no edge of the site reaches. */
function addAnalysisUnitSiteNodes(retainedNodeIds: Set<string>, sites: readonly DependencySite[]): void {
  for (const site of sites) {
    retainedNodeIds.add(site.source);
    for (const target of site.target_ids) retainedNodeIds.add(target);
    for (const packageId of unlocatedPackageIds(site.evidence)) retainedNodeIds.add(packageId);
  }
}

function addAnalysisUnitEdgeEndpoints(retainedNodeIds: Set<string>, edges: readonly GraphEdge[]): void {
  for (const edge of edges) {
    retainedNodeIds.add(edge.source);
    retainedNodeIds.add(edge.target);
  }
}

function analysisUnitInitialNodeIds(
  model: ScanModel,
  ownedPaths: ReadonlySet<string>,
  sites: readonly DependencySite[],
  edges: readonly GraphEdge[],
): Set<string> {
  const retainedNodeIds = analysisUnitOwnedNodeIds(model, ownedPaths);
  addAnalysisUnitSiteNodes(retainedNodeIds, sites);
  addAnalysisUnitEdgeEndpoints(retainedNodeIds, edges);
  return retainedNodeIds;
}

function analysisUnitContextSemanticNodeIds(
  model: ScanModel,
  retainedNodeIds: ReadonlySet<string>,
  ownedPaths: ReadonlySet<string>,
): Set<string> {
  return new Set(
    analysisUnitSemanticNodes(model, retainedNodeIds)
      .filter((node) => {
        const sourcePath = node.properties.source_path;
        return typeof sourcePath === "string" && !ownedPaths.has(sourcePath);
      })
      .map((node) => node.id),
  );
}

function analysisUnitSemanticNodes(model: ScanModel, retainedNodeIds: ReadonlySet<string>): GraphNode[] {
  return model.nodes.filter((node) => retainedNodeIds.has(node.id) && (node.kind === "symbol" || node.kind === "type"));
}

function analysisUnitContextDefinitionEdges(model: ScanModel, contextSemanticNodeIds: ReadonlySet<string>): GraphEdge[] {
  return model.edges.filter((edge) => (
    edge.phase === "semantic"
      && edge.kind === "declares"
      && contextSemanticNodeIds.has(edge.target)
  ));
}

function retainAnalysisUnitContextDefinitionWitnesses(
  model: ScanModel,
  retainedNodeIds: Set<string>,
  ownedPaths: ReadonlySet<string>,
): GraphEdge[] {
  const contextSemanticNodeIds = analysisUnitContextSemanticNodeIds(model, retainedNodeIds, ownedPaths);
  // The core validator requires every semantic definition to have its
  // canonical `declares` owner relation. A context-only target therefore
  // carries that relation with its context file, while dependency sites and
  // contains edges still remain owned-scope-only.
  const contextDefinitionEdges = analysisUnitContextDefinitionEdges(model, contextSemanticNodeIds);
  for (const edge of contextDefinitionEdges) {
    retainedNodeIds.add(edge.source);
    retainedNodeIds.add(edge.target);
  }
  return contextDefinitionEdges;
}

function analysisUnitContextTargetPaths(
  model: ScanModel,
  retainedNodeIds: ReadonlySet<string>,
  ownedPaths: ReadonlySet<string>,
): Set<string> {
  // A semantic symbol/type may resolve to a declaration in a context-only
  // source file. Keep that file as a target witness so downstream protocol
  // validation can verify its package and language ownership. It is not an
  // owned file: no coverage or contains edge is projected for it below.
  return new Set(
    analysisUnitSemanticNodes(model, retainedNodeIds)
      .map((node) => node.properties.source_path)
      .filter((value): value is string => typeof value === "string" && !ownedPaths.has(value)),
  );
}

function retainAnalysisUnitContextFileWitnesses(
  model: ScanModel,
  retainedNodeIds: Set<string>,
  contextTargetPaths: ReadonlySet<string>,
): void {
  for (const node of model.nodes.filter((candidate) => candidate.kind === "file")) {
    const filePath = node.properties.path;
    if (typeof filePath === "string" && contextTargetPaths.has(filePath)) retainedNodeIds.add(node.id);
  }
}

function retainAnalysisUnitPackageWitnesses(model: ScanModel, retainedNodeIds: Set<string>): void {
  // Semantic definitions can be owned by a context-only workspace package.
  // Keep that package instance as the target's ownership witness even when
  // its manifest/source is outside this unit.
  for (const node of model.nodes) {
    if (!retainedNodeIds.has(node.id)) continue;
    const packageId = node.properties.package_id;
    if (typeof packageId === "string") retainedNodeIds.add(packageId);
  }
}

function retainAnalysisUnitContextWitnesses(
  model: ScanModel,
  retainedNodeIds: Set<string>,
  ownedPaths: ReadonlySet<string>,
): GraphEdge[] {
  const contextDefinitionEdges = retainAnalysisUnitContextDefinitionWitnesses(model, retainedNodeIds, ownedPaths);
  const contextTargetPaths = analysisUnitContextTargetPaths(model, retainedNodeIds, ownedPaths);
  retainAnalysisUnitContextFileWitnesses(model, retainedNodeIds, contextTargetPaths);
  retainAnalysisUnitPackageWitnesses(model, retainedNodeIds);
  return contextDefinitionEdges;
}

function projectAnalysisUnitRecords(model: ScanModel, request: AnalysisUnitRequest): AnalysisUnitProjectionRecords {
  const ownedPaths = new Set([...request.source_paths, ...request.auxiliary_paths]);
  const sites = analysisUnitStageSites(model, request, ownedPaths);
  const stageEdges = analysisUnitStageEdges(model, request, ownedPaths, sites);
  const retainedNodeIds = analysisUnitInitialNodeIds(model, ownedPaths, sites, stageEdges);
  const contextDefinitionEdges = retainAnalysisUnitContextWitnesses(model, retainedNodeIds, ownedPaths);
  const nodes = model.nodes.filter((node) => retainedNodeIds.has(node.id));
  const edges = deduplicateRetainedEdges(stageEdges, contextDefinitionEdges, retainedNodeIds);
  return { ownedPaths, nodes, sites, edges };
}

function isRetainedEdge(edge: GraphEdge, retainedNodeIds: ReadonlySet<string>): boolean {
  return retainedNodeIds.has(edge.source) && retainedNodeIds.has(edge.target);
}

function appendRetainedEdges(
  candidates: readonly GraphEdge[],
  seen: Set<string>,
  retainedNodeIds: ReadonlySet<string>,
  retained: GraphEdge[],
): void {
  for (const edge of candidates) {
    if (seen.has(edge.id)) continue;
    seen.add(edge.id);
    if (isRetainedEdge(edge, retainedNodeIds)) retained.push(edge);
  }
}

function deduplicateRetainedEdges(
  stageEdges: readonly GraphEdge[],
  contextDefinitionEdges: readonly GraphEdge[],
  retainedNodeIds: ReadonlySet<string>,
): GraphEdge[] {
  const seen = new Set<string>();
  const retained: GraphEdge[] = [];
  appendRetainedEdges(stageEdges, seen, retainedNodeIds, retained);
  appendRetainedEdges(contextDefinitionEdges, seen, retainedNodeIds, retained);
  return retained;
}

const ANALYSIS_UNIT_SEMANTIC_DIAGNOSTIC_FLAGS = [
  "typescript_definition_issue", "typescript_dependency_issue", "framework_semantic_issue",
] as const;
const ANALYSIS_UNIT_TYPESCRIPT_ISSUE_FLAGS = [
  "typescript_definition_issue", "typescript_dependency_issue",
] as const;

function analysisUnitHasSemanticDiagnosticFlag(diagnostic: Diagnostic): boolean {
  return ANALYSIS_UNIT_SEMANTIC_DIAGNOSTIC_FLAGS.some((key) => diagnostic.properties?.[key] === true);
}

function analysisUnitHasTypeScriptIssue(diagnostic: Diagnostic): boolean {
  return ANALYSIS_UNIT_TYPESCRIPT_ISSUE_FLAGS.some((key) => diagnostic.properties?.[key] === true);
}

function analysisUnitDiagnosticForStage(diagnostic: Diagnostic, stage: AnalysisUnitStage): boolean {
  const hasSemanticFlag = analysisUnitHasSemanticDiagnosticFlag(diagnostic);
  if (stage === "syntax") return !hasSemanticFlag;
  return hasSemanticFlag || diagnostic.code.includes("semantic");
}

function projectAnalysisUnitDiagnostics(
  model: ScanModel,
  request: AnalysisUnitRequest,
  ownedPaths: ReadonlySet<string>,
): Diagnostic[] {
  return model.diagnostics.filter((diagnostic) => (
    diagnostic.path === null
    || ownedPaths.has(diagnostic.path)
    || diagnostic.evidence?.some((item) => ownedPaths.has(item.path)) === true
  )).filter((diagnostic) => analysisUnitDiagnosticForStage(diagnostic, request.stage));
}

function analysisUnitSiteCounts(sites: readonly DependencySite[]): Map<string, AnalysisUnitSiteCounts> {
  const siteCounts = new Map<string, AnalysisUnitSiteCounts>();
  for (const site of sites.filter((candidate) => candidate.evidence[0] !== undefined)) {
    const evidencePath = site.evidence[0]!.path;
    const counts = siteCounts.get(evidencePath) ?? {
      expected: 0,
      produced: 0,
      resolved: 0,
      candidates: 0,
      external: 0,
      unresolved: 0,
    };
    counts.expected += 1;
    counts.produced += 1;
    counts[site.resolution_status] += 1;
    siteCounts.set(evidencePath, counts);
  }
  return siteCounts;
}

function projectAnalysisUnitFiles(
  model: ScanModel,
  ownedPaths: ReadonlySet<string>,
  sites: readonly DependencySite[],
): { files: FileCoverage[]; coverageStats: AnalysisUnitCoverageStatistics } {
  const siteCounts = analysisUnitSiteCounts(sites);
  const files = model.files
    .filter((file) => ownedPaths.has(file.path))
    .map((file) => {
      const counts = siteCounts.get(file.path) ?? {
        expected: 0,
        produced: 0,
        resolved: 0,
        candidates: 0,
        external: 0,
        unresolved: 0,
      };
      return {
        ...file,
        expected_sites: counts.expected + file.skipped_sites,
        produced_sites: counts.produced,
        resolved: counts.resolved,
        candidates: counts.candidates,
        external: counts.external,
        unresolved: counts.unresolved,
      };
    })
    .sort((left, right) => compareUtf8(left.path, right.path));
  return { files, coverageStats: coverageStatistics(files, sites) };
}

function analysisUnitSemanticDiagnostics(diagnostics: readonly Diagnostic[]): Diagnostic[] {
  return diagnostics.filter((diagnostic) => (
    analysisUnitHasSemanticDiagnosticFlag(diagnostic) || diagnostic.code.includes("semantic")
  ));
}

function analysisUnitNativeSemanticComplete(model: ScanModel): boolean {
  return model.typeScriptProject.definitionGraphStatus === "ready"
    && model.typeScriptProject.semanticIssues === 0
    && model.typeScriptProject.semanticDiagnostics === 0
    && model.typeScriptProject.emittedSemanticDiagnostics === 0;
}

function analysisUnitSemanticComplete(
  model: ScanModel,
  request: AnalysisUnitRequest,
  coverageStats: AnalysisUnitCoverageStatistics,
  semanticDiagnostics: readonly Diagnostic[],
  frameworkSemantic: ScanModel["frameworkSemantic"],
): boolean {
  const blockers = [
    request.stage !== "semantic",
    coverageStats.unsupportedSyntax > 0,
    coverageStats.skipped > 0,
    coverageStats.counts.unresolved > 0,
    !analysisUnitNativeSemanticComplete(model),
    semanticDiagnostics.length > 0,
    frameworkSemantic.completionStatus === "incomplete",
  ];
  return !blockers.some(Boolean);
}

function projectAnalysisUnitTypeScriptSummary(
  model: ScanModel,
  request: AnalysisUnitRequest,
  nodes: readonly GraphNode[],
  sites: readonly DependencySite[],
  edges: readonly GraphEdge[],
  diagnostics: readonly Diagnostic[],
): ScanModel["typeScriptProject"] {
  if (request.stage === "syntax") {
    return {
      ...model.typeScriptProject,
      semanticNodes: 0,
      semanticRelations: 0,
      semanticSites: 0,
      semanticCallSites: 0,
      semanticIssues: 0,
    };
  }
  return {
    ...model.typeScriptProject,
    semanticNodes: nodes.filter((node) => node.kind === "symbol" || node.kind === "type").length,
    // Match the primary TypeChecker evidence counted by the protocol gate;
    // framework relations carry their own independent semantic counters.
    semanticRelations: edges.filter((edge) => analysisUnitTypeScriptEvidence(edge.evidence)).length,
    semanticSites: sites.filter((site) => analysisUnitTypeScriptEvidence(site.evidence)).length,
    semanticCallSites: sites.filter((site) => site.kind === "call" && analysisUnitTypeScriptEvidence(site.evidence)).length,
    // The wire counter attests emitted issue records. Context-only issues
    // still prevent completion above, but are owned by another batch.
    semanticIssues: diagnostics.filter(analysisUnitHasTypeScriptIssue).length,
  };
}

function analysisUnitTypeScriptEvidence(evidence: readonly Evidence[]): boolean {
  const primary = evidence[0];
  return primary?.kind === "semantic" && primary.extractor === "typescript-native-typechecker";
}

function projectAnalysisUnitSemantics(
  model: ScanModel,
  request: AnalysisUnitRequest,
  nodes: readonly GraphNode[],
  sites: readonly DependencySite[],
  edges: readonly GraphEdge[],
  diagnostics: readonly Diagnostic[],
  coverageStats: AnalysisUnitCoverageStatistics,
  frameworkSemantic: ScanModel["frameworkSemantic"],
): {
  syntaxComplete: boolean;
  semanticComplete: boolean;
  typeScriptProject: ScanModel["typeScriptProject"];
} {
  // Preserve parser failures in both stages. The semantic stage cannot be
  // promoted merely because its TypeChecker pass returned a graph when the
  // same owned source still has syntax that was not interpreted.
  // Semantic requests run the same native syntax diagnostics and owned-file
  // extraction before TypeChecker refinement, so a successful semantic slice
  // also carries the syntax completion witness required by the core join.
  const syntaxComplete = coverageStats.unsupportedSyntax === 0 && coverageStats.skipped === 0;
  const semanticDiagnostics = analysisUnitSemanticDiagnostics(diagnostics);
  const typeScriptProject = projectAnalysisUnitTypeScriptSummary(model, request, nodes, sites, edges, diagnostics);
  return {
    syntaxComplete,
    semanticComplete: analysisUnitSemanticComplete(model, request, coverageStats, semanticDiagnostics, frameworkSemantic),
    typeScriptProject,
  };
}

function appendAnalysisUnitCompletenessReason(
  reasons: string[],
  condition: boolean,
  reason: string,
): void {
  if (condition) reasons.push(reason);
}

function analysisUnitCompletenessReasons(
  model: ScanModel,
  request: AnalysisUnitRequest,
  counts: AnalysisUnitCoverageStatistics["counts"],
  unsupportedSyntax: number,
  skipped: number,
  frameworkSemantic: ScanModel["frameworkSemantic"],
): string[] {
  const reasons: string[] = [];
  appendAnalysisUnitCompletenessReason(reasons, counts.unresolved > 0, "unresolved_dependency_sites");
  appendAnalysisUnitCompletenessReason(reasons, unsupportedSyntax > 0, "unsupported_syntax");
  appendAnalysisUnitCompletenessReason(reasons, skipped > 0, "skipped_sites");
  appendAnalysisUnitCompletenessReason(
    reasons, frameworkSemantic.completionStatus === "incomplete", "framework_semantic_incomplete",
  );
  appendAnalysisUnitCompletenessReason(
    reasons,
    request.stage === "semantic" && model.typeScriptProject.definitionGraphStatus === "failed",
    "typescript_definition_graph_failure",
  );
  appendAnalysisUnitCompletenessReason(
    reasons,
    request.stage === "semantic" && model.typeScriptProject.semanticIssues > 0,
    "typescript_definition_graph_incomplete",
  );
  appendAnalysisUnitCompletenessReason(
    reasons,
    request.stage === "semantic" && model.typeScriptProject.semanticDiagnostics > 0,
    "typescript_semantic_diagnostics_present",
  );
  return reasons;
}

const ANALYSIS_UNIT_FRAMEWORK_SITE_KINDS = new Set([
  "renders", "hydrates", "client_boundary", "server_boundary", "route_entry", "parent_route",
  "loads", "before_load", "navigates_to", "masks_to", "rpc_call", "client_stub_for",
  "handled_by", "uses_middleware", "implemented_by", "declared_in",
]);
const ANALYSIS_UNIT_FRAMEWORK_NODE_KINDS = new Set(["component", "route", "server_function", "middleware"]);

function emptyAnalysisUnitFrameworkSemantic(model: ScanModel): ScanModel["frameworkSemantic"] {
  return {
    status: "not-emitted",
    nodes: 0,
    sites: 0,
    edges: 0,
    emittedFrameworks: [],
    pendingFrameworks: model.detectedFrameworks,
    completionStatus: "not-detected",
    completionIssueCount: 0,
    completionLedger: [],
  };
}

function projectAnalysisUnitFrameworkSemanticStage(
  model: ScanModel,
  ownedFrameworks: ReadonlySet<string>,
  nodes: readonly GraphNode[],
  sites: readonly DependencySite[],
  edges: readonly GraphEdge[],
): ScanModel["frameworkSemantic"] {
  const frameworkSites = sites.filter((site) => ANALYSIS_UNIT_FRAMEWORK_SITE_KINDS.has(site.kind));
  const frameworkSiteIds = new Set(frameworkSites.map((site) => site.id));
  const frameworkEdges = edges.filter((edge) => edge.site_id !== null && frameworkSiteIds.has(edge.site_id));
  const frameworkNodes = nodes.filter((node) => ANALYSIS_UNIT_FRAMEWORK_NODE_KINDS.has(node.kind));
  const frameworkNames = [...new Set([
    ...ownedFrameworks,
    ...frameworkNodes
      .map((node) => node.properties.framework)
      .filter((value): value is string => typeof value === "string"),
  ])].sort(compareUtf8);
  const frameworkLedger = model.frameworkSemantic.completionLedger
    .filter((entry) => frameworkNames.includes(entry.framework));
  return {
    ...model.frameworkSemantic,
    status: frameworkNames.length > 0 ? "emitted" : "not-emitted",
    nodes: frameworkNodes.length,
    sites: frameworkSites.length,
    edges: frameworkEdges.length,
    emittedFrameworks: model.frameworkSemantic.emittedFrameworks.filter((framework) => frameworkNames.includes(framework)),
    pendingFrameworks: frameworkNames.filter((framework) => !model.frameworkSemantic.emittedFrameworks.includes(framework)),
    completionStatus: frameworkLedger.length === 0
      ? "not-detected"
      : frameworkLedger.every((entry) => entry.status === "complete") ? "complete" : "incomplete",
    completionIssueCount: frameworkLedger.reduce((sum, entry) => sum + entry.reasons.length, 0),
    completionLedger: frameworkLedger,
  };
}

function projectAnalysisUnitFrameworkSemantic(
  model: ScanModel,
  request: AnalysisUnitRequest,
  ownedFrameworks: ReadonlySet<string>,
  nodes: readonly GraphNode[],
  sites: readonly DependencySite[],
  edges: readonly GraphEdge[],
): ScanModel["frameworkSemantic"] {
  if (request.stage === "syntax") return emptyAnalysisUnitFrameworkSemantic(model);
  return projectAnalysisUnitFrameworkSemanticStage(model, ownedFrameworks, nodes, sites, edges);
}

/** The repository path of the file that a module resolves to, unless it depends on a condition. */
function onlyFile(root: string, { targets: [target, ...others] }: Resolution): string | null {
  return target?.kind === "file" && others.length === 0 ? normalizeRelative(path.relative(root, target.absolutePath)) : null;
}

/** The JavaScript file that a declaration file beside it describes, or the file itself. */
function implementationFile(file: string, sources: ReadonlyMap<string, string>): string {
  const script = file.replace(/\.d\.([cm]?)ts$/u, ".$1js");
  return [script, `${script}x`].find((candidate) => sources.has(candidate)) ?? file;
}

/** TypeScript needs these extensions in an import, but Vite finds the file without them. */
function viteOnlyFile(relativePath: string, specifier: string, sources: ReadonlyMap<string, string>): string | null {
  if (!specifier.startsWith(".")) return null;
  const target = path.posix.join(path.posix.dirname(relativePath), specifier);
  return [".mts", ".mjs", ".cts", ".cjs"].map((extension) => `${target}${extension}`).find((file) => sources.has(file)) ?? null;
}

/** Static configs that can declare virtual routes. */
const isRouteConfigPath = (relative: string): boolean => isConfigOf(relative, ["vite", "tanstack", "router"]);

function tanStackRouterConfigPaths(root: string, workspace: Workspace, unit: AnalysisUnitRequest | null): Set<string> {
  if (unit?.stage !== "semantic") return new Set();
  return new Set([...unit.context_paths, ...unit.auxiliary_paths].filter((relative) => {
    if (!isRouteConfigPath(relative)) return false;
    return tanStackDependency(owningPackage(workspace, path.resolve(root, relative))) === "tanstack-router";
  }));
}

/** The sources one batch compiles. Of the route configs, only those of Router packages count. */
function compilerScope(unit: AnalysisUnitRequest, contextConfigPaths: ReadonlySet<string>): Set<string> {
  if (unit.stage === "syntax") return new Set(unit.source_paths);
  const otherContextPaths = unit.context_paths.filter((relative) => !isRouteConfigPath(relative));
  return new Set([...unit.source_paths, ...otherContextPaths, ...contextConfigPaths]);
}

/** Exports that the framework calls or that an Astro template uses, so no import in a script has to name them. */
function frameworkExportPaths(entries: readonly RouteEntry[], astroSources: ReadonlyMap<string, string>): readonly (readonly string[])[] {
  const hasAstroEndpoint = entries.some((entry) => entry.framework === "astro" && entry.entryKind === "endpoint");
  const nextExportNames = entries
    .filter((entry) => entry.framework === "next")
    .flatMap(nextEntryExportNames);
  const componentNames = [...astroSources.values()].flatMap(astroComponentExportNames);
  return [...new Set([...(hasAstroEndpoint ? ASTRO_HTTP_METHODS : []), ...nextExportNames, ...componentNames])].map((name) => [name]);
}

function projectAnalysisUnitModel(
  model: ScanModel,
  request: AnalysisUnitRequest,
  ownedFrameworks: ReadonlySet<string>,
): ScanModel {
  const records = projectAnalysisUnitRecords(model, request);
  const diagnostics = projectAnalysisUnitDiagnostics(model, request, records.ownedPaths);
  const { files, coverageStats } = projectAnalysisUnitFiles(model, records.ownedPaths, records.sites);
  const frameworkSemantic = projectAnalysisUnitFrameworkSemantic(
    model, request, ownedFrameworks, records.nodes, records.sites, records.edges,
  );
  const semantic = projectAnalysisUnitSemantics(
    model,
    request,
    records.nodes,
    records.sites,
    records.edges,
    diagnostics,
    coverageStats,
    frameworkSemantic,
  );
  const { counts, unsupportedSyntax, skipped } = coverageStats;
  return {
    ...model,
    detectedFrameworks: frameworkSemantic.completionLedger.map((entry) => entry.framework),
    nodes: records.nodes,
    sites: records.sites,
    edges: records.edges,
    diagnostics,
    files,
    coverage: {
      ...baseCoverage(files, records.sites, coverageStats, false),
      completeness: [
        ...(semantic.syntaxComplete ? ["syntax-complete"] : []),
        ...(semantic.semanticComplete ? ["semantic-complete"] : []),
      ],
      reasons: [...analysisUnitCompletenessReasons(model, request, counts, unsupportedSyntax, skipped, frameworkSemantic),
        ...(files.some((file) => file.skip_reason === "unsupported_file_kind") ? ["unsupported_file_kind"] : [])].sort(compareUtf8),
    },
    typeScriptProject: semantic.typeScriptProject,
    frameworkSemantic,
  };
}

/** Whether the package reads a manifest, lockfile or TypeScript config that could not be interpreted. */
function hasUnresolvedMetadata(workspace: Workspace, resolver: ModuleResolver, record: PackageRecord): boolean {
  return resolver.hasUnresolvedConfig(record)
    || workspace.possibleMemberPaths.has(record.relativePath)
    || workspace.issues.some((issue) => path.posix.dirname(issue.path) === record.workspaceRoot);
}

/**
 * Units share lockfiles and TypeScript configs. Only one unit owns the
 * diagnostic for such a file, but no unit that reads it is complete. The first
 * syntax batch, which owns the unit's metadata, reports that.
 */
function reflectUnresolvedMetadata(
  model: ScanModel,
  workspace: Workspace,
  resolver: ModuleResolver,
  request: AnalysisUnitRequest,
): ScanModel {
  if (request.stage !== "syntax" || request.chunk_index !== 0) return model;
  const readers = workspace.packages.filter((record) => record.relativePath === request.unit_root);
  if (!readers.some((record) => hasUnresolvedMetadata(workspace, resolver, record))) return model;
  return {
    ...model,
    coverage: {
      ...model.coverage,
      completeness: model.coverage.completeness.filter((level) => level !== "syntax-complete"),
      reasons: [...model.coverage.reasons, "project_metadata_unresolved"].sort(compareUtf8),
    },
  };
}

type LocalTypeScriptVersion = { package: PackageRecord; version: string; source: string };

async function installedLocalTypeScriptVersion(
  workspace: Workspace,
  record: PackageRecord,
): Promise<LocalTypeScriptVersion[]> {
  const manifest = await readJson(workspace.root, path.join(record.absolutePath, "node_modules", "typescript", "package.json"));
  if (typeof manifest?.version !== "string") return [];
  return [{ package: record, version: manifest.version, source: "installed package manifest" }];
}

function localTypeScriptLockInstances(workspace: Workspace, record: PackageRecord): readonly { version: string }[] {
  const scope = workspace.scopes.find((candidate) => candidate.root === record.workspaceRoot);
  // Once a package belongs to a discovered workspace scope, an absent
  // TypeScript entry means that scope did not prove an installed version.
  // Falling back to the repository-wide catalog would import a sibling
  // workspace's version into this package's metadata.
  return scope === undefined
    ? workspace.lockInstances.get("typescript") ?? []
    : scope.lockInstances.get("typescript") ?? [];
}

function declaredLocalTypeScriptVersions(
  workspace: Workspace,
  record: PackageRecord,
): LocalTypeScriptVersion[] {
  const declaration = record.dependencies.get("typescript");
  if (!declaration) return [];
  const locked = localTypeScriptLockInstances(workspace, record);
  if (locked.length === 0) {
    return [{ package: record, version: declaration.range, source: `${record.manifestPath} ${declaration.section}` }];
  }
  return [...new Set(locked.map((instance) => instance.version))]
    .map((version) => ({ package: record, version, source: record.lockfile ?? "lockfile" }));
}

async function localTypeScriptVersionsForPackage(
  workspace: Workspace,
  record: PackageRecord,
): Promise<LocalTypeScriptVersion[]> {
  return [
    ...await installedLocalTypeScriptVersion(workspace, record),
    ...declaredLocalTypeScriptVersions(workspace, record),
  ];
}

function deduplicateLocalTypeScriptVersions(entries: readonly LocalTypeScriptVersion[]): LocalTypeScriptVersion[] {
  return entries.filter((entry, index) => entries.findIndex((candidate) => (
    candidate.package.id === entry.package.id && candidate.version === entry.version
  )) === index);
}

async function localTypeScriptVersion(workspace: Workspace): Promise<LocalTypeScriptVersion[]> {
  const result: LocalTypeScriptVersion[] = [];
  const batchSize = 32;
  for (let offset = 0; offset < workspace.packages.length; offset += batchSize) {
    const batch = workspace.packages.slice(offset, offset + batchSize);
    const loaded = await Promise.all(batch.map((record) => localTypeScriptVersionsForPackage(workspace, record)));
    for (const entries of loaded) result.push(...entries);
  }
  return deduplicateLocalTypeScriptVersions(result);
}

interface TypeScriptAstSelection {
  paths: Set<string>;
  definitionPaths: Set<string>;
  contextTargetFiles: number;
  truncated: boolean;
}

interface TypeScriptAstSelectionState {
  selected: Set<string>;
  pending: string[];
  expandDependencies: Set<string>;
  expanded: Set<string>;
  truncated: boolean;
}

function compilerPathsByPackage(
  root: string,
  workspace: Workspace,
  compilerSources: ReadonlyMap<string, string>,
): Map<string, string[]> {
  const pathsByPackage = new Map<string, string[]>();
  for (const relativePath of [...compilerSources.keys()].sort(compareUtf8)) {
    const packageId = owningPackage(workspace, path.resolve(root, ...relativePath.split("/"))).id;
    const paths = pathsByPackage.get(packageId) ?? [];
    paths.push(relativePath);
    pathsByPackage.set(packageId, paths);
  }
  return pathsByPackage;
}

function upgradeTypeScriptAstPath(
  relativePath: string,
  state: TypeScriptAstSelectionState,
  expandDependencies: boolean,
): void {
  // A file first admitted only as a side-effect import witness may later
  // be needed for a named binding. Upgrade it and traverse its declarations.
  if (expandDependencies && !state.expandDependencies.has(relativePath)) {
    state.expandDependencies.add(relativePath);
    state.pending.push(relativePath);
  }
}

function enqueueTypeScriptAstPath(
  relativePath: string,
  compilerSources: ReadonlyMap<string, string>,
  state: TypeScriptAstSelectionState,
  expandDependencies = true,
): void {
  if (!compilerSources.has(relativePath)) return;
  if (state.selected.has(relativePath)) {
    upgradeTypeScriptAstPath(relativePath, state, expandDependencies);
    return;
  }
  if (state.selected.size >= MAX_TYPESCRIPT_AST_SOURCE_FILES) {
    state.truncated = true;
    return;
  }
  state.selected.add(relativePath);
  if (expandDependencies) state.expandDependencies.add(relativePath);
  state.pending.push(relativePath);
}

function enqueueTypeScriptAstPaths(
  relativePaths: readonly string[],
  compilerSources: ReadonlyMap<string, string>,
  state: TypeScriptAstSelectionState,
  expandDependencies = true,
): void {
  for (const relativePath of relativePaths) enqueueTypeScriptAstPath(relativePath, compilerSources, state, expandDependencies);
}

function typeScriptAstExtraction(
  root: string,
  relativePath: string,
  compilerSources: ReadonlyMap<string, string>,
  extractionCache: Map<string, ReturnType<typeof extractDependencies>>,
): ReturnType<typeof extractDependencies> {
  const existing = extractionCache.get(relativePath);
  if (existing !== undefined) return existing;
  const source = compilerSources.get(relativePath);
  if (source === undefined) {
    throw new Error("TypeScript AST selection source disappeared for " + relativePath);
  }
  const extraction = extractDependencies(
    path.join(root, ...relativePath.split("/")),
    relativePath,
    source,
  );
  extractionCache.set(relativePath, extraction);
  return extraction;
}

function enqueueTypeScriptResolutionTarget(
  root: string,
  pathsByPackage: ReadonlyMap<string, readonly string[]>,
  compilerSources: ReadonlyMap<string, string>,
  target: ResolvedTarget,
  state: TypeScriptAstSelectionState,
  expandDependencies: boolean,
): void {
  if (target.kind === "file") {
    enqueueTypeScriptAstPath(
      normalizeRelative(path.relative(root, target.absolutePath)),
      compilerSources,
      state,
      expandDependencies,
    );
    return;
  }
  if (target.kind === "workspace_package") {
    for (const candidate of pathsByPackage.get(target.package.id) ?? []) {
      enqueueTypeScriptAstPath(candidate, compilerSources, state, expandDependencies);
    }
  }
}

async function enqueueTypeScriptAstDependencies(
  root: string,
  workspace: Workspace,
  compilerSources: ReadonlyMap<string, string>,
  pathsByPackage: ReadonlyMap<string, readonly string[]>,
  resolver: ModuleResolver,
  extractionCache: Map<string, ReturnType<typeof extractDependencies>>,
  relativePath: string,
  state: TypeScriptAstSelectionState,
): Promise<void> {
  const absolutePath = path.join(root, ...relativePath.split("/"));
  const owner = owningPackage(workspace, absolutePath);
  const extraction = typeScriptAstExtraction(root, relativePath, compilerSources, extractionCache);
  const resolutions = await Promise.all(extraction.dependencies.map(async (dependency) => ({
    targets: await resolver.compilerTargetsOf(dependency, absolutePath, owner),
    expandDependencies: dependency.kind !== "side_effect_import",
  })));
  for (const { targets, expandDependencies } of resolutions) {
    for (const target of targets) {
      enqueueTypeScriptResolutionTarget(root, pathsByPackage, compilerSources, target, state, expandDependencies);
    }
  }
}

function needsGlobalTypeScriptAst(relativePath: string, source: string): boolean {
  // moduleDetection=force isolates ordinary source declarations. Ambient
  // declarations and possible global/prototype augmentation still need ASTs
  // even through a side-effect-only import chain. Escapes are conservative:
  // they can spell a global identifier without its literal source spelling.
  return /\.d\.[cm]?ts$/iu.test(relativePath)
    || /\b(?:declare|globalThis|global|window|self|prototype)\b|\\/u.test(source);
}

async function expandTypeScriptAstSelection(
  root: string,
  workspace: Workspace,
  compilerSources: ReadonlyMap<string, string>,
  pathsByPackage: ReadonlyMap<string, readonly string[]>,
  resolver: ModuleResolver,
  extractionCache: Map<string, ReturnType<typeof extractDependencies>>,
  state: TypeScriptAstSelectionState,
): Promise<void> {
  while (state.pending.length > 0) {
    const relativePath = state.pending.shift()!;
    if (!state.expandDependencies.has(relativePath) || state.expanded.has(relativePath)) continue;
    state.expanded.add(relativePath);
    await enqueueTypeScriptAstDependencies(
      root, workspace, compilerSources, pathsByPackage, resolver, extractionCache, relativePath, state,
    );
  }
}

/** What a unit needs of a context file. It depends on nothing but the path and the text. */
interface PreextractedSource {
  readonly extraction: ReturnType<typeof extractDependencies>;
  readonly analysisHash: string;
  readonly specifiers: readonly string[];
}

function preextractSource(
  absolute: string,
  relative: string,
  source: string,
): PreextractedSource & { readonly codeTokens: readonly TypeScriptSyntaxToken[] } {
  const scanned = scanTypeScriptFileOnce(source, canContainJsx(relative));
  return {
    extraction: extractDependencies(absolute, relative, source, [], scanned.codeTokens),
    analysisHash: analysisContentHash(source, relative, scanned.withTrivia),
    specifiers: extractPotentialTypeScriptModuleSpecifiers(absolute, source, scanned.withTrivia),
    codeTokens: scanned.codeTokens,
  };
}

/**
 * Select owned ASTs, binding declarations, and direct side-effect file
 * witnesses. The native Program still receives every context source, while
 * the scanner only transfers this bounded set through the async API.
 */
async function selectTypeScriptAstPaths(
  root: string,
  workspace: Workspace,
  compilerSources: ReadonlyMap<string, string>,
  ownedPaths: ReadonlySet<string>,
  parentRoutePaths: ReadonlySet<string>,
  resolver: ModuleResolver,
  precompilerExtractions: ReadonlyMap<string, ReturnType<typeof extractDependencies>>,
  progress: ProgressReporter,
  includeDependencyClosure: boolean,
): Promise<TypeScriptAstSelection> {
 const pathsByPackage = compilerPathsByPackage(root, workspace, compilerSources);
const requested = [...ownedPaths]
  .filter((relativePath) => compilerSources.has(relativePath))
  .sort(compareUtf8);
 const state: TypeScriptAstSelectionState = {
   selected: new Set<string>(),
   pending: [],
   expandDependencies: new Set<string>(),
   expanded: new Set<string>(),
   truncated: false,
 };
 enqueueTypeScriptAstPaths(requested, compilerSources, state);
 // Before any other context: at the limit, a route would lose its parent to a
 // file that merely adds detail. Only the route declaration is read, so parents
 // bring in no dependencies.
 enqueueTypeScriptAstPaths([...parentRoutePaths].sort(compareUtf8), compilerSources, state, false);
 const extractionCache = new Map(precompilerExtractions);
 if (includeDependencyClosure) {
   // Ambient declarations are part of the compiler's global namespace even
   // when no import edge points at them. Seed them after owned paths so the
   // bounded AST selection admits the unit's output first; the native Program
   // still keeps the complete context in its VFS.
   for (const relativePath of [...compilerSources.keys()]
     .filter((candidate) => needsGlobalTypeScriptAst(candidate, compilerSources.get(candidate)!))
     .sort(compareUtf8)) {
    enqueueTypeScriptAstPath(relativePath, compilerSources, state);
   }
   await expandTypeScriptAstSelection(
     root,
     workspace,
     compilerSources,
     pathsByPackage,
     resolver,
     extractionCache,
     state,
   );
 }
 const contextTargetFiles = [...state.selected].filter((relativePath) => !ownedPaths.has(relativePath)).length;
 progress.complete("typescript_ast_selection", {
   context_source_files: compilerSources.size,
   owned_source_files: requested.length,
   ast_source_files: state.selected.size,
   context_target_files: contextTargetFiles,
   selection_truncated: state.truncated,
 });
 return { paths: state.selected, definitionPaths: state.expandDependencies, contextTargetFiles, truncated: state.truncated };
}

export async function scan(
  root: string,
  allFiles: string[],
  inventoryIssues: FileInventoryIssue[] = [],
  progress: ProgressReporter = NOOP_PROGRESS,
  analysisUnit: AnalysisUnitRequest | null = null,
  scanCache: ScanCache = NO_SCAN_CACHE,
  keptCompiler?: KeptCompiler,
): Promise<ScanModel> {
  // Keep direct library callers in sync with the worker entrypoint. A unit
  // scan owns its stream profile while structural and semantic definition
  // nodes use the chunk-independent logical stage profile.
  if (analysisUnit === null) {
    setActiveProfileIds(BASE_PROFILE_ID);
  } else {
    setActiveProfileIds(
      analysisUnitProfileId(analysisUnit, BASE_PROFILE_ID),
      analysisUnitLogicalProfileId(analysisUnit, BASE_PROFILE_ID),
    );
  }
  progress.start("workspace_discovery", { inventory_files: allFiles.length });
  const workspace = await discoverWorkspace(root, allFiles);
  progress.complete("workspace_discovery", {
    inventory_files: allFiles.length,
    workspace_packages: workspace.packages.length,
  });
  const graph = new GraphBuilder(workspace, await workerEntryFiles(workspace, allFiles));
  if (process.versions.node !== "24.18.0") {
    graph.addDiagnostic({
      severity: "warning",
      code: "web.best_effort_node_version",
      message: `Node.js ${process.versions.node} is outside the verified 24.18.0 baseline; static analysis continues on a best-effort basis`,
      path: null,
      profile_id: PROFILE_ID,
    });
  }
  if (ts.version !== "7.0.2") {
    graph.addDiagnostic({
      severity: "warning",
      code: "web.best_effort_typescript_version",
      message: `Bundled TypeScript ${ts.version} does not match the verified 7.0.2 baseline`,
      path: null,
      profile_id: PROFILE_ID,
    });
  }
  const packageBaselines = new Map([
    ["next", "16.2.10"],
    ["astro", "7.0.9"],
    ["@tanstack/react-router", "1.170.18"],
    ["@tanstack/react-start", "1.168.28"],
  ]);
  for (const [name, baseline] of packageBaselines) {
    const versions = [...new Set((workspace.lockInstances.get(name) ?? []).map((instance) => instance.version))];
    for (const version of versions.filter((candidate) => candidate !== baseline)) {
      graph.addDiagnostic({
        severity: "info",
        code: "web.best_effort_framework_version",
        message: `${name} ${version} is outside the verified ${baseline} baseline; framework extraction continues on a best-effort basis`,
        path: workspace.lockfile,
        profile_id: PROFILE_ID,
      });
    }
  }
  if (PROFILE_CONFIG_ISSUE) {
    graph.addDiagnostic({
      severity: "warning",
      code: "web.profile_config_defaulted",
      message: PROFILE_CONFIG_ISSUE,
      path: null,
      profile_id: PROFILE_ID,
    });
  }
  graph.addNode(workspace.workspaceNode);
  for (const metadataPath of metadataFiles(allFiles, root)) coverageForPath(graph, root, metadataPath);
  for (const issue of inventoryIssues) {
    // Protocol paths are themselves confinement-checked after resolving
    // symlinks. Keep an out-of-root link's lexical name in the diagnostic,
    // while using a non-existent in-root ledger path that remains valid input
    // for the core validator.
    const ledgerPath = issue.reason === "out_of_root_symlink"
      ? normalizeRelative(path.join("__depgraph_skipped__", issue.path))
      : issue.path;
    const node = graph.fileNode(path.join(root, ledgerPath));
    const coverage = graph.ensureCoverage(node, ledgerPath);
    coverage.expected_sites += 1;
    coverage.skipped_sites += 1;
    graph.dependency(
      node,
      {
        kind: "inventory_skipped_source",
        edgeKind: "imports",
        specifier: issue.path,
        evidence: sourceEvidence(ledgerPath, "filesystem-inventory", `skipped=${issue.reason}`),
      },
      { status: "unresolved", precision: "heuristic", targets: [], reason: issue.reason },
    );
    graph.addDiagnostic({
      severity: "warning",
      code: issue.reason === "out_of_root_symlink" ? "web.source_symlink_outside_root" : "web.source_inventory_skipped",
      message: `Skipped ${issue.path}: ${issue.detail}`,
      path: issue.reason === "out_of_root_symlink" ? null : issue.path,
      profile_id: PROFILE_ID,
    });
  }
  for (const issue of workspace.issues) {
    recordSkippedInterpretation(graph, root, issue.path);
    graph.addDiagnostic({
      severity: "error",
      code: issue.code,
      message: issue.reason,
      path: issue.path,
      profile_id: PROFILE_ID,
    });
  }
  for (const manifestPath of workspace.standaloneManifestPaths) {
    const cause = workspace.possibleMemberPaths.has(path.posix.dirname(manifestPath))
      ? "is not selected by the workspace patterns that were read"
      : "is excluded by the nearest workspace patterns";
    graph.addDiagnostic({
      severity: "info",
      code: "web.package_manifest_standalone",
      message: `${manifestPath} ${cause} and is analyzed in its own package scope`,
      path: manifestPath,
      profile_id: PROFILE_ID,
    });
  }
  for (const manifestPath of workspace.ignoredManifestPaths) {
    graph.addDiagnostic({
      severity: "info",
      code: "web.package_manifest_outside_workspace",
      message: `${manifestPath} could not be loaded as a package manifest`,
      path: manifestPath,
      profile_id: PROFILE_ID,
    });
  }
  for (const record of workspace.packages) {
    const packageNode = graph.addPackageNode(record);
    graph.structureEdge(workspace.workspaceNode, packageNode, "contains", sourceEvidence(record.manifestPath, "workspace-manifest"));
    const manifestNode = graph.fileNode(path.join(record.absolutePath, "package.json"));
    graph.ensureCoverage(manifestNode, record.manifestPath);
    graph.structureEdge(packageNode, manifestNode, "contains", {
      ...sourceEvidence(record.manifestPath, "workspace-manifest"),
      // Not on the package node: every unit that emits the node would have to
      // agree on it, but only the unit of the manifest reads its changes.
      ...(onlyConfiguresDirectory(record) ? { properties: { directory_manifest: true } } : {}),
    });
    const manifestSource = record.manifestSource !== undefined
      ? record.manifestSource
      : await readUtf8(root, path.join(record.absolutePath, "package.json"));
    for (const [name, dependency] of [...record.dependencies.entries()].sort(([left], [right]) => compareUtf8(left, right))) {
      if (dependency.section === "devDependencies") continue;
      const evidence = {
        ...lineEvidence(manifestSource, record.manifestPath, name, "package-manifest", `section=${dependency.section}`, dependency.section),
        properties: { dependency_section: dependency.section },
      };
      const resolution = packageDependencyResolution(workspace, record, name, dependency.range);
      graph.dependency(packageNode, { kind: packageDependencySiteKind(dependency.section), edgeKind: "depends_on", specifier: name, evidence }, resolution);
      graph.countSite(record.manifestPath, resolution.status);
    }
  }

  progress.start("route_discovery", { inventory_files: allFiles.length });
  const routeDiscovery = await discoverRoutes(workspace, allFiles, analysisUnit?.unit_root);
  progress.complete("route_discovery", {
    frameworks: routeDiscovery.frameworks.length,
    routes: routeDiscovery.entries.length,
  });
  for (const diagnostic of routeDiscovery.configDiagnostics) {
    if (diagnostic.code === "web.static_config_unresolved" || diagnostic.code === "web.config_read_failed") {
      recordSkippedInterpretation(graph, root, diagnostic.path);
    }
    graph.addDiagnostic({
      severity: diagnostic.severity,
      code: diagnostic.code,
      message: diagnostic.message,
      path: diagnostic.path,
      profile_id: PROFILE_ID,
    });
  }
  const routeEntriesByFile = new Map<string, RouteEntry[]>();
  for (const entry of routeDiscovery.entries) {
    const absolute = path.resolve(entry.absoluteFile);
    const entries = routeEntriesByFile.get(absolute) ?? [];
    entries.push(entry);
    routeEntriesByFile.set(absolute, entries);
  }
  const routeFiles = new Set(routeEntriesByFile.keys());
  const analysisSourcePaths = analysisUnit === null ? null : new Set(analysisUnit.source_paths);
  const analysisAuxiliaryPaths = analysisUnit === null ? null : new Set(analysisUnit.auxiliary_paths);
  // Every batch of a unit compiles the same configs, because the core joins only
  // batches that agree on the project. One of them emits the configs.
  const contextConfigPaths = tanStackRouterConfigPaths(root, workspace, analysisUnit);
  const frameworkConfigPaths = new Set([...contextConfigPaths].filter((relative) => analysisAuxiliaryPaths?.has(relative)));
  const discoveredSourceFiles = allFiles
    .filter((file) => PARSED_EXTENSIONS.has(path.extname(file).toLowerCase()) || routeFiles.has(path.resolve(file)));
  const requestedSourceFiles = analysisUnit === null
    ? []
    : allFiles.filter((file) => analysisSourcePaths?.has(normalizeRelative(path.relative(root, file))) === true);
  const sourceFiles = [...new Set([...discoveredSourceFiles, ...requestedSourceFiles])].sort(compareUtf8);
  // Route discovery still inspects the full repository so framework detection
  // and drift diagnostics retain their repository-wide context. Collectors and
  // route graph ownership, however, must emit only the source paths assigned
  // to this unit; otherwise a chunk would either duplicate route sites or pass
  // a route file whose AST is intentionally outside its source batch.
  const outputRouteEntries = analysisUnit === null
    ? routeDiscovery.entries
    : routeDiscovery.entries.filter((entry) => analysisSourcePaths?.has(entry.relativeFile) === true);
  // Files among the routes can navigate and declare server functions without being routes.
  const routeHelpers = routeDiscovery.helpers.filter(({ relativeFile }) => analysisSourcePaths === null || analysisSourcePaths.has(relativeFile));
  const routeTree = buildRouteTree(routeDiscovery.entries, (entry) => owningPackage(workspace, entry.absoluteFile).id);
  // A framework route's identity includes the factory that declares it, so a
  // parent that another unit owns is read as context.
  const parentRoutePaths = new Set(analysisUnit?.stage === "semantic"
    ? outputRouteEntries
      .filter(isTanStackFileRoute)
      .map((entry) => routeTree.parentOf(entry).entry?.relativeFile)
      .filter((relativePath): relativePath is string => relativePath !== undefined && analysisSourcePaths?.has(relativePath) === false)
    : []);
  const astroEntries = outputRouteEntries.filter((entry) => entry.framework === "astro");
  const hasAstroSemantics = astroEntries.length > 0 && (analysisUnit === null || analysisUnit.stage === "semantic");
  const contentProjectOf = contentProjects({
    entries: routeDiscovery.entries.filter((entry) => entry.framework === "astro"),
    files: hasAstroSemantics ? allFiles.map((file) => normalizeRelative(path.relative(root, file))).sort(compareUtf8) : [],
    packages: workspace.packages,
    owner: (entry) => owningPackage(workspace, entry.absoluteFile),
    packageVersions: (owner, name) => installedVersions(workspace, owner, name),
  });
  // An `.astro` file can be in a package without pages.
  const astroFiles = (analysisUnit === null ? sourceFiles : requestedSourceFiles).filter((file) => path.extname(file).toLowerCase() === ".astro");
  const contentReaders = hasAstroSemantics ? [...astroEntries.map(({ absoluteFile }) => absoluteFile), ...astroFiles] : [];
  const contentConfigPaths = [...new Set(contentReaders.map((file) => owningPackage(workspace, file)))]
    .flatMap((owner) => contentProjectOf(owner).configPath ?? [])
    // Every batch of a unit compiles the same files.
    .filter((relativePath) => analysisUnit === null || analysisUnit.context_paths.includes(relativePath));
  const frameworkContextPaths = new Set([...frameworkConfigPaths, ...parentRoutePaths, ...contentConfigPaths]);
  // Parse repository-owned JSON/JSONC without executing it, retain only
  // repository-relative TypeScript 7 `paths` mappings, and feed the normalized
  // allowlist into the worker-owned compiler config. Deprecated `baseUrl` is
  // intentionally not applied.
  progress.start("source_preparation", { source_files: sourceFiles.length });
  progress.start("module_resolver_initialization", { inventory_files: allFiles.length });
  const resolver = await ModuleResolver.create(workspace, allFiles);
  progress.complete("module_resolver_initialization", { inventory_files: allFiles.length });
  // Read every TS/JS input once, then expose only those bytes through the
  // compiler's virtual filesystem. The native compiler never receives the
  // repository path, raw project config, node_modules, or package metadata.
  const sourceCache = new Map<string, string | null>();
  const compilerSources = new Map<string, string>();
  const compilerScopePaths = analysisUnit === null ? null : compilerScope(analysisUnit, contextConfigPaths);
  const compilerFiles = sourceFiles.filter((file) => {
    if (!TYPESCRIPT_SOURCE_EXTENSIONS.has(path.extname(file).toLowerCase())) return false;
    if (compilerScopePaths === null) return true;
    const relative = normalizeRelative(path.relative(root, file));
    return compilerScopePaths.has(relative) || frameworkContextPaths.has(relative);
  });
  const scanFiles = analysisUnit === null
    ? sourceFiles
    : sourceFiles.filter((file) => {
      const relative = normalizeRelative(path.relative(root, file));
      return analysisSourcePaths?.has(relative) === true || analysisAuxiliaryPaths?.has(relative) === true;
    });
  const styleFiles = allFiles.filter((file) => (
    isStyleFile(file)
    && !routeFiles.has(path.resolve(file))
    && (analysisAuxiliaryPaths?.has(normalizeRelative(path.relative(root, file))) ?? true)
  ));
  const inventoriedFiles = [...scanFiles, ...await stylesNamingOtherFiles(root, styleFiles)];
  const availableCompilerPaths = new Set(sourceFiles
    .filter((file) => TYPESCRIPT_SOURCE_EXTENSIONS.has(path.extname(file).toLowerCase()))
    .map((file) => normalizeRelative(path.relative(root, file))));
  // Each confined read performs a realpath check followed by the actual file
  // read. Bound the fan-out so large repositories do not serialize tens of
  // thousands of independent filesystem round trips or exhaust descriptors.
  const precompilerExtractions = new Map<string, ReturnType<typeof extractDependencies>>();
  const analysisHashByPath = new Map<string, string>();
  const scannedCodeTokensByPath = new Map<string, readonly TypeScriptSyntaxToken[]>();
  const typeScriptPathRequests: TypeScriptPathRequest[] = [];
  // The files whose dependency sites this unit extracts. They need their tokens
  // for that, so they are always scanned.
  const sitePaths = analysisUnit === null ? null : new Set([...analysisUnit.source_paths, ...analysisUnit.auxiliary_paths]);
  const preextractCompilerSource = (absolute: string, relative: string, source: string): ReturnType<typeof extractDependencies> => {
    const shared = scanCache<PreextractedSource>("source", [relative, source]);
    const contextOnly = sitePaths?.has(relative) === false;
    const preextractAndShare = (): PreextractedSource => {
      const { codeTokens, ...preextracted } = preextractSource(absolute, relative, source);
      if (!contextOnly) scannedCodeTokensByPath.set(relative, codeTokens);
      shared.write(preextracted);
      return preextracted;
    };
    const { extraction, analysisHash, specifiers } = (contextOnly ? shared.read() : undefined) ?? preextractAndShare();
    precompilerExtractions.set(relative, extraction);
    analysisHashByPath.set(relative, analysisHash);
    for (const specifier of specifiers) typeScriptPathRequests.push({ sourceFile: absolute, specifier });
    return extraction;
  };
  progress.start("source_read", {
    compiler_files: compilerFiles.length,
    context_source_files: compilerFiles.length,
  });
  if (analysisUnit === null) {
    await readSources(root, compilerFiles, sourceCache, compilerSources, (completedFiles) => {
      progress.checkpoint("source_read", { completed_files: completedFiles, compiler_files: compilerFiles.length });
    });
    progress.complete("source_read", { compiler_files: compilerFiles.length });
  } else {
    const pathToFile = new Map(sourceFiles.map((file) => [normalizeRelative(path.relative(root, file)), file]));
    const pending = [...compilerFiles]
      .map((file) => normalizeRelative(path.relative(root, file)))
      .sort(compareUtf8);
    const admitted = new Set(pending);
    progress.start("syntax_preextraction", { compiler_files: compilerFiles.length, context_source_files: compilerFiles.length });
    let extractedFiles = 0;
    while (pending.length > 0) {
      const batchPaths = pending.splice(0, SOURCE_READ_CONCURRENCY);
      const batch = batchPaths.map((relative) => pathToFile.get(relative)!);
      const sources = await readUtf8Batch(root, batch);
      for (let index = 0; index < batch.length; index += 1) {
        const file = batch[index]!;
        const relative = batchPaths[index]!;
        const source = sources[index] ?? null;
        sourceCache.set(path.resolve(file), source);
        if (source === null) continue;
        compilerSources.set(relative, source);
        const absolute = path.join(root, ...relative.split("/"));
        const extraction = preextractCompilerSource(absolute, relative, source);
        extractedFiles += 1;
        if (analysisUnit.stage === "syntax") continue;
        for (const dependency of extraction.dependencies) {
          for (const target of await resolver.compilerTargetsOf(dependency, absolute, owningPackage(workspace, file))) {
            if (target.kind !== "file") continue;
            const targetRelative = normalizeRelative(path.relative(root, target.absolutePath));
            if (!availableCompilerPaths.has(targetRelative) || admitted.has(targetRelative)) continue;
            admitted.add(targetRelative);
            pending.push(targetRelative);
          }
        }
      }
      pending.sort(compareUtf8);
      progress.checkpoint("source_read", {
        completed_files: extractedFiles,
        compiler_files: admitted.size,
        context_source_files: admitted.size,
      });
      progress.checkpoint("syntax_preextraction", {
        completed_files: extractedFiles,
        compiler_files: admitted.size,
        context_source_files: admitted.size,
      });
    }
    progress.complete("source_read", { compiler_files: compilerSources.size, context_source_files: compilerSources.size });
  }
  if (analysisUnit === null) {
    progress.start("syntax_preextraction", { compiler_files: compilerSources.size });
    let extractedFiles = 0;
    const extractionProgressInterval = Math.max(1, Math.ceil(compilerSources.size / 256));
    for (const [relative, source] of compilerSources) {
      const absolute = path.join(root, ...relative.split("/"));
      preextractCompilerSource(absolute, relative, source);
      extractedFiles += 1;
      if (extractedFiles % extractionProgressInterval === 0 || extractedFiles === compilerSources.size) {
        progress.checkpoint("syntax_preextraction", {
          completed_files: extractedFiles,
          compiler_files: compilerSources.size,
        });
      }
    }
  }
  progress.complete("syntax_preextraction", {
    compiler_files: compilerSources.size,
    path_requests: typeScriptPathRequests.length,
  });
  progress.complete("source_preparation", {
    compiler_files: compilerSources.size,
    source_files: sourceFiles.length,
  });
  let astSelection: TypeScriptAstSelection | null = null;
  if (analysisUnit !== null) {
    progress.start("typescript_ast_selection", {
      context_source_files: compilerSources.size,
      owned_source_files: analysisUnit.source_paths.length,
      analysis_stage: analysisUnit.stage,
    });
    astSelection = await selectTypeScriptAstPaths(
      root,
      workspace,
      compilerSources,
      new Set([...analysisUnit.source_paths, ...frameworkConfigPaths]),
      new Set([...parentRoutePaths, ...contentConfigPaths]),
      resolver,
      precompilerExtractions,
      progress,
      analysisUnit.stage === "semantic",
    );
    progress.start("typescript_context_rebuild", {
      context_source_files: compilerSources.size,
      owned_source_files: analysisUnit.source_paths.length,
      ast_source_files: astSelection.paths.size,
      context_target_files: astSelection.contextTargetFiles,
      ast_selection_truncated: astSelection.truncated,
      analysis_stage: analysisUnit.stage,
    });
  }
  const moduleRequests = analysisUnit?.stage === "syntax" ? [] : externalDeclarationRequests(root, compilerSources, precompilerExtractions);
  const externalDeclarations = analysisUnit?.stage === "syntax"
    ? { files: new Map(), paths: {}, issues: [], bytes: 0 }
    : await loadExternalDeclarations(root, resolver, moduleRequests);
  for (const issue of externalDeclarations.issues) {
    graph.addDiagnostic({
      severity: "info", code: "web.external_declaration_incomplete",
      message: `External declaration context is incomplete for ${issue.path}: ${issue.reason}`,
      path: null, profile_id: PROFILE_ID,
      properties: {
        typescript_dependency_issue: true,
        diagnostic_category: "type_information_unavailable",
        reason: issue.reason,
        declaration_path: issue.path,
        ...(issue.specifier === undefined ? {} : { module_specifier: issue.specifier }),
      },
    });
  }
  const jsonModules = analysisUnit?.stage === "syntax" ? new Map<string, string>() : await readJsonModules(root, await importedJsonFiles(root, resolver, workspace, compilerSources, precompilerExtractions));
  const staticCompilerConfig = await resolver.compilerConfigFor(
    typeScriptPathRequests,
    analysisUnit?.stage === "syntax" ? [] : compilerModuleRequests(root, compilerSources, precompilerExtractions),
  );
  const astroSources = new Map<string, string>();
  if (hasAstroSemantics) {
    await readSources(root, scanFiles.filter((file) => path.extname(file).toLowerCase() === ".astro"), sourceCache, astroSources);
  }
  const nativeTypeScript = await analyzeTypeScriptProject(
    compilerSources,
    { ...staticCompilerConfig, paths: { ...externalDeclarations.paths, ...staticCompilerConfig.paths } },
    progress,
    {
      externalDeclarations: externalDeclarations.files,
      jsonModules,
      moduleExportPaths: frameworkExportPaths(outputRouteEntries, astroSources),
      frameworkContextPaths,
      deferDependencyValidation: true,
      scanCache,
      keptCompiler,
      ...(analysisUnit === null ? {} : {
        sourcePaths: new Set(analysisUnit.source_paths),
        astPaths: astSelection!.paths,
        definitionPaths: astSelection!.definitionPaths,
        astSelectionTruncated: astSelection!.truncated,
        stage: analysisUnit.stage,
      }),
    },
  );
  nativeTypeScript.project.semanticIssues += externalDeclarations.issues.length;
  if (analysisUnit !== null) {
    progress.complete("typescript_context_rebuild", {
      context_source_files: compilerSources.size,
      owned_source_files: analysisUnit.source_paths.length,
      ast_source_files: nativeTypeScript.astRetainedSourceFiles,
      ast_source_bytes: nativeTypeScript.astRetainedSourceBytes,
      context_target_files: astSelection!.contextTargetFiles,
      ast_selection_truncated: nativeTypeScript.astSelectionTruncated,
      analysis_stage: analysisUnit.stage,
    });
  }
  if (analysisUnit?.stage === "semantic" && nativeTypeScript.astSelectionTruncated) {
    graph.addDiagnostic({
      severity: "warning",
      code: "web.typescript_ast_selection_truncated",
      message: `TypeScript semantic AST context exceeded the bounded selection limit (${MAX_TYPESCRIPT_AST_SOURCE_FILES} source files); semantic completeness was withheld`,
      path: null,
      profile_id: PROFILE_ID,
      properties: { typescript_definition_issue: true },
    });
  }
  if (analysisUnit !== null) {
    // Semantic definitions can point at a dependency-project declaration that
    // is outside the unit's own source_paths. Create nodes for the complete
    // compiler context without opening coverage or dependency sites; the
    // projection below retains only context targets and the owned source
    // batch. This preserves the compiler's full project identity space while
    // keeping emitted ownership bounded.
    for (const relative of compilerSources.keys()) {
      graph.fileNode(path.resolve(root, ...relative.split("/")));
    }
  }
  for (const issue of resolver.configIssues()) {
    recordSkippedInterpretation(graph, root, issue.path);
    graph.addDiagnostic({
      severity: "warning",
      code: "web.static_config_unresolved",
      message: issue.reason,
      path: issue.path,
      profile_id: PROFILE_ID,
    });
  }
  for (const issue of resolver.baseUrlIssues()) {
    graph.addDiagnostic({
      severity: "info",
      code: "web.static_config_runtime_ignored",
      message: issue.reason,
      path: issue.path,
      profile_id: PROFILE_ID,
    });
  }
  /** By importing file and module specifier. */
  const tanStackModuleFiles = new Map<string, string | null>();
  const resolveReference = createModuleReferenceResolver(allFiles);
  progress.start("syntax_dependency_resolution", { source_files: inventoriedFiles.length });
  for (const file of inventoriedFiles) {
    const relative = normalizeRelative(path.relative(root, file));
    const generated = /^routeTree\.gen\./u.test(path.basename(file));
    const node = graph.fileNode(file, generated);
    const owner = owningPackage(workspace, file);
    const ownerNode = graph.nodes.get(owner.id) ?? graph.addPackageNode(owner);
    graph.structureEdge(ownerNode, node, "contains", sourceEvidence(relative, "filesystem-inventory"), generated);
    const coverage = graph.ensureCoverage(node, relative);
    const extension = path.extname(file).toLowerCase();
    if (!PARSED_EXTENSIONS.has(extension)) {
      const routeEntries = routeEntriesByFile.get(path.resolve(file)) ?? [];
      // Static metadata assets contain no source-level module syntax. Other
      // configured route suffixes may contain arbitrary project-defined
      // languages, so retaining only the route edge would falsely claim a
      // syntax-complete dependency inventory.
      if (routeEntries.length > 0 && routeEntries.every((entry) => entry.entryKind === "static-metadata")) continue;
      const frameworks = [...new Set(routeEntries.map((entry) => entry.framework))].sort().join(",");
      const detail = `extension=${extension || "<none>"};frameworks=${frameworks || "unknown"}`;
      coverage.expected_sites += 1;
      coverage.skipped_sites += 1;
      coverage.skip_reason = "unsupported_file_kind";
      graph.addDiagnostic({
        severity: "warning",
        code: "web.unsupported_file_kind",
        properties: { diagnostic_category: "unsupported_file_kind", extension, frameworks },
        message: `Dependency inventory for ${relative} was skipped because ${extension || "its extension"} is not supported (${frameworks || "unknown framework"})`,
        path: relative,
        profile_id: PROFILE_ID,
        evidence: [sourceEvidence(relative, "route-source-inventory", detail)],
      });
      continue;
    }
    const cachedSource = sourceCache.get(path.resolve(file));
    const source = cachedSource === undefined ? await readUtf8(root, file) : cachedSource;
    if (source === null) {
      coverage.expected_sites += 1;
      coverage.skipped_sites += 1;
      graph.dependency(
        node,
        {
          kind: "unreadable_source",
          edgeKind: "imports",
          specifier: relative,
          evidence: sourceEvidence(relative, "filesystem-inventory", "skipped=unreadable_source"),
        },
        { status: "unresolved", precision: "heuristic", targets: [], reason: "source_read_failed" },
        generated,
      );
      graph.addDiagnostic({
        severity: "error",
        code: "web.file_read_failed",
        message: `Could not read ${relative}`,
        path: relative,
        profile_id: PROFILE_ID,
      });
      continue;
    }
    node.properties.content_hash = contentHash(source);
    node.properties.analysis_hash = analysisHashByPath.get(relative) ?? analysisContentHash(source, relative);
    const typeOnlyRanges = nativeTypeScript.typeOnlyDependencyRanges.get(relative) ?? [];
    const commentDependencies = nativeTypeScript.commentDependencies.get(relative) ?? [];
    const cachedExtraction = typeOnlyRanges.length + commentDependencies.length === 0 ? precompilerExtractions.get(relative) : undefined;
    const extraction = cachedExtraction
      ?? extractDependencies(file, relative, source, typeOnlyRanges, scannedCodeTokensByPath.get(relative), commentDependencies);
    if (extraction.fallbackReason) {
      graph.addDiagnostic({
        severity: "warning",
        code: "web.astro_compiler_fallback",
        message: `Astro compiler could not provide a reliable frontmatter span; tokenizer fallback used: ${extraction.fallbackReason}`,
        path: relative,
        profile_id: PROFILE_ID,
        evidence: [sourceEvidence(relative, "astro-frontmatter-tokenizer", "precision=heuristic")],
      });
    }
    for (const error of extraction.parseErrors) {
      coverage.unsupported_syntax += 1;
      graph.addDiagnostic({
        severity: "warning",
        code: "web.unsupported_syntax",
        message: error.message,
        path: relative,
        profile_id: PROFILE_ID,
        evidence: [error.evidence],
      });
    }
    for (const diagnostic of nativeTypeScript.get(relative) ?? []) {
      coverage.unsupported_syntax += 1;
      graph.addDiagnostic({
        severity: "warning",
        code: "web.unsupported_syntax",
        message: `TypeScript native parser TS${diagnostic.code}: ${diagnostic.message}`,
        path: relative,
        profile_id: PROFILE_ID,
        evidence: [syntaxEvidence(source, relative, diagnostic.startOffset, diagnostic.endOffset)],
      });
    }
    const isTanStackFile = tanStackDependency(owner) !== null;
    const references = extractModuleReferences(file, relative, source, scannedCodeTokensByPath.get(relative));
    const sites = await Promise.all([
      ...extraction.dependencies.map((dependency) => resolver.resolveSites(dependency, file, owner)),
      ...references.map(async (dependency) => {
        const resolution = await resolveReference(dependency, file, (specifier) => resolver.resolve({ ...dependency, specifier }, file, owner));
        return resolution === null ? [] : [{ dependency, resolution }];
      }),
    ]);
    for (const { dependency, resolution: resolved } of sites.flat()) {
      const resolution = dependency.precisionHint && resolved.precision === "exact"
        ? { ...resolved, precision: "heuristic" as const, reason: resolved.reason ?? "astro_compiler_tokenizer_fallback" }
        : resolved;
      graph.dependency(node, dependency, resolution, generated);
      graph.countSite(relative, resolution.status);
      // A `require` of the same specifier can lead to another file.
      if (isTanStackFile && STATIC_MODULE_KINDS.has(dependency.kind)) tanStackModuleFiles.set(`${relative}\0${dependency.specifier}`, onlyFile(root, resolution));
    }
  }
  progress.complete("syntax_dependency_resolution", { source_files: inventoriedFiles.length });

  progress.start("typescript_semantic_refinement", {
    dependency_sites: nativeTypeScript.dependencyGraph.sites.length,
  });
  for (const issue of nativeTypeScript.definitionGraph.issues) {
    graph.addDiagnostic({
      severity: "warning",
      code: `web.${issue.code}`,
      message: issue.message.length <= 2_048 ? issue.message : `${issue.message.slice(0, 2_047)}…`,
      path: issue.relativePath,
      profile_id: PROFILE_ID,
      properties: { typescript_definition_issue: true },
      ...(issue.relativePath === null ? {} : {
        evidence: [sourceEvidence(
          issue.relativePath,
          "typescript-native-typechecker",
          `definition_graph_issue=${issue.code};fatal=${String(issue.fatal)}`,
        )],
      }),
    });
  }
  for (const issue of nativeTypeScript.dependencyGraph.issues) {
    graph.addDiagnostic({
      severity: "warning",
      code: `web.${issue.code}`,
      message: issue.message.length <= 2_048 ? issue.message : `${issue.message.slice(0, 2_047)}…`,
      path: issue.relativePath,
      profile_id: PROFILE_ID,
      properties: { typescript_dependency_issue: true },
      ...(issue.relativePath === null ? {} : {
        evidence: [sourceEvidence(
          issue.relativePath,
          "typescript-native-typechecker",
          `dependency_graph_issue=${issue.code};fatal=${String(issue.fatal)}`,
        )],
      }),
    });
  }
  let semanticGraphEmitted = false;
  if (nativeTypeScript.project.definitionGraphStatus === "ready") {
    try {
      nativeTypeScript.dependencyGraph = await refineTypeScriptDependencyDelta(
        nativeTypeScript.dependencyGraph,
        nativeTypeScript.definitionGraph,
        resolver,
        workspace,
        root,
        compilerSources,
        buildTypeScriptDependencyValidationSources(compilerSources, nativeTypeScript),
        new Set(allFiles.map((file) => normalizeRelative(path.relative(root, file)))),
        jsonModules,
        scannedCodeTokensByPath,
      );
      scannedCodeTokensByPath.clear();
      addFileTargets(graph, root, nativeTypeScript.dependencyGraph);
      const counts = graph.mergeTypeScriptSemanticGraph(
        nativeTypeScript.definitionGraph,
        nativeTypeScript.dependencyGraph,
        compilerSources,
        // Framework collectors look definitions up across the whole context.
        outputRouteEntries.length > 0 || frameworkConfigPaths.size > 0 ? null : sitePaths,
      );
      if (analysisUnit !== null) {
        // The bounded compiler context can still produce a declaration target
        // from a repository file that was reached through module resolution
        // but was not included in context_paths by an older scheduler.  Add
        // only that file node as a witness for semantic validation.  It has
        // no coverage and receives no contains edge; ownership remains with
        // the source batch that contains the file.
        const repositoryPaths = new Set(allFiles.map((file) => normalizeRelative(path.relative(root, file))));
        const ownedPaths = new Set(analysisUnit.source_paths);
        for (const node of graph.nodes.values()) {
          if (node.kind !== "symbol" && node.kind !== "type") continue;
          const sourcePath = node.properties.source_path;
          if (typeof sourcePath !== "string" || ownedPaths.has(sourcePath) || !repositoryPaths.has(sourcePath)) continue;
          graph.fileNode(path.resolve(root, ...sourcePath.split("/")));
        }
      }
      nativeTypeScript.project.semanticNodes = counts.nodes;
      nativeTypeScript.project.semanticRelations = counts.relations;
      nativeTypeScript.project.semanticSites = counts.sites;
      nativeTypeScript.project.semanticCallSites = counts.calls;
      semanticGraphEmitted = true;
    } catch (error) {
      nativeTypeScript.project.definitionGraphStatus = "failed";
      nativeTypeScript.project.semanticNodes = 0;
      nativeTypeScript.project.semanticRelations = 0;
      nativeTypeScript.project.semanticSites = 0;
      nativeTypeScript.project.semanticCallSites = 0;
      nativeTypeScript.project.semanticIssues += 1;
      graph.addDiagnostic({
        severity: "warning",
        code: "web.typescript_semantic_delta_discarded",
        message: `TypeScript semantic graph was discarded atomically after contract validation failed; syntax graph output was preserved: ${error instanceof Error ? error.message : String(error)}`.slice(0, 2_048),
        path: null,
        profile_id: PROFILE_ID,
        properties: { typescript_definition_issue: true },
      });
    }
  } else {
    nativeTypeScript.project.semanticNodes = 0;
    nativeTypeScript.project.semanticRelations = 0;
    nativeTypeScript.project.semanticSites = 0;
    nativeTypeScript.project.semanticCallSites = 0;
  }
  progress.complete("typescript_semantic_refinement", {
    dependency_sites: nativeTypeScript.dependencyGraph.sites.length,
    semantic_graph_emitted: semanticGraphEmitted,
  });

  const ownerForPath = (relativePath: string): PackageRecord => owningPackage(workspace, path.resolve(root, relativePath));
  const frameworkSourceFiles = new Map([
    ...nativeTypeScript.semanticSourceFiles,
    ...[...nativeTypeScript.frameworkContextSourceFiles].filter(([relativePath]) => frameworkConfigPaths.has(relativePath)),
  ]);
  const tanstackRouteFiles = tanStackRouteFiles([...outputRouteEntries, ...routeHelpers], routeDiscovery.virtualRouteSources, frameworkSourceFiles, ownerForPath);
  // What this scan or unit emits, and what the repository as a whole uses.
  const outputFrameworks = new Set([...outputRouteEntries.map((entry) => entry.framework), ...tanstackRouteFiles.keys()]);
  const detectedFrameworks = [...new Set([...routeDiscovery.frameworks, ...outputFrameworks])].sort(compareUtf8);
  progress.start("framework_semantic", { frameworks: detectedFrameworks.length });
  const frameworkCounts = { nodes: 0, sites: 0, edges: 0 };
  const emittedFrameworks = new Set<string>();
  const frameworkIssues = new Map<string, Set<string>>();
  let frameworkAttempted = false;
  const markFrameworkIssue = (framework: string, reason: string): void => {
    const reasons = frameworkIssues.get(framework) ?? new Set<string>();
    reasons.add(reason.slice(0, 512));
    frameworkIssues.set(framework, reasons);
  };
  const mergeFrameworkResult = (
    framework: string,
    result: { delta: FrameworkSemanticDelta; diagnostics: Array<Omit<Diagnostic, "id">> },
  ): void => {
    const counts = graph.mergeFrameworkSemanticGraph(result.delta);
    frameworkCounts.nodes += counts.nodes;
    frameworkCounts.sites += counts.sites;
    frameworkCounts.edges += counts.edges;
    for (const site of result.delta.sites) {
      if (site.resolution_status === "unresolved") {
        markFrameworkIssue(framework, `unresolved:${site.reason ?? "framework_target_unresolved"}`);
      }
    }
    for (const diagnostic of result.diagnostics) {
      graph.addDiagnostic(diagnostic);
      if (diagnostic.properties?.framework_semantic_issue === true) {
        markFrameworkIssue(framework, `diagnostic:${diagnostic.code}`);
      }
    }
    emittedFrameworks.add(framework);
  };
  const nextEntries = outputRouteEntries.filter((entry) => entry.framework === "next");
  if (nextEntries.length > 0) {
    frameworkAttempted = true;
    if (semanticGraphEmitted && nativeTypeScript.project.definitionGraphStatus === "ready") {
      try {
        const result = collectNextSemanticDelta({
          entries: nextEntries,
          repositoryEntries: routeDiscovery.entries,
          sources: compilerSources,
          sourceFiles: nativeTypeScript.semanticSourceFiles,
          definitions: nativeTypeScript.definitionGraph,
          dependencies: nativeTypeScript.dependencyGraph,
          definitionNode: (key) => graph.typeScriptDefinitionNode(key),
          fileNode: (relativePath) => graph.fileNodeByRelativePath(relativePath),
          owner: (entry) => owningPackage(workspace, entry.absoluteFile),
          unknownTarget: () => graph.unknownNode(),
        });
        mergeFrameworkResult("next", result);
      } catch (error) {
        markFrameworkIssue("next", "collector_delta_discarded");
        graph.addDiagnostic({
          severity: "warning",
          code: "web.next_semantic_delta_discarded",
          message: `Next.js framework semantic graph was discarded atomically after contract validation failed; syntax and TypeScript semantic graphs were preserved: ${error instanceof Error ? error.message : String(error)}`.slice(0, 2_048),
          path: null,
          profile_id: PROFILE_ID,
          properties: { framework_semantic_issue: true },
        });
      }
    } else {
      markFrameworkIssue("next", "typescript_definition_graph_unavailable");
      graph.addDiagnostic({
        severity: "warning",
        code: "web.next_semantic_typechecker_unavailable",
        message: "Next.js framework semantic graph was not emitted because the canonical TypeScript definition graph was unavailable",
        path: null,
        profile_id: PROFILE_ID,
        properties: { framework_semantic_issue: true },
      });
    }
  }
  if (hasAstroSemantics) {
    frameworkAttempted = true;
    try {
      const result = await collectAstroSemanticDelta({
        root,
        entries: astroEntries,
        sources: astroSources,
        scriptSources: compilerSources,
        definitions: nativeTypeScript.definitionGraph,
        dependencies: nativeTypeScript.dependencyGraph,
        definitionNode: (key) => graph.typeScriptDefinitionNode(key),
        fileNode: (relativePath) => graph.fileNode(path.resolve(root, relativePath)),
        ensureFileCoverage: (relativePath) => {
          // The inventory of the sources leaves images out.
          const isOwnImage = isSvgFile(relativePath) && (analysisAuxiliaryPaths?.has(relativePath) ?? true);
          if (isOwnImage) graph.ensureCoverage(graph.fileNode(path.resolve(root, relativePath)), relativePath);
          return graph.files.has(relativePath);
        },
        owner: (entry) => owningPackage(workspace, entry.absoluteFile),
        ownerForPath,
        collectionFiles: (relativePath) => collectionFiles(contentProjectOf(ownerForPath(relativePath)), nativeTypeScript.frameworkContextSourceFiles),
        resolveImport: async (relativePath, dependency) => {
          const absoluteFile = path.resolve(root, relativePath);
          return await resolver.resolve(dependency, absoluteFile, owningPackage(workspace, absoluteFile));
        },
        targetNode: (target) => graph.targetNode(target),
        unknownTarget: () => graph.unknownNode(),
      });
      mergeFrameworkResult("astro", result);
    } catch (error) {
      markFrameworkIssue("astro", "collector_delta_discarded");
      graph.addDiagnostic({
        severity: "warning",
        code: "web.astro_semantic_delta_discarded",
        message: `Astro framework semantic graph was discarded atomically after contract validation failed; syntax and TypeScript semantic graphs were preserved: ${error instanceof Error ? error.message : String(error)}`.slice(0, 2_048),
        path: null,
        profile_id: PROFILE_ID,
        properties: { framework_semantic_issue: true },
      });
    }
  }
  let discoveredFiles: ReadonlySet<string> | undefined;
  const tanStackSemanticInput = {
    repositoryEntries: routeDiscovery.entries,
    routeTree,
    virtualRouteSources: routeDiscovery.virtualRouteSources,
    routeHelpers,
    contextSourceFiles: nativeTypeScript.frameworkContextSourceFiles,
    sources: compilerSources,
    definitions: nativeTypeScript.definitionGraph,
    definitionNode: (key: string) => graph.typeScriptDefinitionNode(key),
    fileNode: (relativePath: string) => graph.fileNodeByRelativePath(relativePath),
    repositoryFileNode: (relativePath: string) => {
      const absolute = path.resolve(root, relativePath);
      discoveredFiles ??= new Set(allFiles.map((file) => path.resolve(file)));
      return discoveredFiles.has(absolute) ? graph.fileNode(absolute) : null;
    },
    dependencies: nativeTypeScript.dependencyGraph,
    moduleFile: (relativePath: string, specifier: string) => {
      const file = tanStackModuleFiles.get(`${relativePath}\0${specifier}`);
      return file ? implementationFile(file, compilerSources) : viteOnlyFile(relativePath, specifier, compilerSources);
    },
    ownerForPath,
    unknownTarget: () => graph.unknownNode(),
  };
  const tanstackRouterEntries = outputRouteEntries.filter((entry) => entry.framework === "tanstack-router");
  const tanstackRouterFiles = tanstackRouteFiles.get("tanstack-router");
  if (tanstackRouterFiles !== undefined) {
    frameworkAttempted = true;
    if (semanticGraphEmitted && nativeTypeScript.project.definitionGraphStatus === "ready") {
      try {
        const result = collectTanStackRouterSemanticDelta({
          ...tanStackSemanticInput,
          entries: tanstackRouterEntries,
          framework: "tanstack-router",
          routeFiles: tanstackRouterFiles,
          sourceFiles: frameworkSourceFiles,
        });
        mergeFrameworkResult("tanstack-router", result);
      } catch (error) {
        markFrameworkIssue("tanstack-router", "collector_delta_discarded");
        graph.addDiagnostic({
          severity: "warning",
          code: "web.tanstack_router_semantic_delta_discarded",
          message: `TanStack Router framework semantic graph was discarded atomically after contract validation failed; syntax and TypeScript semantic graphs were preserved: ${error instanceof Error ? error.message : String(error)}`.slice(0, 2_048),
          path: null,
          profile_id: PROFILE_ID,
          properties: { framework_semantic_issue: true },
        });
      }
    } else {
      markFrameworkIssue("tanstack-router", "typescript_definition_graph_unavailable");
      graph.addDiagnostic({
        severity: "warning",
        code: "web.tanstack_router_semantic_typechecker_unavailable",
        message: "TanStack Router framework semantic graph was not emitted because the canonical TypeScript definition graph was unavailable",
        path: null,
        profile_id: PROFILE_ID,
        properties: { framework_semantic_issue: true },
      });
    }
  }
  const tanstackStartEntries = outputRouteEntries.filter((entry) => entry.framework === "tanstack-start");
  const tanstackStartFiles = tanstackRouteFiles.get("tanstack-start");
  if (tanstackStartFiles !== undefined) {
    frameworkAttempted = true;
    if (semanticGraphEmitted && nativeTypeScript.project.definitionGraphStatus === "ready") {
      try {
        const result = collectTanStackStartSemanticDelta({
          ...tanStackSemanticInput,
          entries: tanstackStartEntries,
          framework: "tanstack-start",
          routeFiles: tanstackStartFiles,
          packageVersions: (owner, name) => installedVersions(workspace, owner, name),
          sourceFiles: nativeTypeScript.semanticSourceFiles,
        });
        mergeFrameworkResult("tanstack-start", result);
      } catch (error) {
        markFrameworkIssue("tanstack-start", "collector_delta_discarded");
        graph.addDiagnostic({
          severity: "warning",
          code: "web.tanstack_start_semantic_delta_discarded",
          message: `TanStack Start framework semantic graph was discarded atomically after contract validation failed; syntax and TypeScript semantic graphs were preserved: ${error instanceof Error ? error.message : String(error)}`.slice(0, 2_048),
          path: null,
          profile_id: PROFILE_ID,
          properties: { framework_semantic_issue: true },
        });
      }
    } else {
      markFrameworkIssue("tanstack-start", "typescript_definition_graph_unavailable");
      graph.addDiagnostic({
        severity: "warning",
        code: "web.tanstack_start_semantic_typechecker_unavailable",
        message: "TanStack Start framework semantic graph was not emitted because the canonical TypeScript definition graph was unavailable",
        path: null,
        profile_id: PROFILE_ID,
        properties: { framework_semantic_issue: true },
      });
    }
  }
  // Apart from the parents of file routes, a batch builds route nodes only for its
  // own routes, so it cannot relate a link to the route of another batch.
  if (analysisUnit !== null && analysisUnit.chunk_count > 1) {
    for (const framework of detectedFrameworks) markFrameworkIssue(framework, "relations_between_source_batches_not_emitted");
  }
  const emitted = [...emittedFrameworks].sort(compareUtf8);
  const typeScriptPrerequisiteReady = semanticGraphEmitted
    && nativeTypeScript.project.definitionGraphStatus === "ready"
    && nativeTypeScript.project.semanticIssues === 0
    && nativeTypeScript.project.semanticDiagnostics === 0
    && nativeTypeScript.project.emittedSemanticDiagnostics === 0;
  const frameworkSemantic: ScanModel["frameworkSemantic"] = {
    status: emitted.length > 0 ? "emitted" : frameworkAttempted ? "discarded" : "not-emitted",
    ...frameworkCounts,
    emittedFrameworks: emitted,
    pendingFrameworks: detectedFrameworks.filter((framework) => !emittedFrameworks.has(framework)),
    ...buildFrameworkCompleteness(
      detectedFrameworks,
      emittedFrameworks,
      frameworkIssues,
      typeScriptPrerequisiteReady,
    ),
  };
  progress.complete("framework_semantic", {
    emitted_frameworks: frameworkSemantic.emittedFrameworks.length,
    frameworks: detectedFrameworks.length,
  });
  progress.start("graph_finalize");

  const routeNodeIdOf = (entry: RouteEntry): string => graph.routeNodeId(entry, owningPackage(workspace, entry.absoluteFile));
  const firstEntryByRouteNode = (entries: readonly RouteEntry[]): Map<string, RouteEntry> => {
    const first = new Map<string, RouteEntry>();
    for (const entry of entries) {
      const id = routeNodeIdOf(entry);
      const current = first.get(id);
      if (current === undefined || compareRouteSource(entry, current) < 0) first.set(id, entry);
    }
    return first;
  };
  // Choose each route node's source_path from the repository-wide entries, not
  // only this analysis unit's, so units that share a route emit identical nodes.
  const routeSourceEntries = firstEntryByRouteNode(routeDiscovery.entries);
  const routeNodeFor = (entry: RouteEntry): GraphNode => {
    const owner = owningPackage(workspace, entry.absoluteFile);
    const sourceEntry = routeSourceEntries.get(graph.routeNodeId(entry, owner)) ?? entry;
    return graph.routeNode(entry, owner, sourceEntry.relativeFile);
  };
  // Routes without a route ID share a node when their URLs are equal. One entry
  // draws the parent edge of a node, so units do not repeat it with other evidence.
  const hasParentNode = (entry: RouteEntry): boolean => {
    const parent = routeTree.parentOf(entry).entry;
    return parent !== null && routeNodeIdOf(parent) !== routeNodeIdOf(entry);
  };
  const routeChildEntries = firstEntryByRouteNode(routeDiscovery.entries.filter(hasParentNode));
  for (const entry of outputRouteEntries) {
    const fileNode = graph.fileNode(entry.absoluteFile, entry.generated);
    const coverage = graph.ensureCoverage(fileNode, entry.relativeFile);
    const owner = owningPackage(workspace, entry.absoluteFile);
    const routeNode = routeNodeFor(entry);
    const resolution: Resolution = {
      status: "resolved",
      precision: entry.isGuess || (!entry.generated && entry.framework === "astro") ? "heuristic" : "exact",
      targets: [{ kind: "workspace_package", package: owner }],
      reason: null,
    };
    const routeRaw = { kind: "route_entry", edgeKind: "reexports" as const, specifier: entry.pattern, evidence: entry.evidence };
    const siteId = stableId("site", {
      repository: workspace.repositoryIdentity,
      source: fileNode.id,
      kind: "route_entry",
      framework: entry.framework,
      pattern: entry.pattern,
      profile: LOGICAL_PROFILE_ID,
      path: entry.relativeFile,
      entry_kind: entry.entryKind,
    });
    const addedRouteSite = graph.addSite({
      id: siteId,
      source: fileNode.id,
      kind: "route_entry",
      specifier: entry.pattern,
      resolution_status: "resolved",
      target_ids: [routeNode.id],
      profile_id: PROFILE_ID,
      condition: WEB_CONDITION,
      precision: resolution.precision,
      reason: null,
      evidence: [routeRaw.evidence],
    });
    graph.addEdge({
      id: stableId("edge", { repository: workspace.repositoryIdentity, source: fileNode.id, target: routeNode.id, kind: "route_entry", profile: LOGICAL_PROFILE_ID, site: siteId }),
      source: fileNode.id,
      target: routeNode.id,
      kind: "route_entry",
      site_id: siteId,
      phase: "source",
      environment: preferredWebEnvironment("server"),
      profile_id: PROFILE_ID,
      condition: WEB_CONDITION,
      resolution_status: "resolved",
      precision: resolution.precision,
      generated: entry.generated,
      evidence: [entry.evidence],
    });
    if (addedRouteSite) graph.countSite(entry.relativeFile, "resolved");
    if (routeChildEntries.get(routeNode.id) === entry) {
      graph.structureEdge(routeNode, routeNodeFor(routeTree.parentOf(entry).entry!), "parent_route", entry.evidence);
    }
  }

  for (const drift of routeDiscovery.drifts) {
    graph.addDiagnostic({
      severity: "warning",
      code: "web.tanstack_route_tree_drift",
      message: `Generated route tree drift in ${drift.package.name}; missing=[${drift.missingFromGenerated.join(", ")}], generated-only=[${drift.onlyGenerated.join(", ")}]`,
      path: drift.evidence[0]?.path ?? drift.package.relativePath,
      profile_id: PROFILE_ID,
      evidence: drift.evidence,
    });
  }
  for (const config of configFiles(allFiles, root)) {
    graph.addDiagnostic({
      severity: "info",
      code: "web.executable_config_not_executed",
      message: `Safe scan did not execute ${config}; only filesystem and literal source evidence was used`,
      path: config,
      profile_id: PROFILE_ID,
    });
  }
  for (const local of await localTypeScriptVersion(workspace)) {
    graph.addDiagnostic({
      severity: "info",
      code: "web.project_typescript_not_loaded",
      message: `Detected project-local TypeScript ${local.version} in ${local.package.name} from ${local.source}; safe scan used bundled TypeScript ${ts.version}`,
      path: local.package.manifestPath,
      profile_id: PROFILE_ID,
    });
  }
  for (const diagnostic of nativeTypeScript.semanticDiagnostics) {
    const source = diagnostic.relativePath === null ? null : compilerSources.get(diagnostic.relativePath) ?? null;
    const specifier = missingModuleSpecifier(diagnostic.code, diagnostic.message);
    graph.addDiagnostic({
      severity: "info",
      code: "web.typescript_semantic_scaffold_diagnostic",
      message: `Isolated analysis environment (not the project typecheck), TypeScript TS${diagnostic.code}: ${diagnostic.message}`,
      properties: {
        diagnostic_category: "analysis_environment",
        analysis_environment: "isolated-virtual",
        project_typecheck: false,
        ...(specifier === null ? {} : { module_specifier: specifier }),
      },
      path: diagnostic.relativePath,
      profile_id: PROFILE_ID,
      ...(source === null || diagnostic.relativePath === null ? {} : {
        evidence: [semanticEvidence(
          source,
          diagnostic.relativePath,
          diagnostic.startOffset,
          diagnostic.endOffset,
        )],
      }),
    });
  }
  if (nativeTypeScript.project.semanticDiagnostics > nativeTypeScript.project.emittedSemanticDiagnostics) {
    graph.addDiagnostic({
      severity: "info",
      code: "web.typescript_semantic_scaffold_diagnostics_truncated",
      message: `Isolated analysis environment: retained ${nativeTypeScript.project.emittedSemanticDiagnostics} of ${nativeTypeScript.project.semanticDiagnostics} diagnostics; omitted ${nativeTypeScript.project.semanticDiagnostics - nativeTypeScript.project.emittedSemanticDiagnostics}`,
      properties: { diagnostic_category: "analysis_environment", analysis_environment: "isolated-virtual", project_typecheck: false, omitted_diagnostics: nativeTypeScript.project.semanticDiagnostics - nativeTypeScript.project.emittedSemanticDiagnostics },
      path: null,
      profile_id: PROFILE_ID,
    });
  }

  if (analysisUnit?.stage === "syntax") {
    await readAnalysisFileWitnesses(root, graph.nodes.values(), compilerSources);
  }
  if (analysisUnit !== null) hydrateAnalysisFileWitnesses(graph.nodes.values(), compilerSources, analysisHashByPath);
  const files = [...graph.files.values()].sort((left, right) => compareUtf8(left.path, right.path));
  const sites = [...graph.sites.values()].sort(compareById);
  const coverageStats = coverageStatistics(files, sites);
  const { counts, unsupportedSyntax, skipped } = coverageStats;
  const projectCodeExecuted = false;
  const reasons: string[] = [];
  if (counts.unresolved > 0) reasons.push("unresolved_dependency_sites");
  if (unsupportedSyntax > 0) reasons.push("unsupported_syntax");
  if (skipped > 0) reasons.push("skipped_sites");
  if (files.some((file) => file.skip_reason === "unsupported_file_kind")) reasons.push("unsupported_file_kind");
  if (nativeTypeScript.project.definitionGraphStatus === "failed") reasons.push("typescript_definition_graph_failure");
  else if (nativeTypeScript.project.semanticIssues > 0) reasons.push("typescript_definition_graph_incomplete");
  if (!semanticGraphEmitted) reasons.push("typescript_semantic_graph_not_emitted");
  if (nativeTypeScript.project.semanticDiagnostics > 0) reasons.push("typescript_semantic_diagnostics_present");
  if (nativeTypeScript.project.emittedSemanticDiagnostics > 0) reasons.push("typescript_emitted_semantic_diagnostics_present");
  if (frameworkSemantic.completionStatus === "incomplete") reasons.push("framework_semantic_incomplete");
  const syntaxComplete = unsupportedSyntax === 0 && skipped === 0;
  const semanticComplete = syntaxComplete
    && counts.unresolved === 0
    && !projectCodeExecuted
    && semanticGraphEmitted
    && nativeTypeScript.project.definitionGraphStatus === "ready"
    && nativeTypeScript.project.semanticIssues === 0
    && nativeTypeScript.project.semanticDiagnostics === 0
    && nativeTypeScript.project.emittedSemanticDiagnostics === 0
    && frameworkSemantic.completionStatus !== "incomplete";
  const model: ScanModel = {
    nodes: [...graph.nodes.values()].sort(compareById),
    sites,
    edges: [...graph.edges.values()].sort(compareById),
    diagnostics: [...graph.diagnostics.values()].sort(compareById),
    files,
    coverage: {
      ...baseCoverage(files, sites, coverageStats, projectCodeExecuted),
      completeness: [
        ...(syntaxComplete ? ["syntax-complete"] : []),
        ...(semanticComplete ? ["semantic-complete"] : []),
      ],
      reasons: reasons.sort(compareUtf8),
    },
    repositoryIdentity: workspace.repositoryIdentity,
    packageManager: workspace.manager,
    lockfile: workspace.lockfile,
    detectedFrameworks,
    typeScriptProject: nativeTypeScript.project,
    frameworkSemantic,
  };
  const projectedModel = analysisUnit === null
    ? model
    : {
      ...reflectUnresolvedMetadata(projectAnalysisUnitModel(model, analysisUnit, outputFrameworks), workspace, resolver, analysisUnit),
      ...(analysisUnit.witness_line_bytes === undefined
        ? {}
        : { readWitness: readWitnessProperties(workspace, analysisUnit) }),
    };
  progress.complete("graph_finalize", {
    dependency_sites: projectedModel.coverage.dependency_sites,
    files_analyzed: projectedModel.coverage.files_analyzed,
  });
  return projectedModel;
}

/**
 * What the run read, for its checkpoint key: every run reports the
 * `node_modules` paths it probed; a semantic run reports the lockfile facts
 * it read and their projection; a syntax run answers the projections core
 * asks for on behalf of the semantic checkpoints of the same unit.
 */
function readWitnessProperties(workspace: Workspace, request: AnalysisUnitRequest): Record<string, string> {
  const recorder = workspace.lockfileReads;
  const probes = nodeModulesProbes(workspace.root);
  const queries = request.lockfile_projection_queries;
  return {
    ...(probes === null ? {} : {
      web_node_modules_probes: JSON.stringify(probes),
      web_node_modules_reads: JSON.stringify(nodeModulesReads(workspace.root, probes)),
    }),
    ...(request.stage === "semantic" ? semanticLockfileReads(recorder) : {}),
    ...(queries === undefined ? {} : {
      web_lockfile_projections: JSON.stringify(queries.map((query) => recorder.projection(query))),
    }),
  };
}

/**
 * A semantic run that hit a file system error other than absence may have
 * missed a file that exists; without its lockfile reads it is not stored.
 */
function semanticLockfileReads(recorder: Workspace["lockfileReads"]): Record<string, string> {
  if (hadUnexpectedFailure()) return {};
  const reads = recorder.reads();
  return { web_lockfile_reads: JSON.stringify(reads), web_lockfile_projection: recorder.projection(reads) };
}

function isJsonFile(target: ResolvedTarget): target is Extract<ResolvedTarget, { kind: "file" }> {
  return target.kind === "file" && target.absolutePath.endsWith(".json");
}

/** The modules that a source names, in JSDoc too. An import with a `resolution-mode` attribute can lead to another file. */
function moduleRequestsOf(source: string, relative: string, text: string, { dependencies } = extractDependencies(source, relative, text)): ResolutionRequest[] {
  const inComments = jsdocModules(relative, text).map((specifier) => ({ kind: "import_type", specifier, literal: true, typeOnly: true }));
  const requests = [...dependencies, ...inComments];
  if (!text.includes("resolution-mode")) return requests;
  return requests.flatMap((request) => [request, { ...request, resolutionMode: "import" as const }, { ...request, resolutionMode: "require" as const }]);
}

/** The JSON files that the sources import. An alias or a map such as `exports` can name one without its extension. */
async function importedJsonFiles(
  root: string,
  resolver: ModuleResolver,
  workspace: Workspace,
  sources: ReadonlyMap<string, string>,
  extractions: ReadonlyMap<string, ReturnType<typeof extractDependencies>>,
): Promise<string[]> {
  const files = new Set<string>();
  for (const [relative, text] of sources) {
    const source = path.join(root, ...relative.split("/"));
    for (const request of moduleRequestsOf(source, relative, text, extractions.get(relative))) {
      const { targets } = await resolver.resolve({ ...request, useTypesCondition: true }, source, owningPackage(workspace, source));
      for (const { absolutePath } of targets.filter(isJsonFile)) files.add(absolutePath);
    }
  }
  return [...files].sort(compareUtf8);
}

/** The contents of the files for the compiler. A file that is too large, nested too deeply, or not valid gets no type. */
async function readJsonModules(root: string, files: readonly string[]): Promise<Map<string, string>> {
  const modules = new Map<string, string>();
  let remainingBytes = MAX_JSON_MODULES_BYTES;
  // The configuration of the worker takes the place of the root `tsconfig.json`.
  for (const file of files.filter((candidate) => candidate !== path.join(root, "tsconfig.json"))) {
    const maxBytes = Math.min(MAX_JSON_MODULE_BYTES, remainingBytes);
    const source = await readUtf8Within(root, file, maxBytes);
    const text = source === null ? null : normalizedJson(source, maxBytes);
    if (text === null) continue;
    remainingBytes -= Buffer.byteLength(text, "utf8");
    modules.set(normalizeRelative(path.relative(root, file)), text);
  }
  return modules;
}

function isNestedWithin(value: unknown, depth: number): boolean {
  if (typeof value !== "object" || value === null) return true;
  return depth > 0 && Object.values(value).every((item) => isNestedWithin(item, depth - 1));
}

/**
 * Writes the value again, so that the depth also holds for the text, such as
 * with a key that occurs twice. A number such as `1e20` makes it longer.
 */
function normalizedJson(text: string, maxBytes: number): string | null {
  try {
    const value: unknown = JSON.parse(text);
    if (!isNestedWithin(value, MAX_JSON_MODULE_DEPTH)) return null;
    const normalized = JSON.stringify(value);
    return Buffer.byteLength(normalized, "utf8") <= maxBytes ? normalized : null;
  } catch {
    return null;
  }
}

/** Reads files and keeps the text in the cache, and by path in the repository when there is one. */
async function readSources(
  root: string,
  files: readonly string[],
  sourceCache: Map<string, string | null>,
  sourcesByPath: Map<string, string>,
  onProgress: (completedFiles: number) => void = () => {},
): Promise<void> {
  for (let offset = 0; offset < files.length; offset += SOURCE_READ_CONCURRENCY) {
    const batch = files.slice(offset, offset + SOURCE_READ_CONCURRENCY);
    for (const [index, source] of (await readUtf8Batch(root, batch)).entries()) {
      const file = batch[index]!;
      sourceCache.set(path.resolve(file), source);
      if (source !== null) sourcesByPath.set(normalizeRelative(path.relative(root, file)), source);
    }
    onProgress(offset + batch.length);
  }
}

async function readUtf8Batch(root: string, files: readonly string[]): Promise<Array<string | null>> {
  return Promise.all(files.map(async (file) => await readUtf8(root, file)));
}
