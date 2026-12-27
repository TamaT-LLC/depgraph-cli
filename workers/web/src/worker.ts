import { readFile, realpath, stat } from "node:fs/promises";
import path from "node:path";
import { createInterface } from "node:readline";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { inventoryFiles, inventoryFilesFromManifest, readUtf8, startReadRecords } from "./fs";
import { stableId } from "./ids";
import {
  analysisUnitLogicalProfileId,
  analysisUnitProfileId,
  protocolLineBytes,
  readAnalysisUnitRequest,
  withReadWitness,
  validateAnalysisUnitForRoot,
  type AnalysisUnitRequest,
} from "./analysis-unit";
import {
  deltaEventsFor,
  IncrementalFallbackError,
  parseWorkerDeltaRequest,
  semanticNoopDeltaEventsFor,
} from "./incremental";
import {
  frameworkSemanticProfileProperties,
  WEB_FRAMEWORK_SEMANTIC_PROFILE_PROPERTIES,
  WEB_SEMANTIC_RELEASE_CAPABILITIES,
} from "./framework-semantic";
import { StderrProgressReporter } from "./progress";
import { exitWorkerAfterFlushing, writeNdjsonEvents } from "./worker-exit";
import { openScanCache } from "./scan-cache";
import { scan } from "./scanner";
import {
  TYPESCRIPT_COMPILER_PROFILE_PROPERTIES,
  TYPESCRIPT_COMPILER_VERSION,
  TypeScriptProjectError,
  type KeptCompiler,
} from "./typescript-compiler";
import {
  ADAPTER,
  ADAPTER_VERSION,
  BASE_PROFILE_ID,
  setActiveProfileIds,
  PROFILE_ID,
  WEB_ENVIRONMENTS,
  PROTOCOL_VERSION,
  type CommonEvent,
  type ProtocolEvent,
  type ScanModel,
} from "./types";

interface Options {
  root: string;
  scanId: string;
  deltaRequest: string | null;
  inventoryFile: string | null;
  analysisUnitFile: string | null;
}

interface VersionOptions {
  version: true;
}

class UsageError extends Error {}

function typeScriptProfileProperties(
  project: ScanModel["typeScriptProject"] | null,
  failure: TypeScriptProjectError | null = null,
): Record<string, string> {
  if (project === null) {
    return {
      ...TYPESCRIPT_COMPILER_PROFILE_PROPERTIES,
      typescript_project_model_status: "failed",
      typescript_typechecker_status: "failed",
      typescript_definition_graph_status: "failed",
      typescript_project_model_failure_reason: failure?.reason ?? "compiler_protocol_failure",
      typescript_project_root_files: "0",
      typescript_program_files: "0",
      typescript_static_config_files: "0",
      typescript_path_mappings: "0",
      typescript_standard_library_files: "0",
      typescript_typechecker_queries: "0",
      typescript_semantic_diagnostics: "0",
      typescript_emitted_semantic_diagnostics: "0",
      typescript_semantic_node_count: "0",
      typescript_semantic_relation_count: "0",
      typescript_semantic_site_count: "0",
      typescript_semantic_call_site_count: "0",
      typescript_semantic_issue_count: "0",
    };
  }
  return {
    ...TYPESCRIPT_COMPILER_PROFILE_PROPERTIES,
    typescript_typechecker_status: project.definitionGraphStatus === "ready"
      ? "definition-import-type-call-graph-emitted"
      : "definition-import-type-call-graph-discarded",
    typescript_definition_graph_status: project.definitionGraphStatus,
    typescript_project_model_failure_reason: "none",
    typescript_project_root_files: String(project.rootFiles),
    typescript_program_files: String(project.programFiles),
    typescript_static_config_files: String(project.staticConfigFiles),
    typescript_path_mappings: String(project.pathMappings),
    typescript_standard_library_files: String(project.standardLibraryFiles),
    typescript_typechecker_queries: String(project.typeCheckerQueries),
    typescript_semantic_diagnostics: String(project.semanticDiagnostics),
    typescript_emitted_semantic_diagnostics: String(project.emittedSemanticDiagnostics),
    typescript_semantic_node_count: String(project.semanticNodes),
    typescript_semantic_relation_count: String(project.semanticRelations),
    typescript_semantic_site_count: String(project.semanticSites),
    typescript_semantic_call_site_count: String(project.semanticCallSites),
    typescript_semantic_issue_count: String(project.semanticIssues),
  };
}

function parseArgs(args: string[]): Options | VersionOptions {
  if (args.length === 1 && (args[0] === "--version" || args[0] === "-V")) return { version: true };
  let root: string | null = null;
  let scanId: string | null = null;
  let deltaRequest: string | null = null;
  let inventoryFile: string | null = null;
  let analysisUnitFile: string | null = null;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (argument === "--root") {
      const value = args[index + 1];
      if (!value) throw new UsageError("--root requires a path");
      root = value;
      index += 1;
    } else if (argument === "--scan-id") {
      const value = args[index + 1];
      if (!value) throw new UsageError("--scan-id requires a non-empty identifier");
      scanId = value;
      index += 1;
    } else if (argument === "--delta-request") {
      const value = args[index + 1];
      if (!value) throw new UsageError("--delta-request requires a path");
      deltaRequest = path.resolve(value);
      index += 1;
    } else if (argument === "--inventory-file") {
      const value = args[index + 1];
      if (!value) throw new UsageError("--inventory-file requires a path");
      inventoryFile = path.resolve(value);
      index += 1;
    } else if (argument === "--analysis-unit") {
      const value = args[index + 1];
      if (!value) throw new UsageError("--analysis-unit requires a path");
      analysisUnitFile = path.resolve(value);
      index += 1;
    } else if (argument === "--help" || argument === "-h") {
      throw new UsageError(
        "usage: depgraph-web-worker --root <path> --scan-id <id> [--inventory-file <path>] [--analysis-unit <path>] [--delta-request <path>]",
      );
    } else {
      throw new UsageError(`unknown argument: ${argument ?? ""}`);
    }
  }
  if (!root || !scanId) {
    throw new UsageError(
      "usage: depgraph-web-worker --root <path> --scan-id <id> [--inventory-file <path>] [--analysis-unit <path>] [--delta-request <path>]",
    );
  }
  return { root: path.resolve(root), scanId, deltaRequest, inventoryFile, analysisUnitFile };
}

function analysisProfileProperties(request: AnalysisUnitRequest | null): Record<string, string> {
  if (request === null) return {};
  return {
    analysis_base_profile_id: BASE_PROFILE_ID,
    analysis_logical_profile_id: analysisUnitLogicalProfileId(request, BASE_PROFILE_ID),
    analysis_unit_contract: request.contract_version,
    analysis_unit_id: request.unit_id,
    analysis_unit_root: request.unit_root,
    analysis_stage: request.stage,
    analysis_chunk_id: request.chunk_id,
    analysis_chunk_index: String(request.chunk_index),
    analysis_chunk_count: String(request.chunk_count),
    analysis_context_fingerprint: request.context_fingerprint,
    analysis_source_path_count: String(request.source_paths.length),
    analysis_context_path_count: String(request.context_paths.length),
  };
}

function* eventsFor(
  model: ScanModel,
  root: string,
  scanId: string,
  analysisUnit: AnalysisUnitRequest | null = null,
): Generator<ProtocolEvent> {
  const common = commonEvents(scanId);
  const started = {
    ...common("scan_started"),
    root,
    project_code_executed: false,
    safe_mode: true,
  };
  const profile = {
    ...common("profile_declared"),
    profile: {
      id: PROFILE_ID,
      language: "web",
      toolchain: `typescript ${TYPESCRIPT_COMPILER_VERSION}`,
      command: "scan",
      target: `web:${WEB_ENVIRONMENTS.join(",")}`,
      features: model.detectedFrameworks,
      environment: { mode: "production", environments: WEB_ENVIRONMENTS },
      properties: {
        module_resolution: "static-safe",
        package_manager: model.packageManager,
        lockfile: model.lockfile ?? "",
        ...frameworkSemanticProfileProperties(model.frameworkSemantic),
        ...typeScriptProfileProperties(model.typeScriptProject),
        ...analysisProfileProperties(analysisUnit),
        project_code_executed: "false",
      },
    },
  };
  yield started;
  // The rest of the stream is measured in a pass that keeps nothing, so a
  // read witness can be fitted without holding every event.
  const otherBytes = () =>
    protocolLineBytes(started) + streamBytes(remainingEventsFor(model, commonEvents(scanId, profile.seq)));
  yield fittedProfile(profile, model.readWitness, analysisUnit, otherBytes);
  yield* remainingEventsFor(model, common);
}

function commonEvents(scanId: string, seq = 0): (event: string) => CommonEvent {
  return (event) => ({
    event,
    protocol_version: PROTOCOL_VERSION,
    scan_id: scanId,
    adapter: ADAPTER,
    adapter_version: ADAPTER_VERSION,
    seq: ++seq,
  });
}

function streamBytes(events: Iterable<unknown>): number {
  let total = 0;
  for (const event of events) total += protocolLineBytes(event);
  return total;
}

/** A read witness is only reported when the request names the protocol limits it must fit. */
function fittedProfile<Event extends Parameters<typeof withReadWitness>[0]>(
  profile: Event,
  witness: Record<string, string> | undefined,
  request: AnalysisUnitRequest | null,
  otherBytes: () => number,
): Event {
  if (witness === undefined || request === null) return profile;
  return withReadWitness(profile, witness, request, otherBytes());
}

function* remainingEventsFor(model: ScanModel, common: (event: string) => CommonEvent): Generator<ProtocolEvent> {
  yield* mapped(model.nodes, (node) => ({ ...common("node_upsert"), node }));
  yield* mapped(model.sites, (site) => ({ ...common("dependency_site"), site }));
  yield* mapped(model.edges, (edge) => ({ ...common("edge_upsert"), edge }));
  yield* mapped(model.diagnostics, (diagnostic) => ({ ...common("diagnostic"), diagnostic }));
  yield* mapped(model.files, (file) => fileCompleted(common("file_completed"), file));
  yield { ...common("profile_completed"), profile_id: PROFILE_ID, coverage: model.coverage };
  yield { ...common("scan_completed"), coverage: model.coverage };
}

function* mapped<Item, Result>(items: Iterable<Item>, map: (item: Item) => Result): Generator<Result> {
  for (const item of items) yield map(item);
}

function fileCompleted(common: CommonEvent, file: ScanModel["files"][number]): ProtocolEvent {
  return {
    ...common,
    path: file.path,
    discovered_sites: file.expected_sites,
    emitted_sites: file.produced_sites,
    skipped_sites: file.skipped_sites,
    skipped: file.skipped_sites > 0,
    reason: file.skipped_sites > 0 ? file.skip_reason ?? "file_or_site_skipped" : null,
  };
}

function failureEventsFor(
  root: string,
  scanId: string,
  failure: TypeScriptProjectError,
  analysisUnit: AnalysisUnitRequest | null = null,
): ProtocolEvent[] {
  const common = commonEvents(scanId);
  const coverage = {
    profiles: 1,
    files_discovered: 0,
    files_analyzed: 0,
    files_skipped: 0,
    dependency_sites: 0,
    resolved: 0,
    candidates: 0,
    external: 0,
    unresolved: 0,
    unsupported_syntax: 0,
    project_code_executed: false,
    completeness: [],
    reasons: ["typescript_project_model_failure", failure.reason],
  };
  return [
    {
      ...common("scan_started"),
      root,
      project_code_executed: false,
      safe_mode: true,
    },
    {
      ...common("profile_declared"),
      profile: {
        id: PROFILE_ID,
        language: "web",
        toolchain: `typescript ${TYPESCRIPT_COMPILER_VERSION}`,
        command: "scan",
        target: `web:${WEB_ENVIRONMENTS.join(",")}`,
        features: [],
        environment: { mode: "production", environments: WEB_ENVIRONMENTS },
        properties: {
          module_resolution: "static-safe",
          package_manager: "unknown",
          lockfile: "",
          ...WEB_FRAMEWORK_SEMANTIC_PROFILE_PROPERTIES,
          ...typeScriptProfileProperties(null, failure),
          ...analysisProfileProperties(analysisUnit),
          project_code_executed: "false",
        },
      },
    },
    {
      ...common("diagnostic"),
      diagnostic: {
        id: stableId("diagnostic", {
          profile: PROFILE_ID,
          code: "web.typescript_project_model_failed",
          reason: failure.reason,
        }),
        severity: "error",
        code: "web.typescript_project_model_failed",
        message: `Bundled TypeScript project model failed: ${failure.reason}`,
        path: null,
        profile_id: PROFILE_ID,
      },
    },
    { ...common("profile_completed"), profile_id: PROFILE_ID, coverage },
    { ...common("scan_completed"), coverage },
  ];
}

async function writeEvents(events: Iterable<unknown>): Promise<void> {
  await writeNdjsonEvents(events);
}

async function main(args: string[], keptCompiler?: KeptCompiler): Promise<void> {
  let options: Options | VersionOptions;
  try {
    options = parseArgs(args);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 2;
    return;
  }
  if ("version" in options) {
    process.stdout.write(
      `depgraph-web-worker ${ADAPTER_VERSION} (protocol ${PROTOCOL_VERSION}; typescript ${TYPESCRIPT_COMPILER_VERSION}; capabilities ${WEB_SEMANTIC_RELEASE_CAPABILITIES.join(",")})\n`,
    );
    return;
  }
  let root: string | null = null;
  let analysisUnit: AnalysisUnitRequest | null = null;
  try {
    root = await realpath(options.root);
    if (!(await stat(root)).isDirectory()) throw new Error(`root is not a directory: ${root}`);
    if (options.analysisUnitFile !== null) {
      analysisUnit = await readAnalysisUnitRequest(options.analysisUnitFile);
      if (options.deltaRequest !== null) throw new UsageError("--analysis-unit cannot be combined with --delta-request");
      setActiveProfileIds(
        analysisUnitProfileId(analysisUnit, BASE_PROFILE_ID),
        analysisUnitLogicalProfileId(analysisUnit, BASE_PROFILE_ID),
      );
    } else {
      setActiveProfileIds(BASE_PROFILE_ID);
    }
    const deltaRequest = options.deltaRequest === null
      ? null
      : parseWorkerDeltaRequest(
        JSON.parse(await readFile(options.deltaRequest, "utf8")) as unknown,
        options.scanId,
      );
    if (deltaRequest?.analysis_mode === "semantic_noop") {
      const changedPath = deltaRequest.changes[0]?.new_path;
      const source = changedPath === undefined
        ? null
        : await readUtf8(root, path.join(root, changedPath));
      if (source === null) {
        throw new IncrementalFallbackError("changed file could not be read safely");
      }
      await writeEvents(semanticNoopDeltaEventsFor(source, deltaRequest));
      process.stderr.write(
        "depgraph-web-worker: 1 file, semantic no-op delta mode, project code executed=false\n",
      );
      return;
    }
    const progress = new StderrProgressReporter();
    progress.start("filesystem_inventory");
    const inventory = options.inventoryFile === null
      ? await inventoryFiles(root)
      : await inventoryFilesFromManifest(root, options.inventoryFile);
    progress.complete("filesystem_inventory", {
      inventory_files: inventory.files.length,
      inventory_issues: inventory.issues.length,
    });
    if (analysisUnit !== null) await validateAnalysisUnitForRoot(root, inventory.files, analysisUnit);
    const model = await scan(
      root, inventory.files, inventory.issues, progress, analysisUnit,
      openScanCache(process.env.DEPGRAPH_WEB_SCAN_CACHE), keptCompiler,
    );
    await writeEvents(deltaRequest === null
      ? eventsFor(model, root, options.scanId, analysisUnit)
      : deltaEventsFor(model, deltaRequest));
    process.stderr.write(
      `depgraph-web-worker: ${model.coverage.files_analyzed} files, ${model.coverage.dependency_sites} sites, ${deltaRequest === null ? "full" : "delta"} mode, project code executed=false\n`,
    );
  } catch (error) {
    if (error instanceof IncrementalFallbackError) {
      process.stderr.write(`depgraph-web-worker: incremental fallback required: ${error.message}\n`);
      process.exitCode = 75;
    } else if (error instanceof TypeScriptProjectError && root !== null) {
      await writeEvents(failureEventsFor(root, options.scanId, error, analysisUnit)).catch(() => undefined);
      process.stderr.write(`depgraph-web-worker: ${error.message}\n`);
      await exitWorkerAfterFlushing(error.exitCode);
    } else {
      process.stderr.write(`depgraph-web-worker: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`);
    }
    process.exitCode = error instanceof TypeScriptProjectError ? error.exitCode : 3;
  }
}

/** Core sets it to `stdin` when it may ask the worker for more units after the first. */
const UNIT_REQUESTS_ENV = "DEPGRAPH_ANALYSIS_UNIT_REQUESTS";
/** Ends the output of a unit, on both stdout and stderr, when the worker waits for the next one. */
const UNIT_FINISHED_LINE = "{\"analysis_unit_finished\":true}\n";

function unitArguments(request: string): string[] {
  const { analysis_unit: unit, inventory_file: inventory } = JSON.parse(request) as Record<string, unknown>;
  if (typeof unit !== "string" || typeof inventory !== "string") {
    throw new UsageError("an analysis unit request names its unit and its inventory");
  }
  return ["--analysis-unit", unit, "--inventory-file", inventory];
}

/** V8 only offers its collector to a context that is made after this flag. */
function garbageCollector(): () => void {
  setFlagsFromString("--expose-gc");
  return runInNewContext("gc") as () => void;
}

/**
 * Runs one unit after another, so the units share a compiler that already
 * knows most of their files. It ends with the first unit that fails, like a
 * worker for a single unit.
 */
async function runUnits(firstArgs: string[]): Promise<void> {
  const keptCompiler: KeptCompiler = { open: null };
  const collectGarbage = garbageCollector();
  const runUnit = async (unitArgs: string[]): Promise<void> => {
    startReadRecords();
    await main(unitArgs, keptCompiler);
    if (process.exitCode !== undefined) await exitWorkerAfterFlushing(Number(process.exitCode));
    process.stdout.write(UNIT_FINISHED_LINE);
    process.stderr.write(UNIT_FINISHED_LINE);
    // V8 would let the heap grow by what the unit leaves behind, unit after
    // unit. Core reads the output in the meantime.
    collectGarbage();
  };
  await runUnit(firstArgs);
  for await (const request of createInterface({ input: process.stdin })) {
    // The later value of an argument counts.
    await runUnit([...firstArgs, ...unitArguments(request)]);
  }
  await exitWorkerAfterFlushing(0);
}

const args = process.argv.slice(2);
if (process.env[UNIT_REQUESTS_ENV] === "stdin" && args.includes("--analysis-unit")) await runUnits(args);
else await main(args);
