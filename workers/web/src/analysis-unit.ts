import { createHash } from "node:crypto";
import { readFile, realpath, stat } from "node:fs/promises";
import path from "node:path";
import { isStyleFile } from "./style-files";
import { isMetadataConfig } from "./config-files";
import { isSvgFile, isTypeScriptConfigPath, normalizeRelative, WEB_SOURCE_EXTENSIONS } from "./fs";
import { type LockfileReads, parseLockfileProjectionQueries } from "./lockfile-witness";
import { compareUtf8 } from "./types";

/** Request contract negotiated by the core for bounded Web source batches. */
export const ANALYSIS_UNIT_CONTRACT_VERSION = "depgraph-analysis-unit-v2" as const;
export const ANALYSIS_SOURCE_BATCH_CAPABILITY = "analysis-source-batch-v1" as const;

export type AnalysisUnitStage = "syntax" | "semantic";

export interface AnalysisUnitRequest {
  contract_version: typeof ANALYSIS_UNIT_CONTRACT_VERSION;
  unit_id: string;
  adapter: "web";
  unit_root: string;
  source_paths: string[];
  stage: AnalysisUnitStage;
  context_paths: string[];
  chunk_id: string;
  chunk_index: number;
  chunk_count: number;
  /** Metadata owned by this chunk (manifests, configs, and lockfiles). */
  auxiliary_paths: string[];
  /** Digest of the complete compiler input closure, supplied by core. */
  context_fingerprint: string;
  /**
   * Lockfile read sets of earlier semantic runs whose projection over this
   * workspace core needs to validate a checkpoint. Sent only to a worker with
   * the lockfile witness capability.
   */
  lockfile_projection_queries?: LockfileReads[];
  /**
   * The protocol line limit core enforces, sent when core keys checkpoints by
   * what the run read. Only then does the run report its read witness, and
   * only the parts that keep the profile event within this limit.
   */
  witness_line_bytes?: number;
  /** The protocol output limit core enforces, sent with `witness_line_bytes`. */
  witness_stream_bytes?: number;
}

const MAX_REQUEST_BYTES = 4 * 1024 * 1024;
const MAX_PATH_CHARS = 4_096;
const MAX_ID_CHARS = 4_096;
// Core currently serializes this field as a bare lower-case SHA-256 digest;
// accept the prefixed spelling too so direct callers using the protocol's
// common fingerprint notation remain compatible.
const SHA256 = /^(?:[0-9a-f]{64}|sha256:[0-9a-f]{64})$/u;

// The core Web inventory also assigns Vue and Svelte source files to this
// adapter. They are retained as bounded, explicitly incomplete inputs here;
// the current parser can still account for their file coverage without
// pretending to extract TypeScript dependencies from them.
const ANALYSIS_UNIT_SOURCE_EXTENSIONS = new Set([
  ...WEB_SOURCE_EXTENSIONS,
  ".vue",
  ".svelte",
]);

const ANALYSIS_AUXILIARY_BASENAMES = new Set([
  "package.json",
  "pnpm-workspace.yaml",
  "pnpm-workspace.yml",
  "pnpm-lock.yaml",
  "yarn.lock",
  ".pnp.data.json",
  ".pnp.cjs",
  "bun.lock",
  "bun.lockb",
  "package-lock.json",
  "npm-shrinkwrap.json",
]);

/** A file that the worker covers without reading dependencies from it. */
function isResourceFile(relativePath: string): boolean {
  return isStyleFile(relativePath) || isSvgFile(relativePath);
}

function isAnalysisAuxiliaryPath(relativePath: string): boolean {
  const basename = path.basename(relativePath);
  return ANALYSIS_AUXILIARY_BASENAMES.has(basename)
    || isTypeScriptConfigPath(relativePath)
    || isResourceFile(relativePath)
    || isMetadataConfig(basename);
}

const WORKSPACE_MANIFEST_BASENAMES = new Set(["package.json", "pnpm-workspace.yaml", "pnpm-workspace.yml"]);

function isAncestorWorkspaceManifest(relativePath: string, unitRoot: string): boolean {
  const directory = path.posix.dirname(relativePath.replaceAll("\\", "/"));
  if (unitRoot === "." || path.posix.relative(directory, unitRoot).split("/").includes("..")) return false;
  return WORKSPACE_MANIFEST_BASENAMES.has(path.basename(relativePath));
}

/**
 * Lockfiles and TypeScript configs that units share. One that no unit's root
 * contains is assigned to one of the units that read it.
 */
function isSharedStaticMetadata(relativePath: string): boolean {
  const basename = path.basename(relativePath);
  return isTypeScriptConfigPath(relativePath)
    || (ANALYSIS_AUXILIARY_BASENAMES.has(basename) && !WORKSPACE_MANIFEST_BASENAMES.has(basename));
}

/** Profile identity is scoped to one source chunk and stage. */
export function analysisUnitProfileId(
  request: Pick<AnalysisUnitRequest, "unit_id" | "stage" | "chunk_id" | "chunk_index" | "chunk_count">,
  baseProfileId: string,
): string {
  const identity = JSON.stringify({
    base_profile: baseProfileId,
    contract_version: ANALYSIS_UNIT_CONTRACT_VERSION,
    stage: request.stage,
    unit_id: request.unit_id,
    chunk_id: request.chunk_id,
    chunk_index: request.chunk_index,
    chunk_count: request.chunk_count,
  });
  return `profile:sha256:${createHash("sha256").update(identity, "utf8").digest("hex")}`;
}

/** Structural graph identity is shared by all chunks in one unit/stage. */
export function analysisUnitLogicalProfileId(
  request: Pick<AnalysisUnitRequest, "unit_id" | "stage">,
  baseProfileId: string,
): string {
  const identity = JSON.stringify({
    base_profile: baseProfileId,
    contract_version: ANALYSIS_UNIT_CONTRACT_VERSION,
    stage: request.stage,
    unit_id: request.unit_id,
  });
  return `profile:sha256:${createHash("sha256").update(identity, "utf8").digest("hex")}`;
}

export function isCanonicalRepositoryPath(value: string, allowRoot = false): boolean {
  const portable = value.replaceAll("\\", "/");
  if (portable === ".") return allowRoot;
  return portable.length > 0
    && portable.length <= MAX_PATH_CHARS
    && !portable.includes("\0")
    && !portable.startsWith("/")
    && !/^[A-Za-z]:/u.test(portable)
    && !portable.split("/").some((part) => part === "" || part === "." || part === "..");
}

function isSortedUnique(values: readonly string[]): boolean {
  for (let index = 1; index < values.length; index += 1) {
    if (compareUtf8(values[index - 1]!, values[index]!) >= 0) return false;
  }
  return true;
}

function requestRecord(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("analysis unit request must be a JSON object");
  }
  return value as Record<string, unknown>;
}

function requiredString(record: Record<string, unknown>, key: string, max = MAX_ID_CHARS): string {
  const value = record[key];
  if (typeof value !== "string" || value.length === 0 || value.length > max || /[\u0000-\u001f\u007f]/u.test(value)) {
    throw new Error(`analysis unit request ${key} is empty or exceeds its limit`);
  }
  return value;
}

function pathList(record: Record<string, unknown>, key: string, allowEmpty = true): string[] {
  const value = record[key];
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new Error(`analysis unit request ${key} must be an array of paths`);
  }
  const paths = value as string[];
  if (!allowEmpty && paths.length === 0) throw new Error(`analysis unit request ${key} must not be empty`);
  if (!isSortedUnique(paths)) throw new Error(`analysis unit request ${key} must be sorted and unique`);
  for (const item of paths) {
    if (!isCanonicalRepositoryPath(item)) throw new Error(`analysis unit request ${key} contains a non-canonical path`);
  }
  return [...paths];
}

interface ParsedAnalysisUnitIdentity {
  contract_version: typeof ANALYSIS_UNIT_CONTRACT_VERSION;
  unit_id: string;
  adapter: "web";
  unit_root: string;
  source_paths: string[];
  context_paths: string[];
  auxiliary_paths: string[];
}

function parseAnalysisUnitIdentity(record: Record<string, unknown>): ParsedAnalysisUnitIdentity {
  const contractVersion = requiredString(record, "contract_version", 128);
  if (contractVersion !== ANALYSIS_UNIT_CONTRACT_VERSION) {
    throw new Error(`analysis unit request contract version is unsupported: ${contractVersion}`);
  }
  const adapter = requiredString(record, "adapter", 32);
  if (adapter !== "web") throw new Error("analysis unit request adapter must be web");
  const unitId = requiredString(record, "unit_id");
  const unitRoot = requiredString(record, "unit_root", MAX_PATH_CHARS);
  if (!isCanonicalRepositoryPath(unitRoot, true)) throw new Error("analysis unit request unit_root is not canonical");
  return {
    contract_version: ANALYSIS_UNIT_CONTRACT_VERSION,
    unit_id: unitId,
    adapter: "web",
    unit_root: unitRoot,
    source_paths: pathList(record, "source_paths", true),
    context_paths: pathList(record, "context_paths", true),
    auxiliary_paths: pathList(record, "auxiliary_paths", true),
  };
}

function parseAnalysisUnitStage(record: Record<string, unknown>): AnalysisUnitStage {
  const stage = requiredString(record, "stage", 32);
  if (stage !== "syntax" && stage !== "semantic") throw new Error("analysis unit request stage must be syntax or semantic");
  return stage;
}

function isSafeNonNegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function requireAnalysisUnitChunkIndex(record: Record<string, unknown>): number {
  const value = record.chunk_index;
  if (!isSafeNonNegativeInteger(value)) {
    throw new Error("analysis unit request chunk_index must be a non-negative integer");
  }
  return value;
}

function requireAnalysisUnitChunkCount(record: Record<string, unknown>, chunkIndex: number): number {
  const value = record.chunk_count;
  if (!isSafeNonNegativeInteger(value) || value < 1 || chunkIndex >= value) {
    throw new Error("analysis unit request chunk_count is invalid");
  }
  return value;
}

function parseAnalysisUnitChunk(record: Record<string, unknown>): Pick<ParsedAnalysisUnitExecution, "chunk_index" | "chunk_count"> {
  const chunkIndex = requireAnalysisUnitChunkIndex(record);
  return { chunk_index: chunkIndex, chunk_count: requireAnalysisUnitChunkCount(record, chunkIndex) };
}

function parseAnalysisUnitContextFingerprint(record: Record<string, unknown>): string {
  const contextFingerprint = requiredString(record, "context_fingerprint", 128);
  if (!SHA256.test(contextFingerprint)) throw new Error("analysis unit request context_fingerprint is not sha256");
  return contextFingerprint;
}

interface ParsedAnalysisUnitExecution {
  stage: AnalysisUnitStage;
  chunk_id: string;
  chunk_index: number;
  chunk_count: number;
  context_fingerprint: string;
}

function parseAnalysisUnitExecution(record: Record<string, unknown>): ParsedAnalysisUnitExecution {
  const stage = parseAnalysisUnitStage(record);
  const chunkId = requiredString(record, "chunk_id");
  const chunk = parseAnalysisUnitChunk(record);
  return {
    stage,
    chunk_id: chunkId,
    ...chunk,
    context_fingerprint: parseAnalysisUnitContextFingerprint(record),
  };
}

function validateAnalysisUnitAuxiliaryPath(auxiliary: string, unitRoot: string): void {
  if (!isAnalysisAuxiliaryPath(auxiliary)) {
    throw new Error(`analysis unit auxiliary path ${auxiliary} is unsupported`);
  }
  if (!analysisUnitAuxiliaryPathWithinRoot(auxiliary, unitRoot)) {
    throw new Error(`analysis unit auxiliary path ${auxiliary} escapes unit_root ${unitRoot}`);
  }
}

function analysisUnitAuxiliaryPathWithinRoot(auxiliary: string, unitRoot: string): boolean {
  if (unitRoot === ".") return true;
  const unitPrefix = `${unitRoot}/`;
  return auxiliary.startsWith(unitPrefix)
    || isAncestorWorkspaceManifest(auxiliary, unitRoot)
    || isSharedStaticMetadata(auxiliary);
}

function validateAnalysisUnitAuxiliaryPaths(identity: ParsedAnalysisUnitIdentity): void {
  for (const auxiliary of identity.auxiliary_paths) validateAnalysisUnitAuxiliaryPath(auxiliary, identity.unit_root);
}

function validateAnalysisUnitSourceMembership(source: string, contextPaths: ReadonlySet<string>): void {
  if (!contextPaths.has(source)) throw new Error(`analysis unit source path ${source} is missing from context_paths`);
}

function validateAnalysisUnitSourceExtension(source: string): void {
  if (!ANALYSIS_UNIT_SOURCE_EXTENSIONS.has(path.extname(source).toLowerCase())) {
    throw new Error(`analysis unit source path ${source} is not a supported Web source`);
  }
}

function validateAnalysisUnitSourceRoot(source: string, unitRoot: string): void {
  const withinUnit = unitRoot === "." || source === unitRoot || source.startsWith(`${unitRoot}/`);
  if (!withinUnit) throw new Error(`analysis unit source path ${source} escapes unit_root ${unitRoot}`);
}

function validateAnalysisUnitSourcePaths(identity: ParsedAnalysisUnitIdentity): void {
  const contextSet = new Set(identity.context_paths);
  for (const source of identity.source_paths) {
    validateAnalysisUnitSourceMembership(source, contextSet);
    validateAnalysisUnitSourceExtension(source);
    validateAnalysisUnitSourceRoot(source, identity.unit_root);
  }
}

function validateAnalysisUnitPathScopes(identity: ParsedAnalysisUnitIdentity): void {
  validateAnalysisUnitAuxiliaryPaths(identity);
  validateAnalysisUnitSourcePaths(identity);
}

/** Parse and validate the JSON shape before the request can influence a scan. */
export function parseAnalysisUnitRequest(value: unknown): AnalysisUnitRequest {
  const record = requestRecord(value);
  const identity = parseAnalysisUnitIdentity(record);
  const execution = parseAnalysisUnitExecution(record);
  validateAnalysisUnitPathScopes(identity);
  return {
    ...identity,
    ...execution,
    ...(record.lockfile_projection_queries === undefined
      ? {}
      : { lockfile_projection_queries: parseLockfileProjectionQueries(record.lockfile_projection_queries) }),
    ...parseWitnessLimits(record),
  };
}

function parseWitnessLimits(record: Record<string, unknown>): Pick<AnalysisUnitRequest, "witness_line_bytes" | "witness_stream_bytes"> {
  if (record.witness_line_bytes === undefined && record.witness_stream_bytes === undefined) return {};
  return {
    witness_line_bytes: parseWitnessLimit(record.witness_line_bytes, "witness_line_bytes"),
    witness_stream_bytes: parseWitnessLimit(record.witness_stream_bytes, "witness_stream_bytes"),
  };
}

function parseWitnessLimit(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) throw new Error(`analysis unit request ${name} is invalid`);
  // Core passes its configured limits through; larger than JavaScript counts exactly means no limit here.
  return Math.min(value, Number.MAX_SAFE_INTEGER);
}

/** Read a bounded request file and reject trailing JSON or unknown fields. */
export async function readAnalysisUnitRequest(file: string): Promise<AnalysisUnitRequest> {
  const metadata = await stat(file);
  if (!metadata.isFile() || metadata.size > MAX_REQUEST_BYTES) {
    throw new Error("analysis unit request is not a regular file within its byte limit");
  }
  const source = await readFile(file, "utf8");
  const parsed = JSON.parse(source) as unknown;
  const record = requestRecord(parsed);
  const allowed = new Set([
    "contract_version", "unit_id", "adapter", "unit_root", "source_paths", "stage",
    "context_paths", "chunk_id", "chunk_index", "chunk_count", "auxiliary_paths", "context_fingerprint",
    "lockfile_projection_queries", "witness_line_bytes", "witness_stream_bytes",
  ]);
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) throw new Error(`analysis unit request contains unknown field ${key}`);
  }
  return parseAnalysisUnitRequest(parsed);
}

function buildInventoryPathSet(allFiles: readonly string[], lexicalRoot: string, canonicalRoot: string): Set<string> {
  const inventory = new Set<string>();
  const sameRoot = lexicalRoot === canonicalRoot;
  for (const file of allFiles) {
    const resolved = path.resolve(file);
    inventory.add(normalizeRelative(path.relative(canonicalRoot, resolved)));
    if (!sameRoot) inventory.add(normalizeRelative(path.relative(lexicalRoot, resolved)));
  }
  return inventory;
}

function assertBatchPathsConfined(
  canonicalRoot: string,
  prefix: string,
  batch: readonly string[],
  resolvedBatch: readonly string[],
): void {
  for (let index = 0; index < batch.length; index += 1) {
    const canonical = resolvedBatch[index]!;
    if (canonical !== canonicalRoot && !canonical.startsWith(prefix)) {
      throw new Error(`analysis unit path ${batch[index]!} escapes repository root after symlink resolution`);
    }
  }
}

async function checkUnitPathsConfined(
  canonicalRoot: string,
  uniquePaths: readonly string[],
): Promise<void> {
  const prefix = `${canonicalRoot}${path.sep}`;
  const batchSize = 64;
  for (let offset = 0; offset < uniquePaths.length; offset += batchSize) {
    const batch = uniquePaths.slice(offset, offset + batchSize);
    const resolvedBatch = await Promise.all(batch.map(async (relative) => {
      const absolute = path.resolve(canonicalRoot, ...relative.split("/"));
      return await realpath(absolute).catch(() => absolute);
    }));
    assertBatchPathsConfined(canonicalRoot, prefix, batch, resolvedBatch);
  }
}

/** Apply repository inventory and symlink confinement checks to a valid shape. */
export async function validateAnalysisUnitForRoot(
  root: string,
  allFiles: readonly string[],
  request: AnalysisUnitRequest,
): Promise<void> {
  const canonicalRoot = await realpath(root);
  const lexicalRoot = path.resolve(root);
  // Direct library callers may provide the same files through a symlinked
  // temp directory while the worker entrypoint already canonicalizes root.
  // Keep both spellings in the inventory witness; requested paths still pass
  // the canonical realpath confinement check below.
  const inventory = buildInventoryPathSet(allFiles, lexicalRoot, canonicalRoot);
  const unitAbsolute = request.unit_root === "."
    ? canonicalRoot
    : path.resolve(canonicalRoot, ...request.unit_root.split("/"));
  const canonicalUnit = await realpath(unitAbsolute).catch(() => unitAbsolute);
  if (canonicalUnit !== canonicalRoot && !canonicalUnit.startsWith(`${canonicalRoot}${path.sep}`)) {
    throw new Error(`analysis unit unit_root ${request.unit_root} escapes repository root`);
  }
  const uniquePaths: string[] = [];
  const seen = new Set<string>();
  for (const relative of [...request.context_paths, ...request.source_paths, ...request.auxiliary_paths]) {
    if (seen.has(relative)) continue;
    seen.add(relative);
    // The inventory leaves out symbolic links, and a unit can do without a resource.
    if (!inventory.has(relative) && isResourceFile(relative)) continue;
    if (!inventory.has(relative)) throw new Error(`analysis unit path ${relative} is absent from the repository inventory`);
    uniquePaths.push(relative);
  }
  await checkUnitPathsConfined(canonicalRoot, uniquePaths);
}

type ProfileEvent = { profile: { properties: Record<string, string> } };

function withProperties<Event extends ProfileEvent>(event: Event, properties: Record<string, string>): Event {
  return { ...event, profile: { ...event.profile, properties: { ...event.profile.properties, ...properties } } };
}

/** Bytes of an event's protocol line, newline included. */
export function protocolLineBytes(event: unknown): number {
  return Buffer.byteLength(JSON.stringify(event)) + 1;
}

function fits(event: unknown, otherBytes: number, limits: AnalysisUnitRequest): boolean {
  const line = protocolLineBytes(event);
  return line <= (limits.witness_line_bytes ?? 0) && otherBytes + line <= (limits.witness_stream_bytes ?? 0);
}

/**
 * The profile event with the most of the read witness that keeps its line
 * within the line limit the request names, and the whole stream, whose other
 * lines take `otherBytes`, within its output limit: first without the
 * `node_modules` probes, then without any witness. A missing witness only
 * costs checkpoint reuse.
 */
export function withReadWitness<Event extends ProfileEvent>(
  event: Event,
  witness: Record<string, string>,
  request: AnalysisUnitRequest,
  otherBytes: number,
): Event {
  const { web_node_modules_probes: _probes, web_node_modules_reads: _reads, ...lockfile } = witness;
  return [withProperties(event, witness), withProperties(event, lockfile)].find((candidate) => fits(candidate, otherBytes, request)) ?? event;
}
