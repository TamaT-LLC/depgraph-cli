import { createHash } from "node:crypto";
import type { Dirent, Stats } from "node:fs";
import { lstat, open, readdir, readFile, realpath, stat, type FileHandle } from "node:fs/promises";
import path from "node:path";
import { compareUtf8, reportedPropertyBytes } from "./types";

const REPOSITORY_INVENTORY_CONTRACT_VERSION = "depgraph-repository-file-inventory-v1";
const MAX_REPOSITORY_INVENTORY_BYTES = 64 * 1024 * 1024;
const MAX_REPOSITORY_INVENTORY_FILES = 1_000_000;

const IGNORED_DIRECTORIES = new Set([
  ".git",
  ".hg",
  ".svn",
  ".next",
  ".turbo",
  ".cache",
  ".output",
  "coverage",
  "dist",
  "build",
  "node_modules",
  "target",
]);

const INVENTORY_FORBIDDEN_DIRECTORIES = new Set([
  ".astro",
  ".cache",
  ".depgraph",
  ".git",
  ".hg",
  ".next",
  ".output",
  ".svn",
  ".turbo",
  "node_modules",
  "target",
]);

export interface FileInventoryIssue {
  path: string;
  reason: "out_of_root_symlink" | "symlink_not_followed" | "unreadable_path";
  detail: string;
}

export interface FileInventory {
  files: string[];
  issues: FileInventoryIssue[];
}

export function isTypeScriptConfigPath(relativePath: string): boolean {
  return /^(?:tsconfig|jsconfig)(?:\.[^.]+)*\.json$/u.test(path.posix.basename(relativePath));
}

/** What Astro 7.5.3 reads as Markdown. */
export const MARKDOWN_EXTENSIONS = [".md", ".markdown", ".mdown", ".mkdn", ".mkd", ".mdwn"] as const;

export const WEB_SOURCE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".astro",
  ...MARKDOWN_EXTENSIONS,
  ".mdx",
  ".html",
]);

const WEB_RESOURCE_EXTENSIONS = new Set([
  ".avif", ".bmp", ".css", ".gif", ".ico", ".jpeg", ".jpg", ".json", ".less",
  ".png", ".sass", ".scss", ".svg", ".tiff", ".ttf", ".webp", ".woff", ".woff2",
  ".yaml", ".yml",
]);

export function isSvgFile(file: string): boolean {
  return path.extname(file).toLowerCase() === ".svg";
}

function isRelevantFileName(name: string): boolean {
  return WEB_SOURCE_EXTENSIONS.has(path.extname(name).toLowerCase())
    || WEB_RESOURCE_EXTENSIONS.has(path.extname(name).toLowerCase())
    || /^(?:package\.json|pnpm-workspace\.yaml|pnpm-lock\.yaml|yarn\.lock|bun\.lock|bun\.lockb|package-lock\.json|npm-shrinkwrap\.json|\.pnp\.data\.json)$/u.test(name)
    || /^(?:tsconfig|jsconfig)(?:\.[^.]+)*\.json$/u.test(name)
    || /^(?:next|astro|vite|tanstack|router|webpack|rollup)\.config\./u.test(name)
    || /^(?:wrangler\.(?:jsonc|toml)|routeTree\.gen\..*)$/u.test(name);
}

export function normalizeRelative(value: string): string {
  const normalized = value.replaceAll("\\", "/").replace(/^\.\//u, "");
  return normalized === "" ? "." : normalized;
}

export function portableRelativePath(value: string): string | null {
  const portable = value.replaceAll("\\", "/");
  if (
    portable.includes("\0")
    || path.posix.isAbsolute(portable)
    || /^[A-Za-z]:/u.test(portable)
  ) return null;
  return portable;
}

/** A repository-relative path, or `null` for one that leaves the repository. */
export function resolvePortableRepositoryPath(baseRelative: string, value: string): string | null {
  const portable = portableRelativePath(value);
  if (portable === null) return null;
  const resolved = path.posix.join(baseRelative, portable);
  return resolved === ".." || resolved.startsWith("../") ? null : resolved;
}

let unexpectedFailure = false;

/** Notes a file system error other than absence: the run may have missed a file that exists. */
export function noteFailure(error: unknown): void {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  if (code !== "ENOENT" && code !== "ENOTDIR") unexpectedFailure = true;
}

/** Whether the run hit a file system error other than absence. */
export function hadUnexpectedFailure(): boolean {
  return unexpectedFailure;
}

/**
 * Every path this unit resolved or looked up, so its run can report the
 * `node_modules` paths it probed, absent ones included. The in-memory lookup
 * caches last no longer than a unit, so they cannot hide a probe of the next.
 */
const probedPaths = new Set<string>();
/** Canonical targets outside `node_modules` that a `node_modules` path resolved to. */
const linkTargets = new Set<string>();
/** Canonical location of each path resolved before a read. */
const resolvedPaths = new Map<string, string>();
/** SHA-256 of the bytes this unit read, by canonical path. */
const readDigests = new Map<string, string>();

/** Starts the records of what a unit reads. A process may run several units. */
export function startReadRecords(): void {
  unexpectedFailure = false;
  for (const records of [probedPaths, linkTargets, resolvedPaths, readDigests]) records.clear();
}
/**
 * Core accepts protocol lines up to 1 MiB; the probe list, its read marks
 * and the lockfile reads share one profile event.
 */
const MAX_REPORTED_PROBE_BYTES = 384 * 1024;

export function recordProbe(candidate: string): void {
  probedPaths.add(path.resolve(candidate));
}

export function recordRead(canonical: string, bytes: Uint8Array): void {
  const digest = createHash("sha256").update(bytes).digest("hex");
  // Two reads that saw different bytes match no observation, so the run is not stored.
  readDigests.set(canonical, (readDigests.get(canonical) ?? digest) === digest ? digest : "changed");
}

function throughNodeModules(file: string): boolean {
  return file.split(path.sep).includes("node_modules");
}

function underLinkTarget(probed: string): boolean {
  for (let directory = probed; ; directory = path.dirname(directory)) {
    if (linkTargets.has(directory)) return true;
    if (path.dirname(directory) === directory) return false;
  }
}

function isReportedProbe(root: string, probed: string): boolean {
  return isWithinRoot(root, probed) && (throughNodeModules(path.relative(root, probed)) || underLinkTarget(probed));
}

/**
 * The probed paths inside `root` under a `node_modules` directory or under a
 * target a `node_modules` link resolved to, sorted, or `null` when the list
 * does not fit the profile event.
 */
export function nodeModulesProbes(root: string): string[] | null {
  const sorted = [...probedPaths]
    .filter((probed) => isReportedProbe(root, probed))
    .map((probed) => normalizeRelative(path.relative(root, probed)))
    .sort(compareUtf8);
  return reportedPropertyBytes(sorted) > MAX_REPORTED_PROBE_BYTES ? null : sorted;
}

/**
 * Which of `probes` this process read, as a `0`/`1` string in their order,
 * and a digest of each read probe with the SHA-256 of the bytes it read, so
 * core can check that the files it binds still hold those bytes.
 */
export function nodeModulesReads(root: string, probes: readonly string[]): { read: string; digest: string } {
  const digest = createHash("sha256");
  const read = probes.map((probe) => {
    const bytes = readDigests.get(resolvedPaths.get(path.resolve(root, probe)) ?? "");
    if (bytes !== undefined) digest.update(`${probe}\0${bytes}\n`);
    return bytes === undefined ? "0" : "1";
  });
  return { read: read.join(""), digest: digest.digest("hex") };
}

export function isWithinRoot(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

/** A file target's relative imports resolve beside it, so its directory is the target. */
async function noteResolved(root: string, canonicalRoot: string, candidate: string, resolved: string): Promise<void> {
  resolvedPaths.set(candidate, resolved);
  const leavesNodeModules = throughNodeModules(path.relative(root, candidate))
    && !throughNodeModules(path.relative(canonicalRoot, resolved));
  if (!leavesNodeModules) return;
  const directory = await isDirectoryTarget(resolved).catch(() => false);
  linkTargets.add(directory ? resolved : path.dirname(resolved));
}

/**
 * Resolve a path before it is read and prove that its target is still inside
 * the canonical scan root. This is intentionally used for direct reads that
 * are not sourced from walkFiles (workspace metadata, config, and generated
 * route files), because those paths may themselves be symbolic links.
 */
export async function resolveWithinRoot(root: string, candidate: string): Promise<string | null> {
  recordProbe(candidate);
  try {
    let canonicalRoot = path.resolve(root);
    const resolved = await realpath(candidate);
    if (!isWithinRoot(canonicalRoot, resolved)) canonicalRoot = await realpath(canonicalRoot);
    if (!isWithinRoot(canonicalRoot, resolved)) return null;
    await noteResolved(root, canonicalRoot, path.resolve(candidate), resolved);
    return resolved;
  } catch (error) {
    noteFailure(error);
    return null;
  }
}

export async function readUtf8(root: string, file: string): Promise<string | null> {
  const resolved = await resolveWithinRoot(root, file);
  if (resolved === null) return null;
  try {
    const bytes = await readFile(resolved);
    recordRead(resolved, bytes);
    return bytes.toString("utf8");
  } catch (error) {
    noteFailure(error);
    return null;
  }
}

/** Reads a file only when it has at most `maxBytes` and is valid UTF-8. */
export async function readUtf8Within(root: string, file: string, maxBytes: number): Promise<string | null> {
  const resolved = await resolveWithinRoot(root, file);
  return resolved === null ? null : await readResolvedUtf8Within(resolved, maxBytes);
}

/** As `readUtf8Within`, for a path from `resolveWithinRoot`. */
export async function readResolvedUtf8Within(resolved: string, maxBytes: number): Promise<string | null> {
  try {
    const handle = await open(resolved, "r");
    try { return await readHandleWithin(resolved, handle, maxBytes); }
    finally { await handle.close(); }
  } catch (error) {
    noteFailure(error);
    return null;
  }
}

async function readHandleWithin(file: string, handle: FileHandle, maxBytes: number): Promise<string | null> {
  const before = await handle.stat();
  if (!isReadableWithin(before, maxBytes)) return null;
  const buffer = Buffer.alloc(before.size + 1);
  const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
  const after = await handle.stat();
  if (!isConsistentRead(bytesRead, before, after)) { noteFailure(new Error("file changed while read")); return null; }
  recordRead(file, buffer.subarray(0, bytesRead));
  try { return new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, bytesRead)); }
  catch { return null; }
}

function isReadableWithin(metadata: { isFile(): boolean; size: number }, maxBytes: number): boolean {
  return metadata.isFile() && metadata.size <= maxBytes;
}

function isConsistentRead(bytesRead: number, before: { size: number; mtimeMs: number }, after: { size: number; mtimeMs: number }): boolean {
  return bytesRead === before.size && before.size === after.size && before.mtimeMs === after.mtimeMs;
}

export async function readJson(root: string, file: string): Promise<Record<string, unknown> | null> {
  const source = await readUtf8(root, file);
  if (source === null) return null;
  try {
    const parsed: unknown = JSON.parse(source.replace(/^\uFEFF/u, ""));
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

const INVENTORY_IO_CONCURRENCY = 64;

interface DirectoryVisitResult {
  files: string[];
  issues: FileInventoryIssue[];
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  const runWorker = async (): Promise<void> => {
    while (nextIndex < items.length) {
      const current = nextIndex;
      nextIndex += 1;
      results[current] = await worker(items[current]!);
    }
  };
  const poolSize = Math.min(concurrency, items.length);
  await Promise.all(Array.from({ length: poolSize }, () => runWorker()));
  return results;
}

async function resolveVerifiedDirectory(
  canonicalRoot: string,
  directory: string,
  cache: Map<string, Promise<string | null>>,
): Promise<string | null> {
  let pending = cache.get(directory);
  if (pending === undefined) {
    pending = resolveWithinRoot(canonicalRoot, directory);
    cache.set(directory, pending);
  }
  return pending;
}

function symlinkBoundaryIssue(
  relativePath: string,
  inside: boolean,
  subjectLabel: string,
): FileInventoryIssue {
  return {
    path: relativePath,
    reason: inside ? "symlink_not_followed" : "out_of_root_symlink",
    detail: inside
      ? `${subjectLabel} was not ${subjectLabel.includes("directory") ? "traversed" : "read"} in safe mode`
      : `${subjectLabel} resolves outside the repository boundary`,
  };
}

async function isDirectoryTarget(target: string): Promise<boolean> {
  return (await stat(target)).isDirectory();
}

async function inspectNonRelevantSymlink(
  canonicalRoot: string,
  absolute: string,
  relativePath: string,
): Promise<FileInventoryIssue | null> {
  try {
    const target = await realpath(absolute);
    if (!await isDirectoryTarget(target)) return null;
    return symlinkBoundaryIssue(relativePath, isWithinRoot(canonicalRoot, target), "symbolic-link directory");
  } catch {
    // Broken non-source links are not part of the Web inventory.
    return null;
  }
}

async function inspectRelevantSymlink(
  canonicalRoot: string,
  absolute: string,
  relativePath: string,
): Promise<FileInventoryIssue> {
  try {
    const target = await realpath(absolute);
    return symlinkBoundaryIssue(relativePath, isWithinRoot(canonicalRoot, target), "symbolic-link source");
  } catch {
    return {
      path: relativePath,
      reason: "unreadable_path",
      detail: "symbolic-link source target could not be read",
    };
  }
}

async function lstatOrNull(absolute: string): Promise<Stats | null> {
  try {
    return await lstat(absolute);
  } catch {
    return null;
  }
}

interface ManifestEntryOutcome {
  file?: string;
  issue?: FileInventoryIssue;
}

async function inspectManifestSymlink(
  canonicalRoot: string,
  absolute: string,
  relative: string,
): Promise<ManifestEntryOutcome> {
  if (!isRelevantFileName(path.basename(relative))) return {};
  return { issue: await inspectRelevantSymlink(canonicalRoot, absolute, relative) };
}

async function inspectManifestRegularFile(
  canonicalRoot: string,
  absolute: string,
  relative: string,
  verifiedDirs: Map<string, Promise<string | null>>,
): Promise<ManifestEntryOutcome> {
  const canonicalParent = await resolveVerifiedDirectory(canonicalRoot, path.dirname(absolute), verifiedDirs);
  if (canonicalParent !== null) return { file: path.join(canonicalParent, path.basename(absolute)) };
  if (!isRelevantFileName(path.basename(relative))) return {};
  return {
    issue: {
      path: relative,
      reason: "unreadable_path",
      detail: "source could not be resolved within the repository boundary",
    },
  };
}

async function inspectManifestEntry(
  canonicalRoot: string,
  relative: string,
  verifiedDirs: Map<string, Promise<string | null>>,
): Promise<ManifestEntryOutcome> {
  const absolute = path.join(canonicalRoot, ...relative.split("/"));
  const metadata = await lstatOrNull(absolute);
  if (metadata === null) return {};
  if (metadata.isSymbolicLink()) return inspectManifestSymlink(canonicalRoot, absolute, relative);
  if (metadata.isFile()) return inspectManifestRegularFile(canonicalRoot, absolute, relative, verifiedDirs);
  return {};
}

export async function inventoryFiles(root: string): Promise<FileInventory> {
  const canonicalRoot = await realpath(root);
  function makeIssue(absolute: string, reason: FileInventoryIssue["reason"], detail: string): FileInventoryIssue {
    return { path: normalizeRelative(path.relative(canonicalRoot, absolute)), reason, detail };
  }
  async function inspectSymlink(absolute: string, name: string): Promise<FileInventoryIssue | null> {
    const relativePath = normalizeRelative(path.relative(canonicalRoot, absolute));
    if (!isRelevantFileName(name)) return inspectNonRelevantSymlink(canonicalRoot, absolute, relativePath);
    return inspectRelevantSymlink(canonicalRoot, absolute, relativePath);
  }
  async function visitNonSymlinkEntry(entry: Dirent, absolute: string): Promise<DirectoryVisitResult> {
    if (entry.isDirectory()) return visit(absolute);
    if (entry.isFile()) return { files: [absolute], issues: [] };
    return { files: [], issues: [] };
  }
  async function visitEntry(entry: Dirent, directory: string): Promise<DirectoryVisitResult> {
    if (IGNORED_DIRECTORIES.has(entry.name)) return { files: [], issues: [] };
    const absolute = path.join(directory, entry.name);
    if (!entry.isSymbolicLink()) return visitNonSymlinkEntry(entry, absolute);
    const found = await inspectSymlink(absolute, entry.name);
    return { files: [], issues: found === null ? [] : [found] };
  }
  async function visit(directory: string): Promise<DirectoryVisitResult> {
    const resolvedDirectory = await resolveWithinRoot(canonicalRoot, directory);
    if (resolvedDirectory === null) {
      return {
        files: [],
        issues: [makeIssue(directory, "unreadable_path", "directory could not be resolved within the repository boundary")],
      };
    }
    let entries: Dirent[];
    try {
      entries = await readdir(resolvedDirectory, { withFileTypes: true });
    } catch {
      return {
        files: [],
        issues: [makeIssue(directory, "unreadable_path", "directory could not be read during source inventory")],
      };
    }
    entries.sort((left, right) => compareUtf8(left.name, right.name));
    const orderedParts = await mapWithConcurrency(entries, 32, (entry) => visitEntry(entry, directory));
    const files: string[] = [];
    const issues: FileInventoryIssue[] = [];
    for (const part of orderedParts) {
      for (const file of part.files) {
        files.push(file);
      }
      for (const issue of part.issues) {
        issues.push(issue);
      }
    }
    return { files, issues };
  }
  const visited = await visit(root);
  visited.issues.sort((left, right) => compareUtf8(
    `${left.path}\0${left.reason}\0${left.detail}`,
    `${right.path}\0${right.reason}\0${right.detail}`,
  ));
  return visited;
}

export async function inventoryFilesFromManifest(
  root: string,
  inventoryFile: string,
): Promise<FileInventory> {
  const inventoryStat = await stat(inventoryFile);
  if (!inventoryStat.isFile() || inventoryStat.size > MAX_REPOSITORY_INVENTORY_BYTES) {
    throw new Error("repository inventory file exceeds its closed byte limit");
  }
  const parsed: unknown = JSON.parse(await readFile(inventoryFile, "utf8"));
  if (
    parsed === null
    || typeof parsed !== "object"
    || Array.isArray(parsed)
    || Object.keys(parsed).sort(compareUtf8).join("\0") !== "contract_version\0paths"
    || (parsed as { contract_version?: unknown }).contract_version !== REPOSITORY_INVENTORY_CONTRACT_VERSION
    || !Array.isArray((parsed as { paths?: unknown }).paths)
  ) {
    throw new Error("repository inventory file does not satisfy its closed contract");
  }
  const rawPaths = (parsed as { paths: unknown[] }).paths;
  if (rawPaths.length > MAX_REPOSITORY_INVENTORY_FILES) {
    throw new Error("repository inventory exceeds its closed file-count limit");
  }
  const relativePaths: string[] = [];
  const seen = new Set<string>();
  for (const value of rawPaths) {
    if (
      typeof value !== "string"
      || value.length === 0
      || value.includes("\\")
      || /[\u0000-\u001f\u007f]/u.test(value)
      || path.posix.isAbsolute(value)
      || path.posix.normalize(value) !== value
      || value.split("/").some((component) => component === "" || component === "." || component === "..")
      || value.split("/").some((component) => INVENTORY_FORBIDDEN_DIRECTORIES.has(component))
      || seen.has(value)
    ) {
      throw new Error("repository inventory contains a non-canonical or duplicate path");
    }
    seen.add(value);
    relativePaths.push(value);
  }
  relativePaths.sort(compareUtf8);

  const canonicalRoot = await realpath(root);
  const verifiedDirs = new Map<string, Promise<string | null>>();
  verifiedDirs.set(canonicalRoot, Promise.resolve(canonicalRoot));
  const outcomes = await mapWithConcurrency(
    relativePaths,
    INVENTORY_IO_CONCURRENCY,
    (relative) => inspectManifestEntry(canonicalRoot, relative, verifiedDirs),
  );
  const files: string[] = [];
  const issues: FileInventoryIssue[] = [];
  for (const outcome of outcomes) {
    if (outcome.file !== undefined) files.push(outcome.file);
    if (outcome.issue !== undefined) issues.push(outcome.issue);
  }
  issues.sort((left, right) => compareUtf8(
    `${left.path}\0${left.reason}\0${left.detail}`,
    `${right.path}\0${right.reason}\0${right.detail}`,
  ));
  return { files, issues };
}

export async function walkFiles(root: string): Promise<string[]> {
  return (await inventoryFiles(root)).files;
}

export async function isFile(root: string, file: string): Promise<boolean> {
  const resolved = await resolveWithinRoot(root, file);
  if (resolved === null) return false;
  try {
    return (await stat(resolved)).isFile();
  } catch (error) {
    noteFailure(error);
    return false;
  }
}
