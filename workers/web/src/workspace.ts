import path from "node:path";
import { percentDecoded } from "./percent-encoding";
import { readUtf8, normalizeRelative } from "./fs";
import { stableId } from "./ids";
import { LockfileReadRecorder } from "./lockfile-witness";
import { type BranchSetting, findPnpmLockfile, readBranchSetting } from "./pnpm-branch-lockfile";
import { detectManager, isManagerEvidence, LOCKFILE_MANAGERS, type ManagerDetection } from "./package-manager";
import { isJsonObject, parseStaticJsonc } from "./static-jsonc";
import { parseYarnCatalogs, resolvedYarnRange, yarnDescriptors, yarnInstallDescriptors, yarnInstallsOf, yarnWorkspaceName, withParentDirectories, type ResolvedRange, type YarnResolutions } from "./yarn-installs";
import { parseYarnLock } from "./yarn-lockfile";
import { unquoteLockScalar } from "./lock-scalar";
import { compareUtf8, type GraphNode, type JsonValue } from "./types";
import { workspaceGlobs, type WorkspaceGlobs } from "./workspace-globs";
import { parsePnpmPattern } from "./pnpm-scalar";
import { packagesWithoutJson, unreadManifestsReason } from "./pnpm-manifests";
import { pnpmWorkspaceFlag } from "./pnpm-workspace";
import { pnpmPackages } from "./pnpm-workspace-include";

export interface PackageRecord {
  absolutePath: string;
  relativePath: string;
  manifestPath: string;
  manifest: Record<string, unknown>;
  manifestSource?: string | null;
  name: string;
  version: string;
  locator: string;
  id: string;
  /** Repository-relative workspace root which owns this package. */
  workspaceRoot: string;
  /** Manager and lockfile selected within this workspace scope. */
  manager: string;
  lockfile: string | null;
  dependencies: Map<string, DeclaredDependency>;
}

interface DeclaredDependency {
  range: string;
  section: DependencySection;
  /** The range the manager installs: a peer range only without any other declaration. */
  installRange: string;
  /** Nothing but `peerDependencies` declares it, so the importer that provides it decides its version. */
  isPeerOnly: boolean;
}

export interface WorkspaceScope {
  root: string;
  manager: string;
  lockfile: string | null;
  readonly lockInstances: ReadonlyMap<string, readonly LockInstance[]>;
  readonly importerResolutions?: ReadonlyMap<string, PnpmImporterResolution>;
  readonly overrides?: PnpmOverrides;
  readonly linkedPackages?: LinkedPackages;
  readonly placedInstalls: PlacedInstalls;
}

/** By `pnpmImporterKey`, the installed instance that the lockfile's own layout gives the importer. */
type PlacedInstalls = ReadonlyMap<string, PlacedInstall>;

interface PlacedInstall {
  /** The directory of the importer. */
  readonly directory: string;
  readonly name: string;
  /** The range that the lockfile was written for. */
  readonly range: string;
  /** What `range` meant then, which differs for `catalog:`, or `null` for a package that the catalog lacked. */
  readonly catalogRange: string | null;
  readonly instance: LockInstance;
  /** Whether the version is outside the range, which takes an override. */
  readonly isOverridden: boolean;
}

/**
 * By package name, for each package that the lockfile links to a workspace
 * directory at least once. One entry per name keeps the lockfile facts that a
 * semantic checkpoint lists few.
 */
type LinkedPackages = ReadonlyMap<string, LinkedPackage>;

interface LinkedPackage {
  readonly installs: LockedInstalls;
  /** The range that npm or Bun last installed for each importer, by its directory. Yarn has it in the install key. */
  readonly installRanges: Readonly<Record<string, string>>;
  /** The version that npm or Bun recorded for each linked directory. Yarn records none. */
  readonly versions: Readonly<Record<string, string>>;
}

/**
 * The directory of each install relative to the lockfile, or `null` for one
 * from elsewhere. `lockedInstallKeys` gives the keys. A Yarn key holds the
 * range, so only the ranges that Yarn linked are here.
 */
type LockedInstalls = Readonly<Record<string, string | null>>;

interface PnpmImporterResolution {
  readonly specifier: string;
  readonly version: string;
}

/** The lockfile's `overrides` by the dependency they replace; `*` holds every wildcard. */
type PnpmOverrides = ReadonlyMap<string, readonly PnpmOverride[]>;

interface PnpmOverride {
  readonly parent: PnpmOverrideSelector | null;
  readonly target: PnpmOverrideSelector;
  readonly specifier: string;
}

interface PnpmOverrideSelector {
  /** One `*` matches any run of characters. */
  readonly name: string;
  readonly range: string | null;
}

/** Reasons of a selection that the lockfile's importer entry proves. */
export const LOCKFILE_IMPORTER_REASONS: ReadonlySet<string | null> = new Set([
  "package_instance_from_lockfile_importer",
  "package_instance_from_lockfile_override",
]);

/** The importer does not declare the package, the lockfile does not list it, and no workspace package has its name. */
export const UNLISTED_PACKAGE_REASON = "package_not_declared_or_locked";

export interface LockInstance {
  readonly version: string;
  /** The package's own name, when the importer installs it under another one. */
  readonly name?: string;
  /** A manager-native, repository-relative identity for this exact install instance. */
  readonly locator: string;
}

export type DependencySection = "dependencies" | "devDependencies" | "peerDependencies" | "optionalDependencies";

export interface WorkspaceIssue {
  code:
    | "web.package_manifest_read_failed"
    | "web.package_manifest_invalid"
    | "web.lockfile_unsupported"
    | "web.lockfile_invalid"
    | "web.package_manager_ambiguous"
    | "web.workspace_pattern_unsupported"
    | "web.package_manifest_unsupported"
    | "web.pnpm_workspace_unsupported";
  path: string;
  reason: string;
}

export interface Workspace {
  root: string;
  repositoryIdentity: string;
  rootManifest: Record<string, unknown> | null;
  packages: PackageRecord[];
  packageByName: Map<string, PackageRecord[]>;
  packageByScopeName: Map<string, Map<string, PackageRecord[]>>;
  readonly scopes: readonly WorkspaceScope[];
  manager: string;
  lockfile: string | null;
  readonly lockInstances: ReadonlyMap<string, readonly LockInstance[]>;
  /** By the directory of a package, the scope of the lockfile that pnpm writes there with `sharedWorkspaceLockfile: false`. */
  readonly packageScopes: ReadonlyMap<string, WorkspaceScope>;
  /** Records the lockfile-derived facts read after discovery. */
  readonly lockfileReads: LockfileReadRecorder;
  workspaceNode: GraphNode;
  issues: WorkspaceIssue[];
  /** Valid manifests excluded by a workspace glob, retained as standalone scopes. */
  standaloneManifestPaths: string[];
  /** Packages that a workspace pattern which was not applied may select. */
  readonly possibleMemberPaths: ReadonlySet<string>;
  ignoredManifestPaths: string[];
}

export interface PackageInstallSelection {
  workspacePackages: PackageRecord[];
  externalInstances: readonly LockInstance[];
  /** The dependency is declared as local (`workspace:`, `file:`, `link:`, `portal:`, or `../lib`), so it means these packages. */
  declaredLocal: boolean;
  /** The importer's `link:../lib` in the lockfile, when no package is there. */
  lockedLink?: string;
  precision: "exact" | "overapprox" | "heuristic";
  reason: string | null;
}

function stringValue(value: unknown, fallback: string): string {
  return typeof value === "string" && value.length > 0 ? value : fallback;
}

function installRangeOf(range: string, section: DependencySection, weaker: DeclaredDependency | undefined): string {
  return section === "peerDependencies" ? weaker?.installRange ?? range : range;
}

function dependenciesOf(manifest: Record<string, unknown>): PackageRecord["dependencies"] {
  const dependencies: PackageRecord["dependencies"] = new Map();
  // Later production sections override weaker declarations. In particular,
  // npm treats optionalDependencies as overriding the same dependency entry.
  for (const section of ["devDependencies", "peerDependencies", "dependencies", "optionalDependencies"] as const) {
    const values = manifest[section];
    if (!isJsonObject(values)) continue;
    for (const [name, range] of Object.entries(values)) {
      if (typeof range === "string") {
        dependencies.set(name, { range, section, installRange: installRangeOf(range, section, dependencies.get(name)), isPeerOnly: section === "peerDependencies" && !dependencies.has(name) });
      }
    }
  }
  return dependencies;
}

interface Semver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string | null;
}

function parseSemver(value: string, allowPartial = false): Semver | null {
  const match = value.trim().match(/^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/u);
  if (!match?.[1] || (!allowPartial && (match[2] === undefined || match[3] === undefined))) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2] ?? 0),
    patch: Number(match[3] ?? 0),
    prerelease: match[4] ?? null,
  };
}

function compareSemver(left: Semver, right: Semver): number {
  for (const field of ["major", "minor", "patch"] as const) {
    if (left[field] !== right[field]) return left[field] < right[field] ? -1 : 1;
  }
  if (left.prerelease === right.prerelease) return 0;
  if (left.prerelease === null) return 1;
  if (right.prerelease === null) return -1;
  return compareUtf8(left.prerelease, right.prerelease);
}

/**
 * A deliberately conservative static semver check. `null` means the range
 * uses syntax we cannot prove safely; callers retain both local and external
 * candidates in that case instead of manufacturing an exact resolution.
 */
function semverSatisfies(versionValue: string, rangeValue: string): boolean | null {
  const version = parseSemver(versionValue);
  if (version === null) return null;
  const alternatives = rangeValue.split("||").map((item) => item.trim()).filter(Boolean);
  if (alternatives.length === 0) return null;
  let unknown = false;
  for (const alternative of alternatives) {
    const result = semverSatisfiesAlternative(version, alternative);
    if (result === true) return true;
    if (result === null) unknown = true;
  }
  return unknown ? null : false;
}

function semverSatisfiesAlternative(version: Semver, range: string): boolean | null {
  if (range === "*" || /^x$/iu.test(range)) return true;
  const wildcard = range.match(/^(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/iu);
  if (wildcard?.[1]) {
    if (version.major !== Number(wildcard[1])) return false;
    if (wildcard[2] === undefined || /^(?:x|\*)$/iu.test(wildcard[2])) return true;
    if (version.minor !== Number(wildcard[2])) return false;
    if (wildcard[3] === undefined || /^(?:x|\*)$/iu.test(wildcard[3])) return true;
    return version.patch === Number(wildcard[3]) && version.prerelease === null;
  }
  const exact = range.match(/^=?\s*(v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/u)?.[1];
  if (exact) {
    const expected = parseSemver(exact);
    return expected === null ? null : compareSemver(version, expected) === 0;
  }
  const compatible = range.match(/^([~^])\s*(v?\d+\.\d+\.\d+)$/u);
  if (compatible?.[1] && compatible[2]) {
    if (version.prerelease !== null) return null;
    const lower = parseSemver(compatible[2], true);
    if (lower === null || compareSemver(version, lower) < 0) return false;
    const upper = compatible[1] === "~"
      ? { major: lower.major, minor: lower.minor + 1, patch: 0, prerelease: null }
      : lower.major > 0
        ? { major: lower.major + 1, minor: 0, patch: 0, prerelease: null }
        : lower.minor > 0
          ? { major: 0, minor: lower.minor + 1, patch: 0, prerelease: null }
          : { major: 0, minor: 0, patch: lower.patch + 1, prerelease: null };
    return compareSemver(version, upper) < 0;
  }
  const comparators = range.split(/\s+/u).filter(Boolean);
  if (comparators.length > 0 && comparators.every((item) => /^(?:>=|<=|>|<)=?v?\d+(?:\.\d+){0,2}$/u.test(item))) {
    if (version.prerelease !== null) return null;
    for (const comparator of comparators) {
      const match = comparator.match(/^(>=|<=|>|<)(v?\d+(?:\.\d+){0,2})$/u);
      if (!match?.[1] || !match[2]) return null;
      const expected = parseSemver(match[2], true);
      if (expected === null) return null;
      const compared = compareSemver(version, expected);
      if ((match[1] === ">=" && compared < 0) || (match[1] === ">" && compared <= 0)
        || (match[1] === "<=" && compared > 0) || (match[1] === "<" && compared >= 0)) return false;
    }
    return true;
  }
  return null;
}

export function isPackageArchive(file: string): boolean {
  return /\.(?:tgz|tar|tar\.gz)$/iu.test(file);
}

/** npm, Yarn, and Bun read `../lib` as `file:../lib`. `~/lib` and `/lib` lead out of the repository. */
function isRelativeDirectory(declared: string): boolean {
  return /^\.\.?(?:\/|$)/u.test(declared) && !isPackageArchive(declared);
}

/**
 * The directory or archive that a `file:`, `link:`, or `portal:` dependency names,
 * or a relative directory, which can follow `workspace:`. Yarn uses `workspace:.`
 * for the package of the same name.
 */
export function declaredLocalPath(owner: PackageRecord, declared: string): string | undefined {
  if (isRelativeDirectory(declared)) return path.resolve(owner.absolutePath, declared);
  const reference = workspaceRelativePath(declared) ?? urlPath(declared);
  return reference === undefined ? undefined : path.resolve(owner.absolutePath, reference);
}

/** The relative path after `workspace:`. It is no URL, so `%20` stays as it is. */
function workspaceRelativePath(declared: string): string | undefined {
  return declared.match(/^workspace:(?!\.\/*$)(\.\.?(?:\/.*)?)$/u)?.[1];
}

function urlPath(declared: string): string | undefined {
  const reference = declared.match(/^(?:file|link|portal):(.+)$/u)?.[1];
  return reference === undefined ? undefined : percentDecoded(reference);
}

/** The packages that a `workspace:` dependency names: `lib` for `"alias": "workspace:lib@*"`, otherwise its own name. */
function namedWorkspacePackages(
  owner: PackageRecord,
  declared: string,
  namedLocal: PackageRecord[],
  allPackages: PackageRecord[],
): PackageRecord[] {
  const alias = declared.match(/^workspace:((?:@[^/@]+\/)?[^._/@][^/@]*)@[^/]*$/u)?.[1];
  return alias === undefined
    ? namedLocal
    : allPackages.filter((record) => record.name === alias && record.workspaceRoot === owner.workspaceRoot && hasPackageName(record));
}

function explicitLocalPackages(
  owner: PackageRecord,
  declared: string,
  namedLocal: PackageRecord[],
  allPackages: PackageRecord[],
): PackageRecord[] | null {
  const target = declaredLocalPath(owner, declared);
  const atPath = target === undefined ? [] : allPackages.filter((record) => path.resolve(record.absolutePath) === target);
  if (!declared.startsWith("workspace:")) return target === undefined ? null : atPath;
  // Yarn matches the name, and counts a path from the root of the workspace.
  return atPath.length > 0 ? atPath : namedWorkspacePackages(owner, declared, namedLocal, allPackages);
}

/** The owner's directory relative to the root of its workspace, or to the one of the lockfile, as a lockfile names it. */
function importerPath(owner: PackageRecord, root = owner.workspaceRoot): string {
  return normalizeRelative(path.relative(root, owner.relativePath));
}

/**
 * Whether a package on npm can have the name, including old names with
 * capitals. `@/x`, `~/x` and `$lib/x` have the shape of a path alias. A few old
 * packages break the rule, so what a manifest, a lockfile or an installation
 * shows wins.
 */
export function canNamePackage(name: string): boolean {
  return name !== "node_modules"
    && /^(?:@[A-Za-z0-9._-]+\/(?!\.)[A-Za-z0-9._-]+|[A-Za-z0-9][A-Za-z0-9._-]*)$/u.test(name);
}

export function selectPackageInstallCandidates(
  workspace: Workspace,
  owner: PackageRecord,
  name: string,
  declared: string | null = owner.dependencies.get(name)?.range ?? null,
  excludedWorkspacePackageIds: ReadonlySet<string> = new Set(),
): PackageInstallSelection {
  const scopedPackages = workspace.packageByScopeName.get(owner.workspaceRoot);
  const local = (scopedPackages === undefined ? workspace.packageByName.get(name) ?? [] : scopedPackages.get(name) ?? [])
    .filter((record) => !excludedWorkspacePackageIds.has(record.id))
    // The name of a directory such as `_components` is not the name of a package.
    .filter((record) => hasPackageName(record) || canNamePackage(name));
  if (declared !== null) {
    const explicit = explicitLocalPackages(owner, declared, local, workspace.packages);
    if (explicit !== null) {
      return {
        workspacePackages: explicit,
        externalInstances: [],
        declaredLocal: true,
        precision: explicit.length === 1 ? "exact" : explicit.length > 1 ? "overapprox" : "heuristic",
        reason: explicit.length === 1 ? null : explicit.length > 1 ? "multiple_explicit_workspace_package_instances" : "explicit_local_package_target_not_found",
      };
    }
  }

  const scoped = lockfileScopeOf(workspace, owner);
  const locked = lockedInstancesOf(workspace, owner, name);
  const localMatches = declared === null
    ? local
    : local.filter((record) => semverSatisfies(record.version, declared) !== false);
  if (declared !== null) {
    const request = { owner, name, installRange: owner.dependencies.get(name)?.installRange ?? declared };
    const imported = scoped === undefined ? null : importerSelection(workspace, scoped, request, pnpmImporterKey(importerPath(owner, scoped.root), name));
    if (imported !== null) return imported;
    const placed = placedSelection(locked, request, localMatches, scoped);
    if (placed !== null) return placed;
    const linkedPackage = linkedWorkspacePackage(scoped, request, localMatches);
    if (linkedPackage !== undefined) {
      return { workspacePackages: [linkedPackage], externalInstances: [], declaredLocal: false, precision: "exact", reason: null };
    }
  }
  const lockedMatches = declared === null
    ? locked
    : locked.filter((instance) => semverSatisfies(instance.version, declared) !== false);
  // Beside a workspace package, a name that npm rejects names no published one.
  const isWorkspaceOnly = declared === null && localMatches.length > 0 && !canNamePackage(name);
  const assumed = isWorkspaceOnly ? [] : [{
    version: declared ?? "unknown",
    locator: `${owner.manager}:${name}@${declared ?? "unknown"}`,
  }];
  const externalInstances = lockedMatches.length > 0 ? lockedMatches : assumed;
  const isAssumed = lockedMatches.length === 0 && assumed.length > 0;
  const candidateCount = localMatches.length + externalInstances.length;
  const mixed = localMatches.length > 0 && externalInstances.length > 0;
  const uncertain = declared === null || (declared !== null && [
    ...localMatches.map((record) => semverSatisfies(record.version, declared)),
    ...externalInstances.map((instance) => semverSatisfies(instance.version, declared)),
  ].some((result) => result === null));
  return {
    workspacePackages: localMatches,
    externalInstances,
    declaredLocal: false,
    precision: candidateCount > 1 ? "overapprox" : uncertain || lockedMatches.length === 0 ? "heuristic" : "exact",
    reason: mixed
      ? "workspace_and_external_package_candidates"
      : localMatches.length > 1 ? "multiple_workspace_package_instances"
      : externalInstances.length > 1 ? "multiple_locked_package_instances"
      : declared === null ? (isAssumed ? UNLISTED_PACKAGE_REASON : "package_declaration_not_found")
      : isAssumed ? "version_from_manifest_range"
      : uncertain && localMatches.length > 0 ? "workspace_package_resolution_not_proven"
      : candidateCount === 0 ? "package_target_not_found"
      : null,
  };
}

/** The `node_modules` paths where Node.js looks for the package, from the importer up to the lockfile. */
function npmInstallKeys(importer: string, name: string): string[] {
  const segments = importer === "." ? [] : importer.split("/");
  return Array.from({ length: segments.length + 1 }, (_, dropped) => (
    [...segments.slice(0, segments.length - dropped), "node_modules", name].join("/")
  ));
}

function yarnInstallKeys({ dependencies }: Pick<PackageRecord, "dependencies">, name: string, installRange: string): string[] {
  return dependencies.get(name)?.isPeerOnly ? [] : yarnDescriptors(name, installRange);
}

/** The keys that can hold the owner's install of the package, the one that wins first. */
function lockedInstallKeys(request: InstallRequest): string[] {
  const { owner, name } = request;
  if (owner.manager === "npm") return npmInstallKeys(importerPath(owner), name);
  if (owner.manager === "bun") return bunInstallKeys(importerPath(owner), owner.name, name);
  return owner.manager === "yarn" ? yarnInstallKeys(owner, name, request.installRange) : [];
}

/** Whether the manifest still declares what the lockfile was written for. */
function isLockedRange({ installRanges }: LinkedPackage, { owner, installRange }: InstallRequest): boolean {
  // The range is in the catalog, which can change without the declaration.
  if (installRange.startsWith("catalog:")) return false;
  return owner.manager === "yarn" || installRanges[importerPath(owner)] === installRange;
}

function lockedWorkspacePath(linked: LinkedPackage | undefined, request: InstallRequest): string | null {
  if (linked === undefined || !isLockedRange(linked, request)) return null;
  const key = lockedInstallKeys(request).find((candidate) => Object.hasOwn(linked.installs, candidate));
  return key === undefined ? null : linked.installs[key]!;
}

/** The instance that the lockfile puts where the owner finds it, while the manifest still declares the same range. */
function placedInstall(scope: WorkspaceScope | undefined, { owner, name, installRange }: InstallRequest): PlacedInstall | undefined {
  // Every lookup binds the semantic checkpoint to a lockfile fact, so look only where there can be an answer.
  if (!["npm", "bun", "yarn"].includes(owner.manager)) return undefined;
  const placed = scope?.placedInstalls.get(pnpmImporterKey(importerPath(owner), name));
  return placed !== undefined && isCurrentInstall(placed, owner.manager, installRange) ? placed : undefined;
}

/** The installs of Yarn follow the current manifest already, and may come from another section of it. */
function isCurrentInstall({ range }: PlacedInstall, manager: string, installRange: string): boolean {
  return manager === "yarn" || range === installRange;
}

function placedSelection(
  locked: readonly LockInstance[],
  request: InstallRequest,
  localMatches: readonly PackageRecord[],
  scope: WorkspaceScope | undefined,
): PackageInstallSelection | null {
  // A workspace package that fits may be newer than the lockfile, and would then replace the install.
  const placed = locked.length === 0 || localMatches.length > 0 ? undefined : placedInstall(scope, request);
  if (placed === undefined) return null;
  return {
    workspacePackages: [],
    externalInstances: [placed.instance],
    declaredLocal: false,
    precision: "exact",
    reason: placedReason(placed),
  };
}

function placedReason({ isOverridden }: PlacedInstall): string {
  return isOverridden ? "package_instance_from_lockfile_override" : "package_instance_from_lockfile_importer";
}

/** The workspace package that the lockfile installs for the owner, if it is one of the matching ones. */
function linkedWorkspacePackage(
  scope: WorkspaceScope | undefined,
  request: InstallRequest,
  localMatches: readonly PackageRecord[],
): PackageRecord | undefined {
  // Every lookup binds the semantic checkpoint to a lockfile fact, so look only when the answer matters.
  const linked = localMatches.length === 0 ? undefined : scope?.linkedPackages?.get(request.name);
  const workspacePath = lockedWorkspacePath(linked, request);
  if (workspacePath === null) return undefined;
  const relativePath = normalizeRelative(path.join(request.owner.workspaceRoot, workspacePath));
  return localMatches.find((record) => (
    record.relativePath === relativePath && stillSatisfies(record.version, request.installRange, linked?.versions[workspacePath])
  ));
}

/** Whether the version is the locked one, or changed to one that certainly fits the range. */
function stillSatisfies(version: string, installRange: string, lockedVersion: string | undefined): boolean {
  if (version === lockedVersion) return true;
  // Only some ranges admit a prerelease, which `semverSatisfies` does not tell apart for `1.x`.
  return !version.includes("-") && rangeAccepts(expandPartialCaretsAndTildes(installRange), version);
}

function pnpmImporterKey(importer: string, name: string): string {
  return JSON.stringify([importer, name]);
}

interface InstallRequest {
  readonly owner: PackageRecord;
  readonly name: string;
  readonly installRange: string;
}

function fullVersion(spelled: string): string {
  return `${spelled}.0.0`.split(".").slice(0, 3).join(".");
}

/** Spells out a partial `^2` or `~2.1`, which `semverSatisfies` does not read. */
function expandPartialCaretsAndTildes(range: string): string {
  return range.replace(/([~^])\s*v?(\d+(?:\.\d+)?)(?![\d.])/gu, (_, operator: string, version: string) => (
    operator === "^" && /^(?:[1-9]\d*\.\d+|0\.[1-9]\d*)$/u.test(version) ? `^${version}.0` : version
  ));
}

/** Whether a range has a partial `>2` or `<=2`, which semver widens to the whole of `2`. */
function hasPartialBound(range: string): boolean {
  return /(?:>(?!=)|<=)\s*v?\d+(?:\.\d+)?(?![\d.])/u.test(range);
}

/**
 * Whether the ranges are the same text, or a version spelled in one of them
 * satisfies both. `false` can also mean unproven: a partial `>2` or `<=2` is
 * not read at all.
 */
function rangesShareVersion(left: string, right: string): boolean {
  if (left === right) return true;
  if (hasPartialBound(left) || hasPartialBound(right)) return false;
  const ranges = [left, right].map(expandPartialCaretsAndTildes);
  return spelledVersions(ranges).some((version) => ranges.every((range) => semverSatisfies(version, range) === true));
}

function spelledVersions(ranges: readonly string[]): string[] {
  return [...ranges.join(" ").matchAll(/\d+(?:\.\d+){0,2}/gu)].map(([spelled]) => fullVersion(spelled));
}

const MAX_COMPARED_VERSIONS = 32;
const MAX_COMPARED_RANGE_LENGTH = 256;

/** Whether a range can start at a version that it does not spell: after `>`, at a prerelease, or in an empty part, which is `*`. */
function startsElsewhere(range: string): boolean {
  return />(?!=)|\d-/u.test(range) || range.split("||").some((part) => part.trim() === "");
}

/**
 * Whether certainly no version fits both ranges. What they share starts at 0 or
 * at a version spelled in one of them.
 */
function areDisjoint(left: string, right: string): boolean {
  if (Math.max(left.length, right.length) > MAX_COMPARED_RANGE_LENGTH) return false;
  const ranges = [left, right].map(withoutAlias);
  if (ranges.some((range) => hasPartialBound(range) || startsElsewhere(range))) return false;
  const expanded = ranges.map(expandPartialCaretsAndTildes);
  const starts = ["0.0.0", ...spelledVersions(expanded)];
  // Each one is compared with the whole of both ranges.
  return starts.length <= MAX_COMPARED_VERSIONS
    && starts.every((version) => expanded.some((range) => semverSatisfies(version, range) === false));
}

function wildcardMatches(pattern: string, name: string): boolean {
  const star = pattern.indexOf("*");
  if (star < 0) return pattern === name;
  return name.length >= pattern.length - 1 && name.startsWith(pattern.slice(0, star)) && name.endsWith(pattern.slice(star + 1));
}

function rangeAccepts(range: string | null, version: string): boolean {
  return range === null || (!hasPartialBound(range) && semverSatisfies(version, range) === true);
}

function overrideParentIsOwner({ parent }: PnpmOverride, owner: PackageRecord): boolean {
  return parent === null || (wildcardMatches(parent.name, owner.name) && rangeAccepts(parent.range, owner.version));
}

function overrideReplaces(override: PnpmOverride, { owner, name, installRange }: InstallRequest): boolean {
  const { name: pattern, range } = override.target;
  return wildcardMatches(pattern, name)
    && overrideParentIsOwner(override, owner)
    && (range === null || rangesShareVersion(range, installRange));
}

function importerSelectionReason(specifier: string, request: InstallRequest, overrides: PnpmOverrides = new Map()): string | null {
  if (specifier === request.installRange) return "package_instance_from_lockfile_importer";
  const replaced = [request.name, "*"].some((key) => (
    overrides.get(key)?.some((override) => override.specifier === specifier && overrideReplaces(override, request))
  ));
  return replaced ? "package_instance_from_lockfile_override" : null;
}

/**
 * The package behind an importer's `version`, which pnpm writes as `name@version`
 * for an alias. The part before `@` in `git@host+org/repo/commit` is no package.
 */
function lockedPackage(alias: string, version: string): { name: string; version: string } {
  const [, name = alias, own = version] = version.match(/^\/?((?:@[^@/()\s:]+\/)?[^@/()\s:]+)@(\d[^/(]*(?:\(.*)?|[A-Za-z][A-Za-z0-9+.-]*:.+)$/u) ?? [];
  return { name, version: own };
}

/** npm's name for the package in `jsr:@scope/name@range`, or for the alias in `jsr:range`. */
function jsrPackages(alias: string, specifier: string): string[] {
  const [jsr, name = alias] = specifier.match(/^jsr:(@[^@]+)?/u) ?? [];
  return jsr === undefined ? [] : [name.replace(/^@([^/]+)\//u, "@jsr/$1__")];
}

/** Whether the whole text is a semver range. The names `7zip-bin` and `2.js` and the file `1.0.0-ms.tgz` are not. */
function isVersionRange(text: string): boolean {
  return !/\.(?:tgz|tar|tar\.gz)$/u.test(text)
    && /^(?:[\s~^<>=|-]|v?(?:\d+|[xX*])(?:\.(?:\d+|[xX*])(?:\.(?:\d+|[xX*])(?:[-+][\w.+-]+)?)?)?(?=[\s|]|$))*$/u.test(text);
}

/**
 * The packages that a specifier can ask for. A range asks for the alias itself.
 * pnpm 11 reads `npm:2` as such a range too, but pnpm 10 as a package named `2`.
 * Empty when only the lockfile knows the name, as for `catalog:`, a dist-tag, or a URL.
 */
function specifiedPackages(alias: string, specifier: string): string[] {
  const target = specifier.replace(/^npm:/u, "");
  const named = target === specifier ? jsrPackages(alias, specifier) : [target.replace(/(?<=.)@.*$/u, "")];
  return isVersionRange(target) ? [alias, ...named] : named;
}

/** The range in `npm:name@range`, `npm:range`, or either with `jsr:`. */
function rangeOfSpecifier(specifier: string): string {
  return specifier.replace(/^(?:npm|jsr):(?:@?[^@]+@)?/u, "");
}

/** Spells out a partial `<=2` or `>2.1`, which means `<3.0.0` or `>=2.2.0`. */
function expandPartialBounds(range: string): string {
  return range.replace(/(>(?!=)|<=)\s*v?(\d+)(?:\.(\d+))?(?![\d.])/gu, (_, operator: string, major: string, minor?: string) => {
    const next = minor === undefined ? `${Number(major) + 1}.0.0` : `${major}.${Number(minor) + 1}.0`;
    return `${operator === ">" ? ">=" : "<"}${next}`;
  });
}

function contradictsRange(version: string, range: string): boolean {
  return semverSatisfies(version, expandPartialBounds(expandPartialCaretsAndTildes(range))) === false;
}

/** Whether an importer's specifier asks for another package than `name`, or for another version. */
function contradictsSpecifier(alias: string, specifier: string, name: string, version: string): boolean {
  const names = specifiedPackages(alias, specifier);
  return (names.length > 0 && !names.includes(name)) || contradictsRange(version, rangeOfSpecifier(specifier));
}

/** The instances that the entry's version means, unless its name or version contradicts the specifier. */
function importedInstances(
  lockInstances: WorkspaceScope["lockInstances"],
  alias: string,
  imported: PnpmImporterResolution,
): LockInstance[] {
  const { name, version } = lockedPackage(alias, imported.version);
  const instances = (lockInstances.get(name) ?? [])
    .filter((instance) => (
      instance.locator === `pnpm:${name}@${version}` && !contradictsSpecifier(alias, imported.specifier, name, instance.version)
    ));
  return name === alias ? instances : instances.map((instance) => ({ ...instance, name }));
}

/**
 * The directory in an importer's `link:../lib`, or in `file:packages/lib(peer@1.0.0)`,
 * which starts at the lockfile. pnpm writes a hash for a long list of peers, and
 * `patch_hash=` for a patch.
 */
function linkedDirectory(lockfileRoot: string, { owner, name }: InstallRequest, imported: PnpmImporterResolution): string | undefined {
  const [, protocol, reference] = lockedPackage(name, imported.version).version
    .match(/^(link|file):(.+?)(?:\((?:[^/]*[@=].*|[0-9a-z]{26,})\))?$/u) ?? [];
  if (reference === undefined) return undefined;
  return path.resolve(protocol === "link" ? owner.absolutePath : lockfileRoot, reference);
}

/**
 * pnpm 10 and 11 link `workspace:^2.0.0` to a package of another version when
 * none fits, but only to the package that `workspace:lib@^2.0.0` names.
 */
function contradictsLink(alias: string, specifier: string, { name, version }: PackageRecord): boolean {
  if (!specifier.startsWith("workspace:")) return contradictsSpecifier(alias, specifier, name, version);
  const named = specifier.match(/^workspace:(@?[^@./][^@]*)@/u)?.[1];
  return named !== undefined && named !== name;
}

/**
 * The linked package, unless its name or version contradicts the specifier. The analysis
 * plan finds packages by name in one workspace, so it would miss changes in a
 * package with another name or from another workspace.
 */
function linkedPackageSelection(
  linked: PackageRecord,
  { owner, name }: InstallRequest,
  { specifier, version }: PnpmImporterResolution,
  reason: string,
  installed: PackageInstallSelection | null,
): PackageInstallSelection | null {
  const isNamed = [linked.name, lockedPackage(name, version).name].every((found) => found === name);
  if (!isNamed || linked.workspaceRoot !== owner.workspaceRoot) return installed;
  if (contradictsLink(name, specifier, linked)) return null;
  return { workspacePackages: [linked], externalInstances: [], declaredLocal: true, precision: "exact", reason };
}

/**
 * The selection for a `link:` to a directory without a package. A package of that
 * name leaves the choice to the other rules: it can publish the directory, or have
 * moved after the lockfile was written.
 */
function missingLinkSelection(
  packages: readonly PackageRecord[],
  { owner, name }: InstallRequest,
  version: string,
): PackageInstallSelection | null {
  const isNamed = packages.some((record) => record.name === name && record.workspaceRoot === owner.workspaceRoot);
  if (!version.startsWith("link:") || isNamed) return null;
  return {
    workspacePackages: [],
    externalInstances: [],
    declaredLocal: true,
    lockedLink: version,
    precision: "heuristic",
    reason: "explicit_local_package_target_not_found",
  };
}

function installedInstanceSelection(
  lockInstances: WorkspaceScope["lockInstances"],
  { name }: InstallRequest,
  imported: PnpmImporterResolution,
  reason: string,
): PackageInstallSelection | null {
  const externalInstances = importedInstances(lockInstances, name, imported);
  return externalInstances.length === 1
    ? { workspacePackages: [], externalInstances, declaredLocal: false, precision: "exact", reason }
    : null;
}

/** What the entry means: a package of the repository, or an installed instance. */
function lockedSelection(
  workspace: Workspace,
  { root, lockInstances }: Pick<WorkspaceScope, "root" | "lockInstances">,
  request: InstallRequest,
  imported: PnpmImporterResolution,
  reason: string,
): PackageInstallSelection | null {
  const installed = installedInstanceSelection(lockInstances, request, imported, reason);
  const directory = linkedDirectory(path.resolve(workspace.root, root), request, imported);
  if (directory === undefined) return installed;
  const linked = packageAt(workspace, directory);
  return linked === undefined
    ? installed ?? missingLinkSelection(workspace.packages, request, imported.version)
    : linkedPackageSelection(linked, request, imported, reason, installed);
}

/**
 * The package or instance that the importer's own lock entry names. The entry
 * counts only while it still describes the manifest: its specifier is the declared
 * range or an override of it. A specifier semver cannot read (`catalog:`, a
 * dist-tag) is still proof; a version that contradicts its specifier marks a stale
 * lock.
 */
function importerSelection(
  workspace: Workspace,
  { root, importerResolutions = new Map(), lockInstances, overrides }: WorkspaceScope,
  request: InstallRequest,
  importerKey: string,
): PackageInstallSelection | null {
  const imported = importerResolutions.get(importerKey);
  if (imported === undefined) return null;
  const reason = importerSelectionReason(imported.specifier, request, overrides);
  return reason === null ? null : lockedSelection(workspace, { root, lockInstances }, request, imported, reason);
}

async function loadManifest(root: string, file: string): Promise<{ manifest: Record<string, unknown> | null; source?: string | null; issue?: WorkspaceIssue }> {
  const relative = normalizeRelative(path.relative(root, file));
  const source = await readUtf8(root, file);
  if (source === null) {
    return {
      manifest: null,
      source: null,
      issue: {
        code: "web.package_manifest_read_failed",
        path: relative,
        reason: "package manifest could not be read within the repository boundary",
      },
    };
  }
  try {
    const parsed: unknown = JSON.parse(source.replace(/^\uFEFF/u, ""));
    if (!isJsonObject(parsed)) throw new Error("root value is not an object");
    return { manifest: parsed, source };
  } catch {
    return {
      manifest: null,
      source,
      issue: {
        code: "web.package_manifest_invalid",
        path: relative,
        reason: "package manifest is not a valid JSON object",
      },
    };
  }
}

function manifestPatterns(manifest: Record<string, unknown> | null): string[] {
  const workspaces = manifest?.workspaces;
  const patterns = [workspaces, (workspaces as Record<string, unknown> | null | undefined)?.packages].find(Array.isArray) ?? [];
  return patterns.filter((item): item is string => typeof item === "string");
}

function pnpmWorkspaceFileFor(relativeRoot: string, files: ReadonlySet<string>): string | null {
  const yaml = relativeRoot === "." ? "pnpm-workspace.yaml" : normalizeRelative(path.join(relativeRoot, "pnpm-workspace.yaml"));
  if (files.has(yaml)) return yaml;
  const yml = relativeRoot === "." ? "pnpm-workspace.yml" : normalizeRelative(path.join(relativeRoot, "pnpm-workspace.yml"));
  return files.has(yml) ? yml : null;
}

/** The text of the `pnpm-workspace.yaml` in the directory, empty without one. */
async function pnpmWorkspaceSource(root: string, relativeRoot: string, files: ReadonlySet<string>): Promise<string> {
  const file = pnpmWorkspaceFileFor(relativeRoot, files);
  return (file === null ? null : await readUtf8(root, path.join(root, file))) ?? "";
}

interface WorkspaceRule {
  root: string;
  globs: WorkspaceGlobs;
  /** Whether the declaration has a form that is not read. */
  isUnread: boolean;
  /** The `pnpm-workspace.yaml` that declares it. */
  pnpmFile: string | null;
}

/** Whether a package in the directory belongs to the workspace, which has the directory. */
function isMember(rule: WorkspaceRule, directory: string): boolean {
  const local = normalizeRelative(path.relative(rule.root, directory));
  return local === "." || rule.globs.includes(local);
}

function normalizeRemote(value: string): string {
  const trimmed = value.trim().replace(/\.git$/u, "");
  const scp = trimmed.match(/^(?:[^@]+@)?([^:]+):(.+)$/u);
  if (scp?.[1] && scp[2] && !trimmed.includes("://")) return `${scp[1].toLowerCase()}/${scp[2]}`;
  try {
    const parsed = new URL(trimmed);
    return `${parsed.hostname.toLowerCase()}${parsed.pathname}`.replace(/\/$/u, "");
  } catch {
    return trimmed;
  }
}

async function repositoryIdentity(
  root: string,
  manifest: Record<string, unknown> | null,
  allFiles: string[],
): Promise<string> {
  const gitConfig = await readUtf8(root, path.join(root, ".git", "config"));
  if (gitConfig !== null) {
    const origin = gitConfig.match(/\[remote\s+"origin"\][\s\S]*?\n\s*url\s*=\s*([^\r\n]+)/u)?.[1];
    if (origin) return stableId("repository", { identity: normalizeRemote(origin) });
  }
  if (typeof manifest?.name === "string" && manifest.name.trim().length > 0) {
    return stableId("repository", { identity: `package:${manifest.name.trim()}` });
  }

  // A checkout directory name is deployment-local state and must never enter
  // stable IDs. When Git identity and a named root manifest are unavailable,
  // derive a conservative identity from repository-relative package manifest
  // locations and declared names. Malformed manifests still contribute their
  // relative path, so copying the same tree to another temporary directory is
  // deterministic without silently inventing an absolute identity.
  const manifests: Array<{ path: string; name: string | null }> = [];
  for (const file of allFiles
    .filter((candidate) => path.basename(candidate) === "package.json")
    .sort((left, right) => compareUtf8(
      normalizeRelative(path.relative(root, left)),
      normalizeRelative(path.relative(root, right)),
    ))) {
    const relative = normalizeRelative(path.relative(root, file));
    let parsed = relative === "package.json" ? manifest : null;
    if (parsed === null && relative !== "package.json") {
      const source = await readUtf8(root, file);
      try {
        const value: unknown = source === null ? null : JSON.parse(source.replace(/^\uFEFF/u, ""));
        if (isJsonObject(value)) parsed = value;
      } catch {
        // The normal workspace loader records the malformed manifest. Its
        // relative path remains sufficient for the identity fallback.
      }
    }
    manifests.push({
      path: relative,
      name: typeof parsed?.name === "string" && parsed.name.trim().length > 0 ? parsed.name.trim() : null,
    });
  }
  return stableId("repository", { identity: "relative-package-manifests", manifests });
}

function filesIssues(code: WorkspaceIssue["code"], directory: string, files: readonly string[], reason: string): WorkspaceIssue[] {
  return files.map((file) => ({ code, path: normalizeRelative(path.join(directory, file)), reason }));
}

/** The lockfiles that leave the package manager of a workspace open, and the ones that it does not read. */
function managerIssues({ ambiguousLockfiles, conflict, unread }: ManagerDetection, workspaceRoot: string): WorkspaceIssue[] {
  const where = workspaceRoot === "." ? "across lockfiles" : `in workspace ${workspaceRoot}`;
  const cause = conflict ?? `package manager is ambiguous ${where}: ${ambiguousLockfiles.join(", ")}`;
  return [
    ...filesIssues("web.package_manager_ambiguous", workspaceRoot, ambiguousLockfiles, `${cause}; no lockfile was selected`),
    ...filesIssues("web.lockfile_unsupported", workspaceRoot, unread.files, unread.reason),
  ];
}

function compareLockInstances(left: LockInstance, right: LockInstance): number {
  return compareUtf8(left.locator, right.locator) || compareUtf8(left.version, right.version);
}

function sortAllLockInstances(result: Map<string, LockInstance[]>): void {
  for (const instances of result.values()) {
    if (instances.length > 1) instances.sort(compareLockInstances);
  }
}

function addLockInstance(result: Map<string, LockInstance[]>, name: string, version: string, locator: string): void {
  if (name.length === 0 || version.length === 0 || locator.length === 0) return;
  let instances = result.get(name);
  if (instances === undefined) {
    instances = [{ version, locator }];
    result.set(name, instances);
    return;
  }
  if (!instances.some((instance) => instance.locator === locator)) instances.push({ version, locator });
}

/** The entries of an `overrides` object at any depth, as npm nests them. */
function nestedEntries(value: unknown): [string, unknown][] {
  const entries: [string, unknown][] = [];
  // Not recursive, because the manifest sets the depth. The loop also visits what it adds.
  const pending = [value];
  for (const current of pending) {
    for (const [key, nested] of objectEntries(current)) {
      entries.push([key, nested]);
      pending.push(nested);
    }
  }
  return entries;
}

/**
 * Drops every package that the root manifest overrides. That can replace a range
 * for one importer only, and it may have changed after the lockfile was written.
 */
function withoutOverridden(packages: LinkedPackages = new Map(), manifest: Record<string, unknown> | null): LinkedPackages {
  const patterns = [manifest?.resolutions, manifest?.overrides].flatMap(nestedEntries)
    // Bun also reads the `parent>name` of pnpm.
    .map(([pattern]) => `/${pattern.replaceAll(">", "/")}@`);
  return new Map([...packages].filter(([name]) => !patterns.some((pattern) => pattern.includes(`/${name}@`))));
}

interface NamedInstall {
  readonly name: string;
  readonly key: string;
  readonly workspacePath: string | null;
}

/** What the lockfile, or the manifest itself, records for each importer, by its directory. */
type LockedImporters = ReadonlyMap<string, LockedImporter>;

interface LockedImporter {
  readonly name: string;
  readonly dependencies: PackageRecord["dependencies"];
  readonly version: unknown;
}

function lockedImporters(manifests: readonly (readonly [string, unknown])[]): LockedImporters {
  return new Map(manifests.flatMap(([directory, manifest]) => (
    isJsonObject(manifest) ? [[normalizeRelative(directory), {
      // npm leaves out a name that is the same as the directory, such as `packages/@scope/name`.
      name: typeof manifest.name === "string" ? manifest.name : trailingPackageName(directory),
      dependencies: dependenciesOf(manifest),
      version: manifest.version,
    }]] : []
  )));
}

/** The range that each importer, by its directory, records for each package. */
function installRangesByName(importers: LockedImporters): Map<string, Record<string, string>> {
  const byName = new Map<string, Record<string, string>>();
  for (const [directory, { dependencies }] of importers) {
    for (const [name, { installRange }] of dependencies) {
      const ranges = byName.get(name) ?? {};
      ranges[directory] = installRange;
      byName.set(name, ranges);
    }
  }
  return byName;
}

function lockedVersions(importers: LockedImporters, installs: readonly NamedInstall[]): Record<string, string> {
  return Object.fromEntries(installs.flatMap(({ workspacePath }) => {
    const version = importers.get(workspacePath ?? "")?.version;
    return typeof version === "string" ? [[workspacePath, version]] : [];
  }));
}

/** Keeps every package with an install that is linked to a workspace directory. */
function linkedPackagesOf(installs: readonly NamedInstall[], importers: LockedImporters = new Map()): LinkedPackages {
  const linked = [...Map.groupBy(installs, ({ name }) => name)]
    .filter(([, group]) => group.some(({ workspacePath }) => workspacePath !== null));
  const installRanges = installRangesByName(importers);
  return new Map(linked.map(([name, group]) => [name, {
    installs: Object.fromEntries(group.map(({ key, workspacePath }) => [key, workspacePath])),
    installRanges: installRanges.get(name) ?? {},
    versions: lockedVersions(importers, group),
  }]));
}

function ownValue(value: unknown, key: string): unknown {
  return isJsonObject(value) && Object.hasOwn(value, key) ? value[key] : undefined;
}

function objectEntries(value: unknown): [string, unknown][] {
  return isJsonObject(value) ? Object.entries(value) : [];
}

/** npm marks a workspace package with `link: true` and gives its directory in `resolved`. */
function npmLinkTarget(data: unknown): string | null {
  if (!isJsonObject(data) || data.link !== true) return null;
  return typeof data.resolved === "string" ? data.resolved : null;
}

/** The package name of a `packages` key such as `packages/app/node_modules/@scope/name`, or `null` for a directory. */
function npmInstallName(location: string): string | null {
  const marker = location.lastIndexOf("node_modules/");
  return marker === -1 ? null : location.slice(marker + "node_modules/".length);
}

function npmLinkedPackages(entries: readonly [string, unknown][], importers: LockedImporters): LinkedPackages {
  const installs = entries.flatMap(([location, data]) => {
    const name = npmInstallName(location);
    return name === null ? [] : [{ key: location, name, workspacePath: npmLinkTarget(data) }];
  });
  return linkedPackagesOf(installs, importers);
}

/** Finds the instance that the lockfile gives an importer under a name, or `null` for a workspace package. */
type PlacedInstanceLookup = (directory: string, importer: LockedImporter, name: string) => LockInstance | null;

/** `catalogs` holds the `catalog` and `catalogs` fields that the lockfile was written for. */
function placedInstalls(importers: LockedImporters, catalogs: Record<string, unknown>, lookup: PlacedInstanceLookup): PlacedInstalls {
  return new Map([...importers].flatMap(([directory, importer]) => (
    [...importer.dependencies].flatMap(([name, { installRange }]): [string, PlacedInstall][] => {
      const instance = lookup(directory, importer, name);
      if (instance === null) return [];
      const catalogRange = catalogRangeOf(catalogs, name, installRange);
      const isOverridden = !admits(catalogRange, instance.version);
      return [[pnpmImporterKey(directory, name), { directory, name, range: installRange, catalogRange, instance, isOverridden }]];
    })
  )));
}

function npmInstanceLookup(packages: ReadonlyMap<string, unknown>): PlacedInstanceLookup {
  return (directory, _, name) => {
    const location = npmInstallKeys(directory, name).find((key) => packages.has(key));
    if (location === undefined) return null;
    // A link to a workspace package has no version here.
    const version = npmInstallVersion(packages.get(location));
    return version === null ? null : { version, locator: npmLocator(name, version, location) };
  };
}

function bunInstanceLookup(installs: ReadonlyMap<string, BunInstall>): PlacedInstanceLookup {
  return (directory, importer, name) => {
    const key = bunInstallKeys(directory, importer.name, name).find((candidate) => installs.has(candidate)) ?? "";
    return installs.get(key)?.instance ?? null;
  };
}

function yarnInstanceLookup(
  installs: YarnInstalls,
  catalogs: Record<string, unknown>,
  resolutions: YarnResolutions,
): PlacedInstanceLookup {
  return (directory, importer, name) => {
    const { installRange, isPeerOnly } = importer.dependencies.get(name)!;
    // A resolution applies to what the manifest spells, so before the catalog.
    const resolved = resolvedYarnRange(resolutions, { owner: importer.name, name, declared: installRange, directory });
    return isPeerOnly ? null : admittedInstall(installs, name, catalogedRange(catalogs, name, resolved));
  };
}

/** The catalogs are in a file at the root. */
function catalogedRange(catalogs: Record<string, unknown>, name: string, resolved: ResolvedRange): ResolvedRange {
  const range = catalogRangeOf(catalogs, name, resolved.range);
  return range === null || range === resolved.range ? resolved : { range, origin: "." };
}

/** An edit by hand can leave a version that the range rejects. */
function admittedInstall(installs: YarnInstalls, name: string, resolved: ResolvedRange): LockInstance | null {
  const instance = firstInstall(installs, yarnInstallDescriptors(name, resolved));
  return instance !== null && admits(resolved.range, instance.version) ? instance : null;
}

/** The keys that Yarn 1 writes already hold every range that a resolution replaced. */
function yarnClassicInstanceLookup(installs: YarnInstalls): PlacedInstanceLookup {
  return (_, importer, name) => firstInstall(installs, yarnInstallKeys(importer, name, importer.dependencies.get(name)!.installRange));
}

function firstInstall(installs: YarnInstalls, descriptors: readonly string[]): LockInstance | null {
  return descriptors.flatMap((descriptor) => installs.get(descriptor) ?? [])[0] ?? null;
}

/** Reads `catalog:` and `catalog:group`, or gives `null` when the catalog lacks the package. Any other range stays as it is. */
function catalogRangeOf(catalogs: Record<string, unknown>, name: string, range: string): string | null {
  const group = range.match(/^catalog:(.*)$/u)?.[1]?.trim();
  if (group === undefined) return range;
  return catalogGroups(catalogs, group).map((entries) => ownValue(entries, name)).find((candidate) => typeof candidate === "string") ?? null;
}

/** `catalog` and `catalogs.default` stand in for each other. Yarn keeps them apart where a file has both, and Bun rejects a package in both. */
function catalogGroups({ catalog, catalogs }: Record<string, unknown>, group: string): unknown[] {
  const named = ownValue(catalogs, group || "default");
  if (group === "") return [catalog, named];
  return group === "default" ? [named, catalog] : [named];
}

function npmLocator(name: string, version: string, location: string): string {
  return `npm:${name}@${version}#${normalizeRelative(location)}`;
}

interface InstallOverride {
  /** The package whose dependency it is for, or `null` for one in any place. */
  readonly parent: PnpmOverrideSelector | null;
  readonly target: PnpmOverrideSelector;
  /** `undefined` for a `$name` that the root manifest does not declare, and `null` for a package that the catalog lacks. */
  readonly range: string | null | undefined;
}

/** Bun reads the catalogs in `workspaces` or beside it. */
function manifestCatalogs(manifest: Record<string, unknown>): Record<string, unknown> {
  return { ...manifest, ...Object.fromEntries(objectEntries(manifest.workspaces)) };
}

/** Reads `name@range`, or the `parent/name@range` of Yarn, from the outermost package in. */
function overridePath(key: string): PnpmOverrideSelector[] {
  const [names, range = null] = key.split(/(?<=[^/])@(.*)$/su, 2);
  const path = names!.match(/(?:@[^/]+\/)?[^/]+/gu) ?? [];
  return path.map((name, index) => ({ name, range: index === path.length - 1 ? range : null })).filter(({ name }) => name !== "**");
}

/**
 * The keys that lead to each range in `overrides`, from the outermost one in.
 * An importer has no parent, so what is nested deeper than its own dependencies
 * is for another package.
 */
function overrideRanges(overrides: unknown): { keys: string[]; range: string }[] {
  return objectEntries(overrides).flatMap(([key, value]) => [
    { keys: [key], value },
    ...objectEntries(value).map(([inner, range]) => ({ keys: [key, inner], value: range })),
  ]).flatMap(({ keys, value }) => {
    // One without `.` only changes what the package itself depends on.
    const range = isJsonObject(value) ? value["."] : value;
    return typeof range === "string" ? [{ keys, range }] : [];
  });
}

/** The packages that the keys name, from the outermost one in. Bun also reads the `parent>name` of pnpm. */
function selectorPath(keys: readonly string[]): PnpmOverrideSelector[] {
  return keys.flatMap(splitPnpmOverrideKey).filter((key) => key !== null).flatMap(overridePath);
}

/** Every override that can be for a dependency of an importer. */
function installOverrides(overrides: unknown, manifest: Record<string, unknown>): InstallOverride[] {
  const declared = dependenciesOf(manifest);
  const catalogs = manifestCatalogs(manifest);
  // `$name` stands for the range that the root manifest declares.
  const dereferenced = (range: string) => range.startsWith("$") ? declared.get(range.slice(1))?.installRange : range;
  return overrideRanges(overrides).flatMap(({ keys, range: written }) => {
    const [target, parent = null, ...above] = selectorPath(keys).reverse();
    if (target === undefined || above.length > 0) return [];
    const range = dereferenced(written);
    return [{ parent, target, range: range === undefined ? undefined : catalogRangeOf(catalogs, target.name, range) }];
  });
}

/**
 * Yarn 1 matches a key from the root down, so for the dependency of an importer
 * it takes only a bare name and a key that starts with two stars. It warns
 * about a `$name` and ignores it.
 */
function isClassicResolution([key, range]: [string, unknown]): boolean {
  return (key.startsWith("**/") || trailingPackageName(key) === key) && !(typeof range === "string" && range.startsWith("$"));
}

function rootOverrides(manager: string, manifest: Record<string, unknown>): InstallOverride[] {
  // Bun reads `resolutions` only without `overrides`, and ignores a `$name` that the root does not declare. npm rejects that.
  if (manager === "bun") return installOverrides(manifest.overrides ?? manifest.resolutions, manifest).filter(({ range }) => range !== undefined);
  // Only Bun takes the name of the root for the parent of what the root itself declares.
  const overrides = manager === "yarn" ? Object.fromEntries(objectEntries(manifest.resolutions).filter(isClassicResolution)) : manifest.overrides;
  return installOverrides(overrides, manifest).filter(({ parent }) => parent === null || parent.name !== manifest.name);
}

/** The root manifest sets how many there are for one install. */
const MAX_COMPARED_OVERRIDES = 128;

/** The manifests of a scope as they are now, by their directory in it. */
type ScopeManifests = ReadonlyMap<string, Record<string, unknown> | null>;

/**
 * Keeps the installs that the manifests still lead to, because they may have
 * changed after the lockfile was written.
 */
function explainedInstalls(installs: PlacedInstalls = new Map(), manager: string, manifests: ScopeManifests): PlacedInstalls {
  if (installs.size === 0) return installs;
  const root = manifests.get(".") ?? {};
  const importers = lockedImporters([...manifests]);
  const overrides = Map.groupBy(rootOverrides(manager, root), ({ target }) => target.name);
  const catalogs = manifestCatalogs(root);
  return new Map([...installs].filter(([, install]) => (
    catalogRangeOf(catalogs, install.name, install.range) === install.catalogRange && isExplained(install, importers.get(install.directory), overrides.get(install.name) ?? [])
  )));
}

/** One of the overrides for the install has to admit the locked version, or without any the declared range. */
function isExplained(
  { catalogRange, instance, isOverridden }: PlacedInstall,
  importer: LockedImporter | undefined,
  overrides: readonly InstallOverride[],
): boolean {
  if (importer === undefined) return false;
  const reaching = overrides.filter(({ parent }) => parent === null || wildcardMatches(parent.name, importer.name));
  if (reaching.length > MAX_COMPARED_OVERRIDES) return false;
  const applicable = reaching.filter(({ parent, target }) => !isForOtherVersion(parent, importer) && !isForOtherRange(target, catalogRange));
  return applicable.length === 0 ? !isOverridden : applicable.some(({ range }) => admits(range, instance.version));
}

function isForOtherVersion(parent: PnpmOverrideSelector | null, { version }: LockedImporter): boolean {
  if (!parent?.range) return false;
  // Bun applies one with a range to no package without a version.
  return typeof version !== "string" || isOutside(parent.range, version);
}

function isForOtherRange(target: PnpmOverrideSelector, declared: string | null): boolean {
  if (target.range === null) return false;
  // Bun applies one with a range to no `catalog:` that the catalog lacks.
  return declared === null || areDisjoint(target.range, declared);
}

function admits(range: string | null | undefined, version: string): boolean {
  return typeof range === "string" && !isOutside(range, version);
}

/** The range in `npm:name@range`, or in the `npm:range` of Yarn. */
function withoutAlias(declared: string): string {
  return declared.replace(/^npm:(?:@?[^@]+@)?/u, "");
}

/** Whether the version is certainly outside the range. A tag, for example, is not read. */
function isOutside(declared: string, version: string): boolean {
  const range = withoutAlias(declared);
  if (hasPartialBound(range)) return false;
  const expanded = expandPartialCaretsAndTildes(range);
  if (!isUnadmittedPrerelease(range, version)) return semverSatisfies(version, expanded) === false;
  // Outside of any range that can be read.
  return semverSatisfies(version.split("-", 1)[0]!, expanded) !== null;
}

/** Whether the version is a prerelease and the range spells none. npm installs one for `*` when no release exists. */
function isUnadmittedPrerelease(range: string, version: string): boolean {
  return /^[\d.]+-/u.test(version) && !/\d-[\da-z]/iu.test(range) && range.trim() !== "*";
}

/** The package name at the end of a path, such as `@scope/name` in `owner/@scope/name`. */
function trailingPackageName(key: string): string {
  return key.match(/(?:@[^/]+\/)?[^/]+$/u)?.[0] ?? key;
}

/** The directory in `name@workspace:directory`, as Bun and Yarn write it. */
function workspaceProtocolPath(resolution: string): string | null {
  return resolution.match(/^(?:@[^/]+\/)?[^@/]+@workspace:(.+)$/u)?.[1] ?? null;
}

interface BunInstall extends NamedInstall {
  /** `null` for a workspace package. */
  readonly instance: LockInstance | null;
}

/** Bun names an install by its place, such as `owner/name`, with the name that the importer uses for an alias. */
function bunInstallKeys(importer: string, importerName: string | null, name: string): string[] {
  // Below the name of the root is a published package with that name.
  return importer === "." ? [name] : [`${importerName}/${name}`, name];
}

function bunResolution(entry: unknown): string {
  return Array.isArray(entry) && typeof entry[0] === "string" ? entry[0] : "";
}

function bunInstalls(packages: unknown): BunInstall[] {
  return objectEntries(packages).map(([key, entry]) => {
    const name = trailingPackageName(key);
    const resolution = bunResolution(entry);
    return { key, name, workspacePath: workspaceProtocolPath(resolution), instance: bunInstance(name, resolution) };
  });
}

/** Reads the `name@version` that Bun installed under the name that the importer uses. */
function bunInstance(name: string, resolution: string): LockInstance | null {
  const installed = resolution.match(/^((?:@[^/]+\/)?[^@/]+)@(?!workspace:|root:)(.+)$/u);
  if (installed === null) return null;
  const version = installed[2]!;
  // A URL or a Git reference holds no name to tell apart.
  const isAlias = installed[1] !== name && parseSemver(version) !== null;
  return { version, locator: `bun:${name}@${isAlias ? `npm:${resolution}` : version}` };
}

function bunInstances(installs: readonly BunInstall[]): Map<string, LockInstance[]> {
  const instances = new Map<string, LockInstance[]>();
  for (const { name, instance } of installs) {
    if (instance !== null) addLockInstance(instances, name, instance.version, instance.locator);
  }
  sortAllLockInstances(instances);
  return instances;
}

function loadBunLock(source: string): LockLoadResult {
  const lock = parseStaticJsonc(source.trim() === "" ? "{}" : source);
  if (lock === null) return { instances: new Map(), invalidReason: "non-empty bun lockfile has no recognized static structure" };
  const installs = bunInstalls(lock.packages);
  const importers = lockedImporters(objectEntries(lock.workspaces));
  const lookup = bunInstanceLookup(new Map(installs.map((install) => [install.key, install])));
  return {
    instances: bunInstances(installs),
    linkedPackages: linkedPackagesOf(installs, importers),
    placedInstalls: placedInstalls(importers, lock, lookup),
    invalidReason: null,
  };
}

/** Yarn lists every range that it resolved to a workspace package in the header of one entry. */
function yarnWorkspaceInstalls(descriptor: string, resolution: string): NamedInstall[] {
  const workspacePath = workspaceProtocolPath(resolution);
  if (workspacePath === null) return [];
  return yarnEntryDescriptors(descriptor).map((key) => ({ name: descriptorName(key), key, workspacePath }));
}

/** Yarn 2 and later quote the whole key, and Yarn 1 each descriptor in it. */
function yarnEntryDescriptors(entryKey: string): string[] {
  return unquoteLockScalar(entryKey).split(",").map((descriptor) => descriptor.replaceAll('"', "").trim());
}

/** An entry of a directory or a local archive holds no published package, whatever else its key lists. */
function isLocalYarnEntry(entryKey: string): boolean {
  // Yarn 6 ends a relative path with the workspace package where it starts.
  return /@(?:(?:file|link|portal|workspace):|\.{0,2}\/)/u.test(entryKey.replaceAll(/::parent=[^,]*/gu, ""));
}

function yarnEntryInstalls(entryKey: string, version: string, identity: string): [string, LockInstance][] {
  return yarnEntryDescriptors(entryKey).map((key) => [key, { version, locator: yarnLocator(descriptorName(key), version, identity) }]);
}

function yarnLocator(name: string, version: string, identity: string): string {
  return `yarn:${name}@${version}#${identity}`;
}

function descriptorName(descriptor: string): string {
  return descriptor.slice(0, descriptor.indexOf("@", 1));
}

/** The version that the lockfile records for an install, or `null` for one without a version, such as a link. */
function npmInstallVersion(data: unknown): string | null {
  return isJsonObject(data) && typeof data.version === "string" ? data.version : null;
}

function collectNpmInstalls(packages: Record<string, unknown>, result: Map<string, LockInstance[]>): void {
  for (const [location, data] of Object.entries(packages)) {
    const name = npmInstallName(location);
    const version = npmInstallVersion(data);
    if (name === null || version === null) continue;
    addLockInstance(result, name, version, npmLocator(name, version, location));
  }
}

function collectJsonLockInstances(lock: Record<string, unknown>, result: Map<string, LockInstance[]>): void {
  // npm lockfile v2 repeats its authoritative `packages` inventory in
  // `dependencies`, where a linked workspace package looks like a `file:`
  // install. Only v1 has no `packages`.
  if (isJsonObject(lock.packages)) {
    collectNpmInstalls(lock.packages, result);
    return;
  }
  if (!isJsonObject(lock.dependencies)) return;
  for (const [name, data] of Object.entries(lock.dependencies)) {
    const version = npmInstallVersion(data);
    if (version !== null) addLockInstance(result, name, version, `npm:${name}@${version}`);
  }
}

function collectPnpInstances(data: Record<string, unknown>, result: Map<string, LockInstance[]>): void {
  const registry = data.packageRegistryData;
  if (!Array.isArray(registry)) return;
  for (const packageEntry of registry) {
    if (!Array.isArray(packageEntry) || typeof packageEntry[0] !== "string" || !Array.isArray(packageEntry[1])) continue;
    const name = packageEntry[0];
    for (const referenceEntry of packageEntry[1]) {
      if (!Array.isArray(referenceEntry) || typeof referenceEntry[0] !== "string") continue;
      const reference = referenceEntry[0];
      if (reference.startsWith("workspace:")) continue;
      const version = reference.replace(/^.*#npm:/u, "").replace(/^npm:/u, "");
      const locator = reference.startsWith("npm:") ? `yarn:${name}@${version}` : `yarn:${name}@${reference}`;
      addLockInstance(result, name, version, locator);
    }
  }
}

function stableYarnIdentity(value: string, root: string): string {
  const canonicalRoot = path.resolve(root);
  let repositoryRelative = value.split(canonicalRoot).join(".");
  // The worker canonicalizes its root (for example /var -> /private/var on
  // macOS), while a lockfile may retain the lexical checkout path. Normalize
  // absolute file-like references through the repository directory name too.
  if (/(?:portal|link|file):/u.test(repositoryRelative)) {
    const basename = path.basename(canonicalRoot).replace(/[|\\{}()[\]^$+*?.]/gu, "\\$&");
    repositoryRelative = repositoryRelative.replace(
      new RegExp(`(?:[A-Za-z]:)?[/\\\\](?:[^/\\\\]+[/\\\\])*${basename}(?=[/\\\\]|$)`, "gu"),
      ".",
    );
  }
  try {
    const parsed = new URL(repositoryRelative);
    parsed.username = "";
    parsed.password = "";
    return parsed.toString();
  } catch {
    return repositoryRelative;
  }
}

function canonicalYarnDescriptor(value: string, root: string): string {
  return value
    .split(",")
    .map((descriptor) => stableYarnIdentity(descriptor.trim(), root))
    .filter(Boolean)
    .sort()
    .join(",");
}

type YarnInstalls = ReadonlyMap<string, LockInstance | undefined>;

interface LockLoadResult {
  instances: Map<string, LockInstance[]>;
  /** The directories that pnpm locks here, also those without a dependency. */
  importers?: ReadonlySet<string>;
  importerResolutions?: ReadonlyMap<string, PnpmImporterResolution>;
  overrides?: PnpmOverrides;
  linkedPackages?: LinkedPackages;
  placedInstalls?: PlacedInstalls;
  /** By descriptor, such as `lib@npm:^1.0.0`. */
  yarnInstalls?: YarnInstalls;
  /** The version of the format, 0 from Yarn 1. */
  yarnLockVersion?: number;
  invalidReason: string | null;
  /** Why only a part of a valid lockfile can be read. */
  unsupportedReason?: string;
}

function lockfileIssues(file: string, { invalidReason, unsupportedReason }: LockLoadResult): WorkspaceIssue[] {
  if (invalidReason !== null) return [{ code: "web.lockfile_invalid", path: file, reason: invalidReason }];
  return unsupportedReason === undefined ? [] : [{ code: "web.lockfile_unsupported", path: file, reason: unsupportedReason }];
}

function escapePnpmSegment(segment: string): string {
  return segment.replaceAll("\\", "\\\\").replaceAll("\0", "\\0");
}

function pnpmIndentIsValid(depth: number, ancestry: readonly string[]): boolean {
  return Number.isInteger(depth) && depth <= ancestry.length;
}

function pnpmIgnorableLine(line: string): boolean {
  return line.trim() === "" || line.trimStart().startsWith("#");
}

interface PnpmLineEntry {
  depth: number;
  key: string;
  identity: string;
  parentIdentity: string;
  rawValue: string | undefined;
}

function buildPnpmLineEntry(
  depth: number,
  key: string,
  rawValue: string | undefined,
  ancestry: string[],
  keyStack: string[],
): PnpmLineEntry {
  ancestry.length = depth;
  keyStack.length = depth;
  const parentIdentity = depth === 0 ? "" : keyStack[depth - 1]!;
  const escaped = escapePnpmSegment(key);
  const identity = depth === 0 ? escaped : `${parentIdentity}\0${escaped}`;
  ancestry.push(key);
  keyStack.push(identity);
  return { depth, key, identity, parentIdentity, rawValue };
}

function parsePnpmLineEntry(line: string, ancestry: string[], keyStack: string[]): PnpmLineEntry | null {
  const match = line.match(/^( *)(.*?):(?:[ \t]+(.*))?$/u);
  if (match === null) return null;
  const depth = match[1]!.length / 2;
  if (!pnpmIndentIsValid(depth, ancestry)) return null;
  const key = parsePnpmPattern(match[2]!);
  if (key === null) return null;
  return buildPnpmLineEntry(depth, key, match[3], ancestry, keyStack);
}

interface PnpmLockedImport extends Partial<PnpmImporterResolution> {
  readonly section: string;
}

const PNPM_INSTALL_SECTIONS: ReadonlySet<string> = new Set(["dependencies", "devDependencies", "optionalDependencies"]);
const PNPM_IMPORT_FIELDS: ReadonlySet<string> = new Set(["specifier", "version"]);

interface PnpmImporterState {
  blocks: Set<string>;
  seenKeys: Set<string>;
  /** `null` marks a name that several sections of one importer lock. */
  imports: Map<string, PnpmLockedImport | null>;
  overrides: Map<string, PnpmOverride[]>;
}

function parseOptionalPnpmPattern(rawValue: string | undefined): string | null {
  return rawValue === undefined ? null : parsePnpmPattern(rawValue);
}

function isPnpmImporterField(ancestry: readonly string[]): boolean {
  const [block, , section, , field] = ancestry;
  return ancestry.length === 5
    && block === "importers"
    && PNPM_INSTALL_SECTIONS.has(section!)
    && PNPM_IMPORT_FIELDS.has(field!);
}

/** The entry with one more field, or `null` once two sections hold the name. */
function withPnpmImportField(
  locked: PnpmLockedImport | null | undefined,
  section: string,
  field: Partial<PnpmImporterResolution>,
): PnpmLockedImport | null {
  if (locked === undefined) return { section, ...field };
  return locked?.section === section ? { ...locked, ...field } : null;
}

function recordPnpmImporterField(
  ancestry: readonly string[],
  rawValue: string | undefined,
  state: PnpmImporterState,
): void {
  const [, importer, section, name, field] = ancestry;
  if (!isPnpmImporterField(ancestry)) return;
  // pnpm locks a name once per importer, in the section it installs from. That
  // section can differ from the manifest's strongest one (`peerDependencies`).
  const key = pnpmImporterKey(importer!, name!);
  const value = parseOptionalPnpmPattern(rawValue) ?? undefined;
  state.imports.set(key, withPnpmImportField(state.imports.get(key), section!, { [field!]: value }));
}

/** Reads `name` or `name@range`. Another form, such as `name:group`, stays whole and names no package. */
function parsePnpmOverrideSelector(source: string): PnpmOverrideSelector {
  const [, name = source, range = null] = source.match(/^(@?[^@:]+)(?:@(.+))?$/u) ?? [];
  return { name, range };
}

/** Splits `parent>target`; a `>` that starts a range, as in `name@>=2`, is not a separator. */
function splitPnpmOverrideKey(key: string): [parent: string | null, target: string] {
  const separator = key.search(/[^ |@]>/u) + 1;
  return separator === 0 ? [null, key] : [key.slice(0, separator), key.slice(separator + 1)];
}

function parsePnpmOverride(key: string, rawValue: string | undefined): PnpmOverride | null {
  const specifier = parseOptionalPnpmPattern(rawValue);
  if (specifier === null) return null;
  const [parent, target] = splitPnpmOverrideKey(key);
  return {
    parent: parent === null ? null : parsePnpmOverrideSelector(parent),
    target: parsePnpmOverrideSelector(target),
    specifier,
  };
}

function recordPnpmOverride(ancestry: readonly string[], rawValue: string | undefined, state: PnpmImporterState): void {
  if (ancestry.length !== 2 || ancestry[0] !== "overrides") return;
  const override = parsePnpmOverride(ancestry[1]!, rawValue);
  if (override !== null) addPnpmOverride(state.overrides, override);
}

function addPnpmOverride(overrides: Map<string, PnpmOverride[]>, override: PnpmOverride): void {
  const key = override.target.name.includes("*") ? "*" : override.target.name;
  const recorded = overrides.get(key);
  if (recorded === undefined) overrides.set(key, [override]);
  else recorded.push(override);
}

function isOrphanPnpmEntry(entry: PnpmLineEntry, state: PnpmImporterState): boolean {
  return entry.depth > 0 && !state.blocks.has(entry.parentIdentity);
}

function recordPnpmEntryKey(entry: PnpmLineEntry, state: PnpmImporterState): void {
  state.seenKeys.add(entry.identity);
  if (entry.rawValue === undefined) state.blocks.add(entry.identity);
}

function applyParsedPnpmEntry(entry: PnpmLineEntry, ancestry: readonly string[], state: PnpmImporterState): boolean {
  if (isOrphanPnpmEntry(entry, state)) return true;
  if (state.seenKeys.has(entry.identity)) return false;
  recordPnpmEntryKey(entry, state);
  recordPnpmImporterField(ancestry, entry.rawValue, state);
  recordPnpmOverride(ancestry, entry.rawValue, state);
  return true;
}

function applyPnpmLine(line: string, ancestry: string[], keyStack: string[], state: PnpmImporterState): boolean {
  const entry = parsePnpmLineEntry(line, ancestry, keyStack);
  if (entry !== null) return applyParsedPnpmEntry(entry, ancestry, state);
  ancestry.length = 0;
  keyStack.length = 0;
  return true;
}

function createPnpmImporterState(): PnpmImporterState {
  return {
    blocks: new Set(),
    seenKeys: new Set(),
    imports: new Map(),
    overrides: new Map(),
  };
}

function isCompletePnpmImport(locked: PnpmLockedImport): locked is PnpmLockedImport & PnpmImporterResolution {
  const { specifier, version } = locked;
  return specifier !== undefined && version !== undefined;
}

function buildPnpmImporterResolutions(state: PnpmImporterState): ReadonlyMap<string, PnpmImporterResolution> {
  const result = new Map<string, PnpmImporterResolution>();
  for (const [key, locked] of state.imports) {
    if (locked !== null && isCompletePnpmImport(locked)) {
      result.set(key, { specifier: locked.specifier, version: locked.version });
    }
  }
  return result;
}

function parsePnpmImporters(lines: readonly string[]): Pick<LockLoadResult, "importerResolutions" | "overrides"> {
  const ancestry: string[] = [];
  const keyStack: string[] = [];
  const state = createPnpmImporterState();
  for (const line of lines) {
    if (pnpmIgnorableLine(line)) continue;
    if (!applyPnpmLine(line, ancestry, keyStack, state)) return {};
  }
  return { importerResolutions: buildPnpmImporterResolutions(state), overrides: state.overrides };
}

function isYamlDocumentStart(line: string): boolean {
  return /^---(?:\s|$)/u.test(line);
}

/** A mapping key and its `:`. Inside quotes, `: ` and ` #` belong to the key. */
const YAML_KEY = /^\s*(?:(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*')\s*:|[^\s"'{].*?:(?!\S))/u;

/** Whether a line is a key with no value on it, or with `{}`. A comment can follow. */
function hasEmptyYamlValue(line: string): boolean {
  const key = line.match(YAML_KEY)?.[0];
  return key !== undefined && /^(?:\s*\{\})?(?:\s*$|\s+#)/u.test(line.slice(key.length));
}

/** The lines below `importers:`, without blank lines and comment lines. */
function pnpmImporterLines(lines: readonly string[]): readonly string[] {
  const importers = lines.findIndex((line) => line.startsWith("importers:") && hasEmptyYamlValue(line));
  if (importers < 0) return [];
  const next = lines.findIndex((line, index) => index > importers && /^[^\s#]/u.test(line));
  return lines.slice(importers + 1, next < 0 ? undefined : next).filter((line) => !pnpmIgnorableLine(line));
}

function indentOf(line: string): number {
  return line.search(/\S/u);
}

/** Splits lines at each one that starts a block, and drops those before the first. */
function lineBlocks(lines: readonly string[], startsBlock: (line: string) => boolean): readonly (readonly string[])[] {
  const starts = lines.flatMap((line, index) => startsBlock(line) ? [index] : []);
  return starts.map((start, position) => lines.slice(start, starts[position + 1]));
}

/**
 * The nested keys that hold a mapping, on their line or below it. pnpm writes a
 * key of more than 1,024 characters as `? key`, with the value on the next line.
 */
function pnpmBlockKeys(lines: readonly string[]): string[] {
  return lines
    .map((line) => line.replace(/^(\s+)\? (.*?)(?:\s+#.*)?$/u, "$1$2:"))
    .filter((line) => /^\s{2,}/u.test(line) && /^\s*(?:$|[{#])/u.test(line.replace(YAML_KEY, "")))
    .map((line) => unquoteLockScalar(line.match(YAML_KEY)?.[0].replace(/\s*:$/u, "") ?? ""));
}

function withoutPnpmPeers(instance: string): string {
  return instance.replace(/\(.*$/u, "");
}

/**
 * The keys that can name an installed instance. Since lockfile v9, `packages`
 * describes what the registry has, and `snapshots` lists the installs with their
 * peers. A description counts only when no install of its version was read.
 * `patchedDependencies` names versions to patch, not installs.
 */
function pnpmInstanceKeys(lines: readonly string[]): string[] {
  const blocks = lineBlocks(lines, (line) => /^[^\s#]/u.test(line));
  const keysOf = (isIncluded: (section: string) => boolean) => pnpmBlockKeys(blocks.filter(([section]) => isIncluded(section!)).flat());
  const installed = keysOf((section) => !/^(?:packages|patchedDependencies):/u.test(section));
  const installedVersions = new Set(installed.map(withoutPnpmPeers));
  return [...installed, ...keysOf((section) => section.startsWith("packages:")).filter((key) => !installedVersions.has(withoutPnpmPeers(key)))];
}

/** The lines of each importer: its own key, then everything below it. */
function pnpmImporterBlocks(lines: readonly string[]): readonly (readonly string[])[] {
  const importerLines = pnpmImporterLines(lines);
  const importerIndent = indentOf(importerLines[0] ?? "");
  return lineBlocks(importerLines, (line) => indentOf(line) <= importerIndent);
}

function pnpmImporterDirectories(lines: readonly string[]): Set<string> {
  const keys = pnpmImporterBlocks(lines).map(([importer = ""]) => importer.match(YAML_KEY)?.[0] ?? "");
  return new Set(keys.map((key) => unquoteLockScalar(key.replace(/\s*:$/u, ""))));
}

/**
 * Only the keys directly below an importer are sections: a package can have the
 * name of one. An inline mapping that is not empty can hold any section.
 */
function hasNoApplicationSection([importer = "", ...below]: readonly string[]): boolean {
  const sectionIndent = indentOf(below[0] ?? "");
  return hasEmptyYamlValue(importer) && !below.some((line) => indentOf(line) === sectionIndent
    && /^\s+(?:\{|(["']?)(?:dependencies|devDependencies|optionalDependencies)\1\s*:)/u.test(line));
}

/** A lockfile document whose importers declare no application dependencies. */
function isPnpmEnvironmentDocument(lines: readonly string[]): boolean {
  const importers = pnpmImporterBlocks(lines);
  return importers.length > 0 && importers.every(hasNoApplicationSection);
}

/** Where the document that a leading `---` opens ends, or 0 without that marker. */
function leadingDocumentEnd(lines: readonly string[]): number {
  const start = lines.findIndex((line) => !pnpmIgnorableLine(line));
  if (!isYamlDocumentStart(lines[start] ?? "")) return 0;
  const next = lines.findIndex((line, index) => index > start && isYamlDocumentStart(line));
  return next < 0 ? lines.length : next;
}

/**
 * The lines that lock the application. pnpm puts an environment document,
 * which locks pnpm itself and its config dependencies, between a leading
 * `---` and the next one. A leading document that locks an application stays,
 * so that keys repeated across documents remain ambiguous.
 * `pnpm_application_lines` in depgraph-core applies the same rule.
 */
function pnpmApplicationLines(lines: readonly string[]): readonly string[] {
  const end = leadingDocumentEnd(lines);
  return isPnpmEnvironmentDocument(lines.slice(0, end)) ? lines.slice(end) : lines;
}

/** pnpm writes an environment document alone until the application has a lock. */
function pnpmLockIsRecognized(sourceLines: readonly string[], applicationLines: readonly string[]): boolean {
  const hasApplication = applicationLines.some((line) => !pnpmIgnorableLine(line) && !isYamlDocumentStart(line));
  return (hasApplication ? applicationLines : sourceLines).some((line) => /^lockfileVersion\s*:/u.test(line));
}

/**
 * The version of a lockfile in the JSON-like form that pnpm 12.19 writes with
 * `lockfile.format: v13`, or null for the form of v9 and earlier.
 */
function pnpmJsonLockVersion(lines: readonly string[]): string | null {
  const opening = lines.findIndex((line) => !pnpmIgnorableLine(line) && !isYamlDocumentStart(line));
  const start = lines.slice(opening, opening + 10).join("\n");
  return /^\{\s*"lockfileVersion"\s*:\s*"([^"]+)"/u.exec(start)?.[1] ?? null;
}

/** pnpm can still change the form, so only the packages that it has in common with v9 are read. */
function pnpmUnsupportedFormat(lines: readonly string[]): Pick<LockLoadResult, "invalidReason" | "unsupportedReason"> | null {
  const version = pnpmJsonLockVersion(lines);
  return version === null ? null : {
    invalidReason: null,
    unsupportedReason: `pnpm lockfile version ${version} is not supported; the versions read from it can be incomplete`,
  };
}

/**
 * `isPackage` tells for which directories of the lockfile's importers there is a
 * manifest. It compares the text, so the lockfile cannot spell a deep path to one.
 */
async function loadLockInstances(
  root: string,
  manager: string,
  lockfile: string | null,
  isPackage: (directory: string) => boolean = () => false,
): Promise<LockLoadResult> {
  const result = new Map<string, LockInstance[]>();
  if (lockfile === null) return { instances: result, invalidReason: null };
  const absolute = path.join(root, lockfile);
  if (lockfile.endsWith(".json")) {
    const source = await readUtf8(root, absolute);
    if (source === null) return { instances: result, invalidReason: "lock metadata could not be read within the repository boundary" };
    let value: Record<string, unknown> | null = null;
    try {
      const parsed: unknown = JSON.parse(source.replace(/^\uFEFF/u, ""));
      if (isJsonObject(parsed)) value = parsed;
    } catch {
      // Reported below using the same stable diagnostic for all JSON locks.
    }
    if (value === null) return { instances: result, invalidReason: "lock metadata is not a valid JSON object" };
    collectJsonLockInstances(value, result);
    if (lockfile === ".pnp.data.json") {
      if (!Array.isArray(value.packageRegistryData)) {
        return { instances: result, invalidReason: ".pnp.data.json has no static packageRegistryData array" };
      }
      collectPnpInstances(value, result);
    }
    sortAllLockInstances(result);
    const entries = objectEntries(value.packages);
    const importers = lockedImporters(entries.filter(([location]) => npmInstallName(location) === null));
    return {
      instances: result,
      linkedPackages: npmLinkedPackages(entries, importers),
      placedInstalls: placedInstalls(
        new Map([...importers].filter(([directory]) => isPackage(directory))), {}, npmInstanceLookup(new Map(entries)),
      ),
      invalidReason: null,
    };
  }
  const source = await readUtf8(root, absolute);
  if (source === null) return { instances: result, invalidReason: "lockfile could not be read within the repository boundary" };
  if (lockfile.endsWith(".lockb")) return { instances: result, invalidReason: null };
  if (manager === "bun") return loadBunLock(source);
  let structurallyRecognized = source.trim() === "";
  let pnpmLines: readonly string[] = [];
  let linkedPackages: LinkedPackages = new Map();
  let yarnInstalls: YarnInstalls = new Map();
  let yarnLockVersion = 0;
  let unsupportedReason: string | undefined;
  if (manager === "pnpm") {
    const sourceLines = source.replace(/^\uFEFF/u, "").split(/\r?\n/u);
    pnpmLines = pnpmApplicationLines(sourceLines);
    structurallyRecognized ||= pnpmLockIsRecognized(sourceLines, pnpmLines);
    for (const key of pnpmInstanceKeys(pnpmLines)) {
      const nativeLocator = key.replace(/^\//u, "");
      const parsed = nativeLocator.match(/^((?:@[^/()\s]+\/)?[^@()\s]+)@([^()\s]+)(?:\(.*\))?$/u);
      if (parsed?.[1] && parsed[2]) addLockInstance(result, parsed[1], parsed[2], `pnpm:${nativeLocator}`);
    }
  } else if (manager === "yarn") {
    const lock = parseYarnLock(source);
    structurallyRecognized ||= lock.isRecognized;
    yarnLockVersion = lock.formatVersion;
    unsupportedReason = lock.unsupportedReason;
    const linkInstalls: NamedInstall[] = [];
    const yarnEntries: [string, LockInstance][] = [];
    for (const { descriptor, version, resolution, resolved } of lock.entries) {
      if (!version) continue;
      linkInstalls.push(...yarnWorkspaceInstalls(descriptor, resolution));
      // The manifest-level selector handles local packages using the
      // owning package's declaration.
      if (isLocalYarnEntry(descriptor)) continue;
      const nativeIdentity = resolution
        ? `resolution:${stableYarnIdentity(resolution, root)}`
        : resolved ? `resolved:${stableYarnIdentity(resolved, root)}` : `descriptor:${canonicalYarnDescriptor(descriptor, root)}`;
      const names = [...descriptor.matchAll(/(?:^|,\s*)"?((?:@[^/]+\/)?[^@",\s]+)@/gu)].map((match) => match[1]!).filter(Boolean);
      for (const name of names) addLockInstance(result, name, version, yarnLocator(name, version, nativeIdentity));
      yarnEntries.push(...yarnEntryInstalls(descriptor, version, nativeIdentity));
    }
    linkedPackages = linkedPackagesOf(linkInstalls);
    yarnInstalls = yarnInstallsOf(yarnEntries);
  }
  sortAllLockInstances(result);
  return {
    instances: result,
    linkedPackages,
    yarnInstalls,
    yarnLockVersion,
    ...(unsupportedReason === undefined ? {} : { unsupportedReason }),
    ...(manager === "pnpm" ? parsePnpmImporters(pnpmLines) : {}),
    ...(structurallyRecognized ? { importers: pnpmImporterDirectories(pnpmLines) } : {}),
    invalidReason: structurallyRecognized ? null : `non-empty ${manager} lockfile has no recognized static structure`,
    ...pnpmUnsupportedFormat(pnpmLines),
  };
}

/** `yarn.lock` does not say which importer an entry is for, so this follows the manifests of the scope, by their directory in it. */
async function yarnPlacedInstalls(root: string, settings: string | null, { yarnInstalls = new Map(), yarnLockVersion = 0 }: LockLoadResult, manifests: ScopeManifests): Promise<PlacedInstalls> {
  const catalogs = parseYarnCatalogs(settings === null ? null : await readUtf8(root, path.join(root, settings)));
  // Yarn 4 writes 8 and later.
  const resolutions = { entries: objectEntries(manifests.get(".")?.resolutions), isRangeVerbatim: yarnLockVersion < 8 };
  const importers = lockedImporters(yarnManifests(manifests));
  const directories = new Map([...importers].map(([directory, { name }]) => [name, directory]));
  const lookup = yarnInstanceLookup(withParentDirectories(yarnInstalls, directories), catalogs, resolutions);
  return placedInstalls(importers, catalogs, lookup);
}

function yarnClassicInstalls(installs: YarnInstalls, manifests: ScopeManifests): PlacedInstalls {
  const placed = placedInstalls(lockedImporters([...manifests]), {}, yarnClassicInstanceLookup(installs));
  return explainedInstalls(placed, "yarn", manifests);
}

/**
 * From Yarn 2, `devDependencies` win where another section lists the package
 * too, and a package without a name gets one from its directory.
 */
function yarnManifests(manifests: ScopeManifests): [string, Record<string, unknown>][] {
  return [...manifests].flatMap(([local, manifest]) => (manifest === null ? [] : [[local, {
    ...manifest,
    name: manifest.name || yarnWorkspaceName(local),
    optionalDependencies: Object.fromEntries([manifest.optionalDependencies, manifest.devDependencies].flatMap(objectEntries)),
  }]]));
}

/** `settings` is the `.yarnrc.yml` in the inventory, because an edit of any other file does not reach a cached scan. */
async function currentInstalls(root: string, settings: string | null, manager: string, loaded: LockLoadResult, manifests: ScopeManifests): Promise<PlacedInstalls> {
  const { yarnInstalls, yarnLockVersion } = loaded;
  if (!yarnInstalls?.size) return explainedInstalls(loaded.placedInstalls, manager, manifests);
  return yarnLockVersion === 0 ? yarnClassicInstalls(yarnInstalls, manifests) : yarnPlacedInstalls(root, settings, loaded, manifests);
}

interface PackageLockfile {
  member: string;
  lockfile: string;
  loaded: LockLoadResult;
}

interface PackageLockfiles {
  locks: PackageLockfile[];
  issues: WorkspaceIssue[];
}

interface ScopeMembers {
  files: ReadonlySet<string>;
  /** The names of the files in a directory that tell its package manager or lockfile. */
  evidenceIn: (directory: string) => ReadonlySet<string>;
  branches: BranchSetting;
  /** By the root of a scope, the directories that its lockfile has, if they can be read. */
  importers: ReadonlyMap<string, ReadonlySet<string> | undefined>;
  members: (scopeRoot: string) => readonly string[];
}

/** The directories that the lockfile of the workspace locks, or `undefined` for one that can lock every package. */
function sharedImporters(scope: WorkspaceScope, isShared: boolean | null, importers: ScopeMembers["importers"]): ReadonlySet<string> | undefined {
  if (isShared === true) return undefined;
  return isShared === false || scope.lockfile === null ? new Set() : importers.get(scope.root);
}

/** The lockfiles of the workspace packages that the lockfile of their workspace does not lock. */
async function separateLockfiles(root: string, scope: WorkspaceScope, { files, evidenceIn, branches, importers, members }: ScopeMembers) {
  const source = await pnpmWorkspaceSource(root, scope.root, files);
  const shared = sharedImporters(scope, pnpmWorkspaceFlag(source, "sharedWorkspaceLockfile"), importers);
  if (shared === undefined) return [];
  return members(scope.root)
    .filter((member) => member !== scope.root && !shared.has(normalizeRelative(path.relative(scope.root, member))))
    .map((member) => ({ member, ...findPnpmLockfile(branches, scope.root, evidenceIn(member)) }));
}

async function loadPackageLockfile(root: string, member: string, name: string | null): Promise<PackageLockfile[]> {
  if (name === null) return [];
  const lockfile = `${member}/${name}`;
  return [{ member, lockfile, loaded: await loadLockInstances(root, "pnpm", lockfile) }];
}

/** The lockfile of each workspace package that the lockfile of its workspace does not lock. */
async function packageLockfiles(root: string, scopes: readonly WorkspaceScope[], scopeMembers: ScopeMembers): Promise<PackageLockfiles> {
  const pnpmScopes = scopes.filter(({ manager }) => manager === "pnpm");
  const selected = (await Promise.all(pnpmScopes.map((scope) => separateLockfiles(root, scope, scopeMembers)))).flat();
  const locks = (await Promise.all(selected.map(({ member, lockfile }) => loadPackageLockfile(root, member, lockfile)))).flat();
  const unread = selected.flatMap(({ member, unread: { files, reason } }) => filesIssues("web.lockfile_unsupported", member, files, reason));
  return { locks, issues: [...unread, ...locks.flatMap(({ lockfile, loaded }) => lockfileIssues(lockfile, loaded))] };
}

function pnpmPackageScope(member: string, lockfile: string, loaded: LockLoadResult): WorkspaceScope {
  return {
    root: member,
    manager: "pnpm",
    lockfile,
    lockInstances: loaded.instances,
    importerResolutions: loaded.importerResolutions ?? new Map(),
    overrides: loaded.overrides ?? new Map(),
    placedInstalls: new Map(),
  };
}

export async function discoverWorkspace(root: string, allFiles: string[]): Promise<Workspace> {
  const relativeFiles = new Set(allFiles.map((file) => normalizeRelative(path.relative(root, file))));
  const issues: WorkspaceIssue[] = [];
  const rootManifestPath = path.join(root, "package.json");
  const rootLoad = relativeFiles.has("package.json") ? await loadManifest(root, rootManifestPath) : { manifest: null };
  const rootManifest = rootLoad.manifest;
  if (rootLoad.issue) issues.push(rootLoad.issue);
  const rootPnpmWorkspaceFile = pnpmWorkspaceFileFor(".", relativeFiles);
  const pnpmSource = rootPnpmWorkspaceFile === null ? null : await readUtf8(root, path.join(root, rootPnpmWorkspaceFile));
  const manifestCandidates = allFiles
    .filter((file) => path.basename(file) === "package.json")
    .map((file) => ({ file, relative: normalizeRelative(path.relative(root, path.dirname(file))) }));
  const manifestLoads = new Map<string, Awaited<ReturnType<typeof loadManifest>>>();
  manifestLoads.set(".", rootLoad);
  const nonRootCandidates = manifestCandidates.filter((candidate) => candidate.relative !== ".");
  const manifestBatchSize = 32;
  for (let offset = 0; offset < nonRootCandidates.length; offset += manifestBatchSize) {
    const batch = nonRootCandidates.slice(offset, offset + manifestBatchSize);
    const loadedBatch = await Promise.all(batch.map((candidate) => loadManifest(root, candidate.file)));
    for (let index = 0; index < batch.length; index += 1) {
      manifestLoads.set(batch[index]!.relative, loadedBatch[index]!);
    }
  }
  // A repository can contain a package manager workspace below the scan root.
  // Keep each rule relative to the directory which declares it so nested
  // package globs are not accidentally interpreted from the repository root.
  const workspaceRootPaths = new Set<string>(["."]);
  const pnpmWorkspaceNames = new Set(["pnpm-workspace.yaml", "pnpm-workspace.yml"]);
  for (const file of allFiles) {
    if (!pnpmWorkspaceNames.has(path.basename(file))) continue;
    workspaceRootPaths.add(normalizeRelative(path.relative(root, path.dirname(file))));
  }
  for (const candidate of manifestCandidates) {
    const manifest = manifestLoads.get(candidate.relative)?.manifest;
    const yamlPath = pnpmWorkspaceFileFor(candidate.relative, relativeFiles);
    if (manifest !== null && manifest !== undefined && (
      Object.hasOwn(manifest, "workspaces")
      || yamlPath !== null
    )) workspaceRootPaths.add(candidate.relative);
  }
  const workspaceRules: WorkspaceRule[] = [];
  for (const workspaceRoot of [...workspaceRootPaths].sort(compareUtf8)) {
    const manifest = manifestLoads.get(workspaceRoot)?.manifest ?? null;
    const yamlPath = pnpmWorkspaceFileFor(workspaceRoot, relativeFiles);
    const yaml = workspaceRoot === "." ? pnpmSource : yamlPath === null
      ? null
      : await readUtf8(root, path.join(root, ...yamlPath.split("/")));
    // pnpm treats pnpm-workspace.yaml as the workspace declaration for that
    // root. Do not merge package.json workspaces into it: doing so can make a
    // package selected by one declaration appear in the other manager's scope.
    const { patterns, unread } = yaml === null
      ? { patterns: manifestPatterns(manifest), unread: null }
      : await pnpmPackages(yamlPath!, yaml, { root, files: relativeFiles });
    if (unread !== null) issues.push({ code: "web.pnpm_workspace_unsupported", path: yamlPath!, reason: unread });
    const globs = workspaceGlobs(patterns);
    workspaceRules.push({ root: workspaceRoot, globs, isUnread: unread !== null, pnpmFile: yamlPath });
    issues.push(...globs.unsupported.map((pattern): WorkspaceIssue => ({
      code: "web.workspace_pattern_unsupported",
      path: yamlPath ?? normalizeRelative(path.join(workspaceRoot, "package.json")),
      reason: `workspace pattern ${JSON.stringify(pattern.slice(0, 256))} was not fully applied: it is too large, leaves the workspace, or is read differently by package managers`,
    })));
  }
  const containingWorkspaceRule = (relative: string): WorkspaceRule | undefined => workspaceRules
    .filter((rule) => {
      const local = normalizeRelative(path.relative(rule.root, relative));
      return local === "." || (local !== ".." && !local.startsWith("../"));
    })
    .sort((left, right) => right.root.length - left.root.length || compareUtf8(left.root, right.root))[0];
  const pnpmRuleOf = (manifest: string): WorkspaceRule | undefined => {
    const directory = path.posix.dirname(manifest);
    const rule = containingWorkspaceRule(directory);
    return rule?.pnpmFile && isMember(rule, directory) ? rule : undefined;
  };
  for (const [rule, manifests] of Map.groupBy(packagesWithoutJson(relativeFiles), pnpmRuleOf)) {
    if (rule?.pnpmFile) issues.push({ code: "web.package_manifest_unsupported", path: rule.pnpmFile, reason: unreadManifestsReason(manifests) });
  }
  // Every manifest is an analysis unit. A manifest excluded by its nearest
  // workspace declaration keeps an isolated package/lock scope, so it can be
  // scanned and its own dependencies can be resolved without becoming a
  // candidate for the containing workspace or a sibling workspace.
  const packageScopeRoots = new Map<string, string>();
  const standalonePackagePaths = new Set<string>();
  const possibleMemberPaths = new Set<string>();
  for (const candidate of manifestCandidates) {
    const rule = containingWorkspaceRule(candidate.relative);
    if (rule === undefined) {
      packageScopeRoots.set(candidate.relative, candidate.relative);
      if (candidate.relative !== ".") standalonePackagePaths.add(candidate.relative);
      continue;
    }
    const local = normalizeRelative(path.relative(rule.root, candidate.relative));
    const included = isMember(rule, candidate.relative);
    packageScopeRoots.set(candidate.relative, included ? rule.root : candidate.relative);
    if (included) continue;
    standalonePackagePaths.add(candidate.relative);
    if (rule.isUnread || rule.globs.mayInclude(local)) possibleMemberPaths.add(candidate.relative);
  }
  const scopeRootPaths = new Set([...workspaceRootPaths, ...packageScopeRoots.values()]);
  const yarnSettings = (scopeRoot: string) => {
    const file = normalizeRelative(path.join(scopeRoot, ".yarnrc.yml"));
    return relativeFiles.has(file) ? file : null;
  };
  const packagesByScope = Map.groupBy(packageScopeRoots, ([, scopeRoot]) => scopeRoot);
  const scopeManifests = (scopeRoot: string): ScopeManifests => new Map((packagesByScope.get(scopeRoot) ?? [])
    .map(([relative]) => [normalizeRelative(path.relative(scopeRoot, relative)), manifestLoads.get(relative)?.manifest ?? null]));
  const repository = await repositoryIdentity(root, rootManifest, allFiles);
  const evidence = Map.groupBy([...relativeFiles].filter((file) => isManagerEvidence(path.posix.basename(file))), path.posix.dirname);
  const evidenceIn = (directory: string): Set<string> => new Set((evidence.get(directory) ?? []).map((file) => path.posix.basename(file)));
  const branches = await readBranchSetting(root);
  const rootDetection = await detectManager(root, ".", rootManifest, evidenceIn("."), branches);
  const { manager, lockfile } = rootDetection;
  issues.push(...managerIssues(rootDetection, "."));
  if (lockfile === "bun.lockb") {
    issues.push({
      code: "web.lockfile_unsupported",
      path: lockfile,
      reason: "binary bun.lockb cannot be interpreted by the safe static scanner; use Bun's text bun.lock format for exact package versions",
    });
  }
  const lockLoad = await loadLockInstances(root, manager, lockfile, (directory) => manifestLoads.has(directory));
  const lockInstances = lockLoad.instances;
  if (lockfile !== null) issues.push(...lockfileIssues(lockfile, lockLoad));
  for (const [candidate, candidateManager] of LOCKFILE_MANAGERS) {
    if (!relativeFiles.has(candidate) || candidate === lockfile || rootDetection.ambiguousLockfiles.includes(candidate)) continue;
    if (candidate === ".pnp.data.json" && manager === "yarn") continue;
    if (candidate === "bun.lockb") {
      issues.push({
        code: "web.lockfile_unsupported",
        path: candidate,
        reason: "binary bun.lockb cannot be interpreted by the safe static scanner; use Bun's text bun.lock format for exact package versions",
      });
      continue;
    }
    issues.push(...lockfileIssues(candidate, await loadLockInstances(root, candidateManager, candidate)));
  }
  if (manager === "yarn" && relativeFiles.has(".pnp.data.json") && lockfile !== ".pnp.data.json") {
    const pnpLoad = await loadLockInstances(root, "yarn", ".pnp.data.json");
    issues.push(...lockfileIssues(".pnp.data.json", pnpLoad));
    if (pnpLoad.invalidReason === null) {
      // PnP's registry is the authoritative installed-instance inventory.
      // Replace same-name lock catalog entries so one PnP reference does not
      // appear twice under both a descriptor and an installed reference.
      for (const [name, instances] of pnpLoad.instances) lockInstances.set(name, instances);
      delete lockLoad.yarnInstalls;
    }
  }
  // Keep package-manager metadata scoped to the workspace root which declares
  // it. A repository may contain independent nested pnpm/yarn workspaces;
  // merging their lock catalogs would resolve an owner against a sibling
  // workspace with the same package name.
  const rootScope: WorkspaceScope = {
    root: ".",
    manager,
    lockfile,
    lockInstances,
    importerResolutions: lockLoad.importerResolutions ?? new Map(),
    overrides: lockLoad.overrides ?? new Map(),
    linkedPackages: withoutOverridden(lockLoad.linkedPackages, rootManifest),
    placedInstalls: await currentInstalls(root, yarnSettings("."), manager, lockLoad, scopeManifests(".")),
  };
  const scopes: WorkspaceScope[] = [];
  const lockedImportersByScope = new Map([[".", lockLoad.importers]]);
  for (const workspaceRoot of [...scopeRootPaths].sort(compareUtf8)) {
    if (workspaceRoot === ".") {
      scopes.push(rootScope);
      continue;
    }
    const scopeManifest = manifestLoads.get(workspaceRoot)?.manifest ?? null;
    const detected = await detectManager(root, workspaceRoot, scopeManifest, evidenceIn(workspaceRoot), branches);
    const scopeIssuesPath = (value: string): string => normalizeRelative(path.join(workspaceRoot, value));
    issues.push(...managerIssues(detected, workspaceRoot));
    if (detected.lockfile === "bun.lockb") {
      issues.push({
        code: "web.lockfile_unsupported",
        path: scopeIssuesPath(detected.lockfile),
        reason: "binary bun.lockb cannot be interpreted by the safe static scanner; use Bun's text bun.lock format for exact package versions",
      });
    }
    const isPackage = (directory: string): boolean => manifestLoads.has(directory === "." ? workspaceRoot : `${workspaceRoot}/${directory}`);
    const loaded = await loadLockInstances(path.join(root, workspaceRoot), detected.manager, detected.lockfile, isPackage);
    if (detected.lockfile !== null) issues.push(...lockfileIssues(scopeIssuesPath(detected.lockfile), loaded));
    lockedImportersByScope.set(workspaceRoot, loaded.importers);
    scopes.push({
      root: workspaceRoot,
      manager: detected.manager,
      lockfile: detected.lockfile === null ? null : scopeIssuesPath(detected.lockfile),
      lockInstances: loaded.instances,
      importerResolutions: loaded.importerResolutions ?? new Map(),
      overrides: loaded.overrides ?? new Map(),
      linkedPackages: withoutOverridden(loaded.linkedPackages, scopeManifest),
      placedInstalls: await currentInstalls(root, yarnSettings(workspaceRoot), detected.manager, loaded, scopeManifests(workspaceRoot)),
    });
  }
  if (scopes.length === 0) scopes.push(rootScope);
  const { locks: packageLocks, issues: packageLockIssues } = await packageLockfiles(root, scopes, {
    files: relativeFiles,
    evidenceIn,
    branches,
    importers: lockedImportersByScope,
    members: (scopeRoot) => (packagesByScope.get(scopeRoot) ?? []).map(([relative]) => relative),
  });
  issues.push(...packageLockIssues);
  // Every later lookup of lockfile-derived facts goes through these wrappers,
  // so a semantic checkpoint can bind exactly the facts its analysis read.
  const lockfileReads = new LockfileReadRecorder({
    manager,
    lockfile,
    scopes: [...scopes.map((scope) => ({ root: scope.root, manager: scope.manager, lockfile: scope.lockfile })), ...packageLocks.map(({ lockfile: file }) => file)],
    issues: issues
      .map((issue) => [issue.code, issue.path, issue.reason])
      .sort((left, right) => compareUtf8(left.join("\0"), right.join("\0"))),
  });
  // A lockfile the parser rejected binds the checkpoint to every fact.
  if (issues.some((issue) => issue.code === "web.lockfile_invalid" || issue.code === "web.lockfile_unsupported")) {
    lockfileReads.noteAll();
  }
  const recorded = (scope: WorkspaceScope): WorkspaceScope => ({
    ...scope,
    lockInstances: lockfileReads.record(`instances:${scope.root}`, scope.lockInstances),
    importerResolutions: lockfileReads.record(`importers:${scope.root}`, scope.importerResolutions ?? new Map<string, PnpmImporterResolution>()),
    overrides: lockfileReads.record(`overrides:${scope.root}`, scope.overrides ?? new Map<string, PnpmOverride[]>()),
    linkedPackages: lockfileReads.record(`linked-packages:${scope.root}`, scope.linkedPackages ?? new Map<string, LinkedPackage>()),
    placedInstalls: lockfileReads.record(`placed-installs:${scope.root}`, scope.placedInstalls),
  });
  const recordedScopes = scopes.map(recorded);
  const packageScopes = new Map(packageLocks.map(({ member, lockfile: file, loaded }) => [member, recorded(pnpmPackageScope(member, file, loaded))]));
  // No scope label can produce this one: scope labels start with `instances:`.
  const recordedLockInstances = lockfileReads.record("workspace-instances", lockInstances);
  const scopeByRoot = new Map(recordedScopes.map((scope) => [scope.root, scope]));
  const scopeForPackage = (relative: string): WorkspaceScope => {
    const scopeRoot = packageScopeRoots.get(relative) ?? ".";
    return scopeByRoot.get(scopeRoot) ?? recordedScopes[0]!;
  };
  const manifests = manifestCandidates;
  const standaloneManifestPaths = manifestCandidates
    .filter(({ relative }) => standalonePackagePaths.has(relative) && manifestLoads.get(relative)?.manifest !== null)
    .map(({ file }) => normalizeRelative(path.relative(root, file)))
    .sort();
  const ignoredManifestPaths = manifestCandidates
    .filter(({ relative }) => manifestLoads.get(relative)?.manifest === null)
    .map(({ file }) => normalizeRelative(path.relative(root, file)))
    .sort();
  const packages: PackageRecord[] = [];
  for (const { file, relative } of manifests.sort((left, right) => compareUtf8(left.relative, right.relative))) {
    const loaded = manifestLoads.get(relative) ?? await loadManifest(root, file);
    if (loaded.issue) issues.push(loaded.issue);
    const manifest = loaded.manifest;
    if (!manifest) continue;
    const scope = scopeForPackage(relative);
    const name = stringValue(manifest.name, relative === "." ? "workspace-root" : path.basename(relative));
    const version = stringValue(manifest.version, "0.0.0-workspace");
    const locator = `${scope.manager}:workspace:${name}@${version}#${relative}`;
    packages.push({
      absolutePath: path.dirname(file),
      relativePath: relative,
      manifestPath: normalizeRelative(path.relative(root, file)),
      manifest,
      manifestSource: loaded.source ?? null,
      name,
      version,
      locator,
      workspaceRoot: scope.root,
      manager: scope.manager,
      lockfile: scope.lockfile,
      id: stableId("package", { repository, workspace: relative, workspace_root: scope.root, manager: scope.manager, locator }),
      dependencies: dependenciesOf(manifest),
    });
  }
  if (packages.length === 0) {
    const name = "workspace-root";
    const locator = `synthetic:workspace:${name}@0.0.0#.`;
    packages.push({
      absolutePath: root,
      relativePath: ".",
      manifestPath: "package.json",
      manifest: {},
      name,
      version: "0.0.0",
      locator,
      workspaceRoot: ".",
      manager: "synthetic",
      lockfile: null,
      id: stableId("package", { repository, workspace: ".", manager: "synthetic", locator }),
      dependencies: new Map(),
    });
  }
  const packageByName = new Map<string, PackageRecord[]>();
  for (const record of packages) packageByName.set(record.name, [...(packageByName.get(record.name) ?? []), record]);
  const packageByScopeName = new Map<string, Map<string, PackageRecord[]>>();
  for (const record of packages) {
    const byName = packageByScopeName.get(record.workspaceRoot) ?? new Map<string, PackageRecord[]>();
    byName.set(record.name, [...(byName.get(record.name) ?? []), record]);
    packageByScopeName.set(record.workspaceRoot, byName);
  }
  const workspaceId = stableId("workspace", { repository, root: "." });
  const workspaceNode: GraphNode = {
    id: workspaceId,
    kind: "workspace",
    locator: `workspace://${repository}`,
    display_name: stringValue(rootManifest?.name, "Web workspace"),
    properties: {
      repository_identity: repository,
      package_manager: manager,
      lockfile,
      safe_scan: true,
    },
  };
  return {
    root,
    repositoryIdentity: repository,
    rootManifest,
    packages,
    packageByName,
    packageByScopeName,
    scopes: recordedScopes,
    packageScopes,
    manager,
    lockfile,
    lockInstances: recordedLockInstances,
    lockfileReads,
    workspaceNode,
    issues: issues.sort((left, right) => compareUtf8(`${left.path}\0${left.code}`, `${right.path}\0${right.code}`)),
    standaloneManifestPaths,
    possibleMemberPaths,
    ignoredManifestPaths,
  };
}

/**
 * Without a name in the manifest, the record is named after its directory, which
 * no import means. `selectPackageInstallCandidates` still matches that name.
 */
export function hasPackageName({ manifest }: PackageRecord): boolean {
  return stringValue(manifest.name, "") !== "";
}

const APPLICATION_MANIFEST_FIELDS = ["private", "scripts", "workspaces"] as const;

/**
 * A manifest such as `{"type":"module"}` configures a directory of the package
 * around it, so core counts its files for both. An application without a name has
 * dependencies or one of the fields above.
 */
export function onlyConfiguresDirectory(record: PackageRecord): boolean {
  return !hasPackageName(record) && record.dependencies.size === 0
    && !APPLICATION_MANIFEST_FIELDS.some((field) => Object.hasOwn(record.manifest, field));
}

export function packageProperties(record: PackageRecord, manager: string): Record<string, JsonValue> {
  return {
    name: record.name,
    version: record.version,
    package_manager: manager,
    workspace_path: record.relativePath,
    manifest_path: record.manifestPath,
    locator: record.locator,
    workspace: true,
  };
}

const workspaceScopeIndex = new WeakMap<Workspace, Map<string, WorkspaceScope>>();

/** The scopes of the lockfiles that can hold the package, the one that wins first. */
function lockingScopes(workspace: Workspace, owner: PackageRecord, name: string): (WorkspaceScope | undefined)[] {
  const own = lockfileScopeOf(workspace, owner);
  const dependency = owner.dependencies.get(name);
  if (dependency?.isPeerOnly === false) return [own];
  const shared = workspaceScopeForRoot(workspace, owner.workspaceRoot);
  // Node.js finds what the package does not declare in the `node_modules` of the workspace.
  return dependency === undefined ? [shared, own] : [own, shared];
}

/** The locked instances that the package can mean by the name. */
export function lockedInstancesOf(workspace: Workspace, owner: PackageRecord, name: string): readonly LockInstance[] {
  return lockingScopes(workspace, owner, name)
    .map((scope) => (scope ?? workspace).lockInstances.get(name))
    .find((instances) => instances !== undefined) ?? [];
}

/** The scope of the lockfile that locks what the package declares. */
function lockfileScopeOf(workspace: Workspace, owner: PackageRecord): WorkspaceScope | undefined {
  return workspace.packageScopes.get(owner.relativePath) ?? workspaceScopeForRoot(workspace, owner.workspaceRoot);
}

function workspaceScopeForRoot(workspace: Workspace, scopeRoot: string): WorkspaceScope | undefined {
  let index = workspaceScopeIndex.get(workspace);
  if (index === undefined) {
    index = new Map(workspace.scopes.map((scope) => [scope.root, scope]));
    workspaceScopeIndex.set(workspace, index);
  }
  return index.get(scopeRoot);
}

interface PackageLookup {
  byPath: Map<string, PackageRecord>;
  dirCache: Map<string, PackageRecord>;
  fallback: PackageRecord;
}

const packageLookupCache = new WeakMap<readonly PackageRecord[], PackageLookup>();

function buildPackageLookup(packages: readonly PackageRecord[]): PackageLookup {
  const byPath = new Map<string, PackageRecord>();
  for (const record of packages) {
    if (!byPath.has(record.absolutePath)) byPath.set(record.absolutePath, record);
  }
  return { byPath, dirCache: new Map(), fallback: packages[0]! };
}

function findPackageForDirectory(lookup: PackageLookup, directory: string): PackageRecord {
  let current = directory;
  while (true) {
    const exact = lookup.byPath.get(current);
    if (exact !== undefined) return exact;
    const slash = current.lastIndexOf(path.sep);
    if (slash < 0) return lookup.fallback;
    current = current.slice(0, slash);
  }
}

function lookupPackageForDirectory(lookup: PackageLookup, directory: string): PackageRecord {
  const cached = lookup.dirCache.get(directory);
  if (cached !== undefined) return cached;
  const found = findPackageForDirectory(lookup, directory);
  lookup.dirCache.set(directory, found);
  return found;
}

function packageLookupFor(packages: readonly PackageRecord[]): PackageLookup {
  let lookup = packageLookupCache.get(packages);
  if (lookup === undefined) {
    lookup = buildPackageLookup(packages);
    packageLookupCache.set(packages, lookup);
  }
  return lookup;
}

/** The package whose manifest is in the directory. */
export function packageAt(workspace: Workspace, directory: string): PackageRecord | undefined {
  return packageLookupFor(workspace.packages).byPath.get(directory);
}

export function owningPackage(workspace: Workspace, absoluteFile: string): PackageRecord {
  if (workspace.packages.length <= 1) return workspace.packages[0]!;
  const lookup = packageLookupFor(workspace.packages);
  const exact = lookup.byPath.get(absoluteFile);
  if (exact !== undefined) return exact;
  const slash = absoluteFile.lastIndexOf(path.sep);
  return slash < 0 ? lookup.fallback : lookupPackageForDirectory(lookup, absoluteFile.slice(0, slash));
}

/** Like `owningPackage`, but a manifest that only configures a directory counts as part of the package around it. */
export function packageCountingFile(workspace: Workspace, absoluteFile: string): PackageRecord {
  const record = owningPackage(workspace, absoluteFile);
  if (!onlyConfiguresDirectory(record)) return record;
  const around = owningPackage(workspace, path.dirname(record.absolutePath));
  return record.absolutePath.startsWith(`${around.absolutePath}${path.sep}`)
    ? packageCountingFile(workspace, path.join(around.absolutePath, "package.json"))
    : record;
}
