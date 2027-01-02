import path from "node:path";
import { readJson } from "./fs";
import { type BranchSetting, findPnpmLockfile, isPnpmBranchLockfile, NONE_UNREAD, type UnreadLockfiles } from "./pnpm-branch-lockfile";
import { npmReadsShrinkwrap } from "./npm-shrinkwrap";
import { isJsonObject } from "./static-jsonc";

const NPM_LOCKFILES = ["npm-shrinkwrap.json", "package-lock.json"] as const;

/** Package managers and their lockfiles, the one that wins first. */
const MANAGER_LOCKFILES: ReadonlyArray<readonly [manager: string, lockfiles: readonly string[]]> = [
  ["pnpm", ["pnpm-lock.yaml"]],
  ["yarn", ["yarn.lock", ".pnp.data.json"]],
  ["bun", ["bun.lock", "bun.lockb"]],
  ["npm", NPM_LOCKFILES],
];

/** Each lockfile name with the package manager that writes it. */
export const LOCKFILE_MANAGERS: ReadonlyMap<string, string> = new Map(
  MANAGER_LOCKFILES.flatMap(([manager, lockfiles]) => lockfiles.map((lockfile) => [lockfile, manager])),
);

export interface ManagerDetection {
  manager: string;
  lockfile: string | null;
  /** The lockfiles to report when nothing settles the package manager. */
  ambiguousLockfiles: string[];
  /** Why the manifest itself does not settle it, or null when only the lockfiles disagree. */
  conflict: string | null;
  /** The lockfiles of the manager that it does not read. */
  unread: UnreadLockfiles;
}

interface PresentLockfile {
  manager: string;
  lockfile: string;
}

/** One lockfile of each manager. `pnpmLockfile` is the one that shows that pnpm is used. */
function presentLockfiles(files: ReadonlySet<string>, pnpmLockfile: string | null): PresentLockfile[] {
  return MANAGER_LOCKFILES.flatMap(([manager, lockfiles]) => {
    const lockfile = manager === "pnpm" ? pnpmLockfile : lockfiles.find((file) => files.has(file));
    return typeof lockfile === "string" ? [{ manager, lockfile }] : [];
  });
}

/** Whether the directory has a file that tells which package manager is used there, or which lockfile. */
export function isManagerEvidence(name: string): boolean {
  return LOCKFILE_MANAGERS.has(name) || isPnpmWorkspaceFile(name) || isPnpmBranchLockfile(name);
}

function isPnpmWorkspaceFile(name: string): boolean {
  return name === "pnpm-workspace.yaml" || name === "pnpm-workspace.yml";
}

function isSupported(name: unknown): name is string {
  return MANAGER_LOCKFILES.some(([manager]) => manager === name);
}

interface DeclaredManager {
  name: string;
  /** A version, a semver range, or whatever else the manifest has there. */
  version: unknown;
}

/** The entry in the `packageManager` field (`pnpm@10.0.0`), if there is one. */
function pinnedManager(manifest: Record<string, unknown> | null): DeclaredManager[] {
  const declared = manifest?.packageManager;
  const [name, version] = typeof declared === "string" ? declared.split("@") : [];
  return isSupported(name) ? [{ name, version }] : [];
}

/** The entries in `devEngines.packageManager`, which is one entry or an array of alternatives. */
function engineManagers(manifest: Record<string, unknown> | null): DeclaredManager[] {
  const engines = isJsonObject(manifest?.devEngines) ? manifest.devEngines.packageManager : null;
  return [engines].flat().filter(isJsonObject)
    .flatMap(({ name, version }) => isSupported(name) ? [{ name, version }] : []);
}

function settled(manager: string, present: readonly PresentLockfile[]): ManagerDetection {
  const lockfile = present.find((entry) => entry.manager === manager)?.lockfile;
  return { manager, lockfile: lockfile ?? null, ambiguousLockfiles: [], conflict: null, unread: NONE_UNREAD };
}

function unsettled(candidates: readonly PresentLockfile[], conflict: string | null): ManagerDetection {
  return {
    manager: "ambiguous",
    lockfile: null,
    ambiguousLockfiles: candidates.map((entry) => entry.lockfile).sort(),
    conflict,
    unread: NONE_UNREAD,
  };
}

function npmVersions(declared: readonly DeclaredManager[]): unknown[] {
  return declared.filter((entry) => entry.name === "npm").map((entry) => entry.version);
}

/** The names that the manifest leaves open: only the pinned one when its two fields agree. */
function declaredManagers(pinned: string | null, engines: readonly string[]): readonly string[] {
  if (pinned === null) return engines;
  return engines.includes(pinned) ? [pinned] : [pinned, ...engines];
}

/** `expected` has the managers to assume without a lockfile, the one that wins first. */
function undeclaredManager(expected: readonly string[], present: readonly PresentLockfile[]): ManagerDetection {
  if (present.length > 1) return unsettled(present, null);
  const [manager] = [...present.map((entry) => entry.manager), ...expected];
  return settled(manager!, present);
}

/**
 * `packageManager` and `devEngines.packageManager` have equal weight, because
 * the tools differ in which of the two they prefer: when they name different
 * managers and more than one of those has a lockfile, none is taken.
 */
function chooseManager(
  pinned: string | null,
  engines: readonly string[],
  present: readonly PresentLockfile[],
  assumed: string,
): ManagerDetection {
  const names = declaredManagers(pinned, engines);
  const locked = present.filter((entry) => names.includes(entry.manager));
  if (locked.length === 1) return settled(locked[0]!.manager, present);
  if (pinned === null) return undeclaredManager([...engines, assumed], present);
  if (locked.length === 0) return settled(pinned, present);
  return unsettled(locked, `packageManager names ${pinned}, but devEngines.packageManager names ${engines.join(", ")}`);
}

/** The installs of the lockfile as text, or null when it is not a JSON object, which has its own diagnostic. */
async function lockContent(root: string, lockfile: string): Promise<string | null> {
  try {
    const lock = await readJson(root, path.join(root, lockfile));
    return lock === null ? null : JSON.stringify(lock.packages ?? lock);
  } catch {
    // Nested too deeply to write out again.
    return null;
  }
}

/** Takes neither of npm's two lockfiles when they differ and the npm version that picks one is not known. */
async function withComparedNpmLocks(root: string, detection: ManagerDetection, files: ReadonlySet<string>): Promise<ManagerDetection> {
  if (!NPM_LOCKFILES.every((lockfile) => files.has(lockfile))) return detection;
  const contents = await Promise.all(NPM_LOCKFILES.map((lockfile) => lockContent(root, lockfile)));
  if (contents.includes(null) || contents[0] === contents[1]) return detection;
  return {
    ...detection,
    lockfile: null,
    ambiguousLockfiles: [...NPM_LOCKFILES],
    conflict: "npm 12 and later read package-lock.json, earlier versions read npm-shrinkwrap.json, and the two differ",
  };
}

/** The detection for an npm that reads `package-lock.json` only. */
function withoutShrinkwrap(detection: ManagerDetection, files: ReadonlySet<string>): ManagerDetection {
  if (files.has("package-lock.json")) return { ...detection, lockfile: "package-lock.json" };
  if (detection.lockfile === null) return detection;
  const reason = `npm 12 and later do not read ${detection.lockfile}; rename it to package-lock.json for exact package versions`;
  return { ...detection, lockfile: null, unread: { files: [detection.lockfile], reason } };
}

/** Settles which of npm's two lockfiles the declared version reads. */
async function withNpmLockfile(
  root: string,
  detection: ManagerDetection,
  files: ReadonlySet<string>,
  readsShrinkwrap: boolean | null,
): Promise<ManagerDetection> {
  if (detection.manager !== "npm" || readsShrinkwrap === true) return detection;
  return readsShrinkwrap === false ? withoutShrinkwrap(detection, files) : withComparedNpmLocks(root, detection, files);
}

/** The manager where nothing is declared and no lockfile can be read. */
function assumedManager(files: ReadonlySet<string>): string {
  return [...files].some((file) => isPnpmWorkspaceFile(file) || isPnpmBranchLockfile(file)) ? "pnpm" : "npm";
}

function namesOf(declared: readonly DeclaredManager[]): string[] {
  return [...new Set(declared.map((entry) => entry.name))];
}

/** The package manager of the workspace in a directory of the repository, which has `files`, and its lockfile. */
export async function detectManager(
  repository: string,
  directory: string,
  manifest: Record<string, unknown> | null,
  files: ReadonlySet<string>,
  branches: BranchSetting,
): Promise<ManagerDetection> {
  const pinned = pinnedManager(manifest);
  const engines = engineManagers(manifest);
  const { lockfile, evidence, unread } = findPnpmLockfile(branches, directory, files);
  const present = presentLockfiles(files, evidence);
  const detection = chooseManager(namesOf(pinned)[0] ?? null, namesOf(engines), present, assumedManager(files));
  if (detection.manager === "pnpm") return { ...detection, lockfile, unread };
  return withNpmLockfile(path.join(repository, directory), detection, files, npmReadsShrinkwrap([npmVersions(pinned), npmVersions(engines)]));
}
