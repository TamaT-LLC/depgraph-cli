import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import { readUtf8 } from "./fs";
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
  /** The lockfile of the manager that its declared version no longer reads. */
  unreadLockfile: string | null;
}


interface PresentLockfile {
  manager: string;
  lockfile: string;
}

function presentLockfiles(files: ReadonlySet<string>): PresentLockfile[] {
  return MANAGER_LOCKFILES.flatMap(([manager, lockfiles]) => {
    const lockfile = lockfiles.find((file) => files.has(file));
    return lockfile === undefined ? [] : [{ manager, lockfile }];
  });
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
  return { manager, lockfile: lockfile ?? null, ambiguousLockfiles: [], conflict: null, unreadLockfile: null };
}

function unsettled(candidates: readonly PresentLockfile[], conflict: string | null): ManagerDetection {
  return {
    manager: "ambiguous",
    lockfile: null,
    ambiguousLockfiles: candidates.map((entry) => entry.lockfile).sort(),
    conflict,
    unreadLockfile: null,
  };
}

function namesOf(declared: readonly DeclaredManager[]): string[] {
  return [...new Set(declared.map((entry) => entry.name))];
}

/** The names that the manifest leaves open: only the pinned one when its two fields agree. */
function declaredManagers(pinned: string | null, engines: readonly string[]): readonly string[] {
  if (pinned === null) return engines;
  return engines.includes(pinned) ? [pinned] : [pinned, ...engines];
}

function undeclaredManager(engines: readonly string[], present: readonly PresentLockfile[]): ManagerDetection {
  if (present.length > 1) return unsettled(present, null);
  const [manager] = [...present.map((entry) => entry.manager), ...engines, "npm"];
  return settled(manager!, present);
}

/**
 * `packageManager` and `devEngines.packageManager` have equal weight, because
 * the tools differ in which of the two they prefer: when they name different
 * managers and more than one of those has a lockfile, none is taken.
 */
function chooseManager(pinned: string | null, engines: readonly string[], present: readonly PresentLockfile[]): ManagerDetection {
  const names = declaredManagers(pinned, engines);
  const locked = present.filter((entry) => names.includes(entry.manager));
  if (locked.length === 1) return settled(locked[0]!.manager, present);
  if (pinned === null) return undeclaredManager(engines, present);
  if (locked.length === 0) return settled(pinned, present);
  return unsettled(locked, `packageManager names ${pinned}, but devEngines.packageManager names ${engines.join(", ")}`);
}

async function lockContent(root: string, lockfile: string): Promise<unknown> {
  const source = await readUtf8(root, path.join(root, lockfile));
  try {
    return JSON.parse(source ?? "");
  } catch {
    return source;
  }
}

/** Takes neither of npm's two lockfiles when they differ and the npm version that picks one is not known. */
async function withComparedNpmLocks(root: string, detection: ManagerDetection, files: ReadonlySet<string>): Promise<ManagerDetection> {
  if (!NPM_LOCKFILES.every((lockfile) => files.has(lockfile))) return detection;
  const [shrinkwrap, packageLock] = await Promise.all(NPM_LOCKFILES.map((lockfile) => lockContent(root, lockfile)));
  if (isDeepStrictEqual(shrinkwrap, packageLock)) return detection;
  return {
    ...detection,
    lockfile: null,
    ambiguousLockfiles: [...NPM_LOCKFILES],
    conflict: "npm 12 and later read package-lock.json, earlier versions read npm-shrinkwrap.json, and the two differ",
  };
}

function withUnreadShrinkwrap(detection: ManagerDetection, files: ReadonlySet<string>): ManagerDetection {
  const isUnread = detection.lockfile === null && files.has("npm-shrinkwrap.json");
  return isUnread ? { ...detection, unreadLockfile: "npm-shrinkwrap.json" } : detection;
}

function withoutShrinkwrap(files: ReadonlySet<string>): ReadonlySet<string> {
  return new Set([...files].filter((file) => file !== "npm-shrinkwrap.json"));
}

/** Settles which of npm's two lockfiles the declared version reads. */
async function withNpmLockfile(
  root: string,
  detection: ManagerDetection,
  files: ReadonlySet<string>,
  readsShrinkwrap: boolean | null,
): Promise<ManagerDetection> {
  if (detection.manager !== "npm" || readsShrinkwrap === true) return detection;
  return readsShrinkwrap === false ? withUnreadShrinkwrap(detection, files) : withComparedNpmLocks(root, detection, files);
}

/** The package manager of the workspace in `root`, whose directory has `files`, and its lockfile. */
export async function detectManager(
  root: string,
  manifest: Record<string, unknown> | null,
  files: ReadonlySet<string>,
): Promise<ManagerDetection> {
  const pinned = pinnedManager(manifest);
  const engines = engineManagers(manifest);
  const npmVersions = [...pinned, ...engines].filter((entry) => entry.name === "npm").map((entry) => entry.version);
  const readsShrinkwrap = npmReadsShrinkwrap(npmVersions);
  const present = presentLockfiles(readsShrinkwrap === false ? withoutShrinkwrap(files) : files);
  const detection = chooseManager(namesOf(pinned)[0] ?? null, namesOf(engines), present);
  return withNpmLockfile(root, detection, files, readsShrinkwrap);
}
