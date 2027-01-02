/** Package managers and their lockfiles, the one that wins first. */
const MANAGER_LOCKFILES: ReadonlyArray<readonly [manager: string, lockfiles: readonly string[]]> = [
  ["pnpm", ["pnpm-lock.yaml"]],
  ["yarn", ["yarn.lock", ".pnp.data.json"]],
  ["bun", ["bun.lock", "bun.lockb"]],
  ["npm", ["npm-shrinkwrap.json", "package-lock.json"]],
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

/** The name in the `packageManager` field (`pnpm@10.0.0`). */
function pinnedManager(manifest: Record<string, unknown> | null): string | null {
  const declared = manifest?.packageManager;
  const name = typeof declared === "string" ? declared.split("@")[0] : null;
  return isSupported(name) ? name : null;
}

/** The names in `devEngines.packageManager`, which is one entry or an array of alternatives. */
function engineManagers(manifest: Record<string, unknown> | null): string[] {
  const engines = manifest?.devEngines as { packageManager?: unknown } | null | undefined;
  const names = [engines?.packageManager].flat()
    .map((entry) => (entry as { name?: unknown } | null | undefined)?.name);
  return [...new Set(names.filter(isSupported))];
}

function settled(manager: string, present: readonly PresentLockfile[]): ManagerDetection {
  const lockfile = present.find((entry) => entry.manager === manager)?.lockfile;
  return { manager, lockfile: lockfile ?? null, ambiguousLockfiles: [], conflict: null };
}

function unsettled(candidates: readonly PresentLockfile[], conflict: string | null): ManagerDetection {
  return { manager: "ambiguous", lockfile: null, ambiguousLockfiles: candidates.map((entry) => entry.lockfile).sort(), conflict };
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
 * The package manager of a workspace root and its lockfile.
 *
 * `packageManager` and `devEngines.packageManager` have equal weight, because
 * the tools differ in which of the two they prefer: when they name different
 * managers and more than one of those has a lockfile, none is taken.
 */
export function detectManager(manifest: Record<string, unknown> | null, files: ReadonlySet<string>): ManagerDetection {
  const present = presentLockfiles(files);
  const pinned = pinnedManager(manifest);
  const engines = engineManagers(manifest);
  const names = declaredManagers(pinned, engines);
  const locked = present.filter((entry) => names.includes(entry.manager));
  if (locked.length === 1) return settled(locked[0]!.manager, present);
  if (pinned === null) return undeclaredManager(engines, present);
  if (locked.length === 0) return settled(pinned, present);
  return unsettled(locked, `packageManager names ${pinned}, but devEngines.packageManager names ${engines.join(", ")}`);
}
