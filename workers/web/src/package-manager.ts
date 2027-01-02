/** Package managers and their lockfiles, the one that wins first. */
const MANAGER_LOCKFILES: ReadonlyArray<readonly [manager: string, lockfiles: readonly string[]]> = [
  ["pnpm", ["pnpm-lock.yaml"]],
  ["yarn", ["yarn.lock", ".pnp.data.json"]],
  ["bun", ["bun.lock", "bun.lockb"]],
  ["npm", ["npm-shrinkwrap.json", "package-lock.json"]],
];

export interface ManagerDetection {
  manager: string;
  lockfile: string | null;
  /** The files to report when nothing settles the package manager. */
  ambiguousFiles: string[];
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
  return { manager, lockfile: lockfile ?? null, ambiguousFiles: [], conflict: null };
}

function unsettled(files: readonly string[], conflict: string | null): ManagerDetection {
  return { manager: "ambiguous", lockfile: null, ambiguousFiles: [...files].sort(), conflict };
}

/** The names that the manifest leaves open: one when its two fields agree. */
function declaredManagers(pinned: string | null, engines: readonly string[]): readonly string[] {
  if (pinned === null) return engines;
  return engines.includes(pinned) ? [pinned] : [pinned, ...engines];
}

/** The declared manager, or the only one of several that has a lockfile. */
function decidedManager(names: readonly string[], present: readonly PresentLockfile[]): string | null {
  if (names.length === 1) return names[0]!;
  const locked = present.filter((entry) => names.includes(entry.manager));
  return locked.length === 1 ? locked[0]!.manager : null;
}

function conflictFiles(present: readonly PresentLockfile[]): string[] {
  return present.length === 0 ? ["package.json"] : present.map((entry) => entry.lockfile);
}

function undeclaredManager(present: readonly PresentLockfile[]): ManagerDetection {
  if (present.length > 1) return unsettled(present.map((entry) => entry.lockfile), null);
  return settled(present[0]?.manager ?? "npm", present);
}

/**
 * The package manager of a workspace root and its lockfile.
 *
 * `packageManager` and `devEngines.packageManager` have equal weight, because
 * the tools differ in which of the two they prefer: when they name different
 * managers, only a lockfile that one of those managers alone has decides.
 */
export function detectManager(manifest: Record<string, unknown> | null, files: ReadonlySet<string>): ManagerDetection {
  const present = presentLockfiles(files);
  const pinned = pinnedManager(manifest);
  const engines = engineManagers(manifest);
  const manager = decidedManager(declaredManagers(pinned, engines), present);
  if (manager !== null) return settled(manager, present);
  if (pinned === null) return undeclaredManager(present);
  const conflict = `packageManager names ${pinned}, but devEngines.packageManager names ${engines.join(", ")}`;
  return unsettled(conflictFiles(present), conflict);
}
