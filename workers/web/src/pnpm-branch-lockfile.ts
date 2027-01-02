import path from "node:path";
import { readUtf8 } from "./fs";
import { pnpmWorkspaceFlag } from "./pnpm-workspace";

/** Lockfiles that are there but not read, and why. */
export interface UnreadLockfiles {
  readonly files: readonly string[];
  readonly reason: string;
}

export const NONE_UNREAD: UnreadLockfiles = { files: [], reason: "" };

interface PnpmLockfile {
  readonly lockfile: string | null;
  /** A lockfile that shows that pnpm is used, which may be one that is not read. */
  readonly evidence: string | null;
  readonly unread: UnreadLockfiles;
}

/** With `gitBranchLockfile: true`, pnpm writes `pnpm-lock.<branch>.yaml`. */
export function isPnpmBranchLockfile(name: string): boolean {
  return /^pnpm-lock\.[^/]+\.yaml$/u.test(name);
}

/** As in pnpm, each UTF-16 code unit that is not allowed becomes one `!`. */
function branchLockfileName(branch: string): string {
  return `pnpm-lock.${branch.replaceAll(/[^\w.-]/g, "!").toLowerCase()}.yaml`;
}

/** No branch name starts with a dot. With reftable, HEAD always has `refs/heads/.invalid`. */
async function currentBranch(repository: string): Promise<string | null> {
  const head = await readUtf8(repository, path.join(repository, ".git", "HEAD"));
  return head?.match(/^ref: refs\/heads\/([^.].*?)\s*$/u)?.[1] ?? null;
}

/** How the repository uses the lockfiles of branches. */
export interface BranchSetting {
  readonly enabled: boolean;
  /** `null` when it is not known. */
  readonly branch: string | null;
}

/** Reads `gitBranchLockfile`, and the branch where it is set. */
export async function readBranchSetting(repository: string): Promise<BranchSetting> {
  const sources = await Promise.all(["pnpm-workspace.yaml", "pnpm-workspace.yml"].map((name) => readUtf8(repository, path.join(repository, name))));
  const enabled = pnpmWorkspaceFlag(sources.find((source) => source !== null) ?? "", "gitBranchLockfile") === true;
  return { enabled, branch: enabled ? await currentBranch(repository) : null };
}

/** The setting for a workspace. The analysis plan binds `.git/HEAD` for the root of the repository only. */
function settingOf(workspace: string, setting: BranchSetting): BranchSetting {
  return workspace === "." ? setting : { enabled: false, branch: null };
}

function selectedLockfile(files: ReadonlySet<string>, names: readonly string[], unselected: Omit<PnpmLockfile, "lockfile">): PnpmLockfile {
  const lockfile = names.find((name) => files.has(name));
  return lockfile === undefined ? { lockfile: null, ...unselected } : { lockfile, evidence: lockfile, unread: NONE_UNREAD };
}

/** The lockfile of pnpm in a directory that has `files` and belongs to the workspace in the directory `workspace` of the repository. */
export function findPnpmLockfile(repository: BranchSetting, workspace: string, files: ReadonlySet<string>): PnpmLockfile {
  const branchLockfiles = [...files].filter(isPnpmBranchLockfile).sort();
  if (branchLockfiles.length === 0) return selectedLockfile(files, ["pnpm-lock.yaml"], { evidence: null, unread: NONE_UNREAD });
  const unread = (reason: string): UnreadLockfiles => ({ files: branchLockfiles, reason: `no pnpm lockfile was selected: ${reason}` });
  const { enabled, branch } = settingOf(workspace, repository);
  if (!enabled) {
    const reason = "the pnpm-workspace.yaml at the root of the repository does not set gitBranchLockfile";
    return selectedLockfile(files, ["pnpm-lock.yaml"], { evidence: null, unread: unread(reason) });
  }
  const evidence = branchLockfiles[0]!;
  if (branch === null) return { lockfile: null, evidence, unread: unread(".git/HEAD cannot be read or names no branch") };
  const name = branchLockfileName(branch);
  return selectedLockfile(files, [name, "pnpm-lock.yaml"], { evidence, unread: unread(`the current branch uses ${name}`) });
}
