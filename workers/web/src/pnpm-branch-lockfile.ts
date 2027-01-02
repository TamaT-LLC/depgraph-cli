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
  readonly unread: UnreadLockfiles;
}

/** With `gitBranchLockfile: true`, pnpm writes `pnpm-lock.<branch>.yaml`. */
export function isPnpmBranchLockfile(name: string): boolean {
  return /^pnpm-lock\.[^/]+\.yaml$/u.test(name);
}

function branchLockfileName(branch: string): string {
  return `pnpm-lock.${branch.replaceAll(/[^\w.-]/gu, "!").toLowerCase()}.yaml`;
}

async function currentBranch(repository: string): Promise<string | null> {
  const head = await readUtf8(repository, path.join(repository, ".git", "HEAD"));
  return head?.match(/^ref: refs\/heads\/(.+?)\s*$/u)?.[1] ?? null;
}

/** Whether pnpm keeps a lockfile for each branch. The analysis plan binds `.git/HEAD` for the root of the repository only. */
async function usesBranchLockfiles(repository: string, directory: string): Promise<boolean> {
  if (directory !== ".") return false;
  const sources = await Promise.all(["pnpm-workspace.yaml", "pnpm-workspace.yml"].map((name) => readUtf8(repository, path.join(repository, name))));
  return pnpmWorkspaceFlag(sources.find((source) => source !== null) ?? "", "gitBranchLockfile") === true;
}

/** The names of the lockfile that pnpm can read, the one that wins first, or why none of the branch lockfiles is known to be it. */
async function readableNames(repository: string, directory: string): Promise<{ names: string[]; reason: string }> {
  if (!await usesBranchLockfiles(repository, directory)) {
    return { names: ["pnpm-lock.yaml"], reason: "the pnpm-workspace.yaml at the root of the repository does not set gitBranchLockfile" };
  }
  const branch = await currentBranch(repository);
  if (branch === null) return { names: [], reason: ".git/HEAD names no branch" };
  const name = branchLockfileName(branch);
  return { names: [name, "pnpm-lock.yaml"], reason: `the current branch uses ${name}` };
}

function selectedLockfile(files: ReadonlySet<string>, names: readonly string[], unread: UnreadLockfiles): PnpmLockfile {
  const lockfile = names.find((name) => files.has(name));
  return lockfile === undefined ? { lockfile: null, unread } : { lockfile, unread: NONE_UNREAD };
}

/** The lockfile of pnpm in a directory of the repository that has `files`. */
export async function findPnpmLockfile(repository: string, directory: string, files: ReadonlySet<string>): Promise<PnpmLockfile> {
  const branchLockfiles = [...files].filter(isPnpmBranchLockfile).sort();
  if (branchLockfiles.length === 0) return selectedLockfile(files, ["pnpm-lock.yaml"], NONE_UNREAD);
  const { names, reason } = await readableNames(repository, directory);
  return selectedLockfile(files, names, { files: branchLockfiles, reason: `no pnpm lockfile was selected: ${reason}` });
}
