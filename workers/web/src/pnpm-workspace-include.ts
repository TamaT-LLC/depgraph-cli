import path from "node:path";
import { readUtf8Within } from "./fs";
import { pnpmPackagesSources, pnpmWorkspacePackages } from "./pnpm-workspace";

/** The files that a repository has, by their path in it. */
interface RepositoryFiles {
  readonly root: string;
  readonly files: ReadonlySet<string>;
}

interface PnpmPackages {
  /** Relative to the directory of `pnpm-workspace.yaml`. */
  readonly patterns: readonly string[];
  /** Why the patterns could not all be read, or `null`. `patterns` is then empty. */
  readonly unread: string | null;
}

/** As `MAX_MANIFEST_BYTES` of the analysis plan. */
const MAX_INCLUDED_BYTES = 16 * 1024 * 1024;
const LIST_FORM = "write it as a list of plain or quoted strings, without aliases, tags, or values on several lines";
const INCLUDE_FORM = "write it as a mapping from each source to '*' or to a list of settings, without aliases, tags, or braces";

function unreadPackages(reason: string): PnpmPackages {
  return { patterns: [], unread: reason };
}

/** Above the repository, or with a name that is no plain text in a pattern. */
const UNUSABLE_DIRECTORY = /^\.\.(?:\/|$)|[*?[\]{}()!\\]/u;

/** The path of a directory from the workspace. `workspaceGlobs` applies no pattern that starts with `..`. */
function directoryFromWorkspace(workspace: string, directory: string): string {
  const relative = path.posix.relative(`/${workspace}`, `/${directory}`);
  return [directory, relative].some((name) => UNUSABLE_DIRECTORY.test(name)) ? ".." : relative;
}

/** A pattern of an included file, which is relative to that file, as one of the workspace. */
function patternOfWorkspace(workspace: string, file: string, pattern: string): string {
  // `workspaceGlobs` applies no pattern that starts with `!!`, `!(`, or `/`.
  const parts = pattern.match(/^(!(?![!(]))?(?![!/])((?:[^*?[\]{}()!\\/]+(?:\/+|$))*)(.*)$/su);
  if (parts === null) return pattern;
  const [, negation = "", names, rest] = parts;
  const directory = directoryFromWorkspace(workspace, path.posix.join(path.posix.dirname(file), names!));
  return negation + ([directory, rest!].filter((part) => part !== "").join("/") || ".");
}

/** The path of an included file in the repository, or `null` for a source that is not one. */
function includedFile(workspaceFile: string, source: string, { files }: RepositoryFiles): string | null {
  const file = path.posix.join(path.posix.dirname(workspaceFile), source);
  return /^\.\.?\/.*\.ya?ml$/su.test(source) && files.has(file) ? file : null;
}

async function includedPackages(workspaceFile: string, source: string, repository: RepositoryFiles): Promise<PnpmPackages> {
  const file = includedFile(workspaceFile, source, repository);
  const text = file === null ? null : await readUtf8Within(repository.root, path.join(repository.root, file), MAX_INCLUDED_BYTES);
  if (text === null) {
    return unreadPackages(`\`include\` lets ${JSON.stringify(source.slice(0, 256))} define \`packages\`, which is not a .yaml or .yml file that could be read in the repository`);
  }
  const patterns = pnpmWorkspacePackages(text);
  if (patterns === null) return unreadPackages(`\`packages\` of ${file} could not be read; ${LIST_FORM}`);
  return { patterns: patterns.map((pattern) => patternOfWorkspace(path.posix.dirname(workspaceFile), file!, pattern)), unread: null };
}

/** The list with patterns. pnpm accepts one file that defines `packages`. */
function onlyList(lists: readonly (readonly string[])[]): PnpmPackages {
  const [patterns = [], second] = lists.filter((list) => list.length > 0);
  return second === undefined ? { patterns, unread: null } : unreadPackages("more than one file defines `packages`, which pnpm does not accept");
}

/** pnpm accepts no second file that defines them, so only a workspace without its own depends on the others. */
function withUnreadInclude(own: readonly string[]): PnpmPackages {
  return own.length > 0 ? { patterns: own, unread: null } : unreadPackages(`\`include\` could not be read; ${INCLUDE_FORM}`);
}

/** The `packages` of a `pnpm-workspace.yaml` and of the files that it includes. */
export async function pnpmPackages(workspaceFile: string, source: string, repository: RepositoryFiles): Promise<PnpmPackages> {
  const own = pnpmWorkspacePackages(source);
  if (own === null) return unreadPackages(`\`packages\` could not be read; ${LIST_FORM}`);
  const sources = pnpmPackagesSources(source);
  if (sources === null) return withUnreadInclude(own);
  const included = await Promise.all(sources.map((name) => includedPackages(workspaceFile, name, repository)));
  return included.find(({ unread }) => unread !== null) ?? onlyList([own, ...included.map(({ patterns }) => patterns)]);
}
