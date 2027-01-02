import path from "node:path";
import { readUtf8 } from "./fs";
import { pnpmPackagesSources, pnpmWorkspacePackages } from "./pnpm-workspace";

/** The files that a repository has, by their path in it. */
interface RepositoryFiles {
  readonly root: string;
  readonly files: ReadonlySet<string>;
}

interface PnpmPackages {
  /** Relative to the directory of `pnpm-workspace.yaml`. */
  readonly patterns: readonly string[];
  /** Why the patterns could not all be read. `patterns` is then empty. */
  readonly unread: readonly string[];
}

const LIST_FORM = "write it as a list of plain or quoted strings, without aliases, tags, or values on several lines";
const INCLUDE_FORM = "write it as a mapping from each source to '*' or to a list of settings, without aliases, tags, or braces";

function unreadPackages(reason: string): PnpmPackages {
  return { patterns: [], unread: [reason] };
}

/** A pattern of an included file, which is relative to that file, as one of the workspace. */
function patternOfWorkspace(workspace: string, file: string, pattern: string): string {
  const [, negation, ups, rest] = pattern.match(/^(!?)((?:\.\.?(?:\/+|$))*)(.*)$/su)!;
  if (rest!.startsWith("/")) return pattern;
  const directory = path.posix.relative(workspace, path.posix.join(path.posix.dirname(file), ups!));
  return negation! + ([directory, rest!].filter((part) => part !== "").join("/") || ".");
}

/** The path of an included file in the repository, or `null` for a source that is not one. */
function includedFile(workspaceFile: string, source: string, { files }: RepositoryFiles): string | null {
  const file = path.posix.join(path.posix.dirname(workspaceFile), source);
  return /^\.\.?\/.*\.ya?ml$/su.test(source) && files.has(file) ? file : null;
}

async function includedPackages(workspaceFile: string, source: string, repository: RepositoryFiles): Promise<PnpmPackages> {
  const file = includedFile(workspaceFile, source, repository);
  const text = file === null ? null : await readUtf8(repository.root, path.join(repository.root, file));
  if (text === null) {
    return unreadPackages(`\`include\` lets ${JSON.stringify(source.slice(0, 256))} define \`packages\`, which is not a .yaml or .yml file that could be read in the repository`);
  }
  const patterns = pnpmWorkspacePackages(text);
  if (patterns === null) return unreadPackages(`\`packages\` of ${file} could not be read; ${LIST_FORM}`);
  return { patterns: patterns.map((pattern) => patternOfWorkspace(path.posix.dirname(workspaceFile), file!, pattern)), unread: [] };
}

/** The `packages` of a `pnpm-workspace.yaml` and of the files that it includes. */
export async function pnpmPackages(workspaceFile: string, source: string, repository: RepositoryFiles): Promise<PnpmPackages> {
  const own = pnpmWorkspacePackages(source);
  if (own === null) return unreadPackages(`\`packages\` could not be read; ${LIST_FORM}`);
  const sources = pnpmPackagesSources(source);
  if (sources === null) return unreadPackages(`\`include\` could not be read; ${INCLUDE_FORM}`);
  const included = await Promise.all(sources.map((name) => includedPackages(workspaceFile, name, repository)));
  const unread = included.flatMap((packages) => packages.unread);
  return { patterns: unread.length > 0 ? [] : [...own, ...included.flatMap(({ patterns }) => patterns)], unread };
}
