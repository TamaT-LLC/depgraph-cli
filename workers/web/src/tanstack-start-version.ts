import { compareUtf8 } from "./types";
import { declaredLocalPath, selectPackageInstallCandidates, type PackageRecord, type Workspace } from "./workspace";

/** The versions of a declared dependency that the workspace or the lockfile has. */
export type PackageVersions = (owner: PackageRecord, name: string) => string[];

export interface StartVersion {
  declared: string;
  /** From the lockfile, where the range leaves the version open. */
  versions: readonly string[];
  /** `assumed` when neither the manifest nor the lockfile tells the version, as for `latest` without a lockfile. */
  support: "supported" | "unsupported" | "assumed";
}

/** The names of the package, the current one first. */
export const START_PACKAGES = ["@tanstack/react-start", "@tanstack/start"];

const VERSION = "v?(\\d+)((?:\\.(?:\\d+|x|\\*)){0,2})(?:-([0-9A-Za-z.-]+))?(?:\\+[0-9A-Za-z.-]+)?";
const COMPARATOR = new RegExp(`^([<>]=?|[~^=])?${VERSION}$`, "iu");

/** The major versions that a range takes, from the first to the last. */
type Majors = readonly [number, number];

const ANY_MAJOR: Majors = [0, Number.POSITIVE_INFINITY];

const isAtMajor = (rest: string): boolean => !/[1-9]/u.test(rest);

/** By operator, the majors that a comparator takes. `rest` is the version after its major. */
const COMPARED_MAJORS: Readonly<Record<string, (major: number, rest: string, prereleaseMajors: ReadonlySet<number>) => Majors>> = {
  ">=": (major) => [major, ANY_MAJOR[1]],
  // `>1` and `>1.x` start at v2, and `>1.0.0` in v1.
  ">": (major, rest) => [/\d/u.test(rest) ? major : major + 1, ANY_MAJOR[1]],
  "<=": (major) => [0, major],
  // `<2.0.0` ends in v1, and `<2.1.0` in v2. `>=2.0.0-beta.1 <2.0.0` takes the later prereleases of v2.
  "<": (major, rest, prereleaseMajors) => [0, isAtMajor(rest) && !prereleaseMajors.has(major) ? major - 1 : major],
};
const sameMajor = (major: number): Majors => [major, major];

/** The majors whose first version has prereleases in the range. `<2.0.0-rc.1` alone is meant to end in v1. */
function majorsWithPrereleases(bounds: readonly RegExpExecArray[]): Set<number> {
  const stated = bounds.filter(([, operator, , rest, prerelease]) => operator !== "<" && prerelease !== undefined && isAtMajor(rest!));
  return new Set(stated.map(([, , major]) => Number(major)));
}

/** The majors of one alternative of a range. Text that states no version, such as `latest` or `catalog:`, takes any. */
function rangeMajors(range: string): Majors {
  const comparators = range.replace(/^(\S+)\s+-\s+(?=\S+$)/u, ">=$1 <=").replace(/([<>~^=])\s+/gu, "$1").split(/[\s,]+/u);
  const bounds = comparators.map((comparator) => COMPARATOR.exec(comparator));
  if (!bounds.every((bound) => bound !== null)) return ANY_MAJOR;
  const prereleaseMajors = majorsWithPrereleases(bounds);
  const majors = bounds.map(([, operator, major, rest]) => (COMPARED_MAJORS[operator ?? "="] ?? sameMajor)(Number(major), rest!, prereleaseMajors));
  return [Math.max(...majors.map(([first]) => first)), Math.min(...majors.map(([, last]) => last))];
}

function rangeSupport(declared: string): StartVersion["support"] {
  // `npm:@tanstack/react-start@^1.170.0`, `npm:^1.170.0` and `workspace:^1.170.0` state a range too.
  const range = declared.replace(/^(?:npm|workspace):(?:@?[^@]+@)?/u, "");
  const alternatives = range.split("||").map((alternative) => rangeMajors(alternative.trim()));
  if (alternatives.every(([first, last]) => first === 1 && last === 1)) return "supported";
  return alternatives.some(([first, last]) => first <= 1 && last >= 1) ? "assumed" : "unsupported";
}

function installCandidates(workspace: Workspace, owner: PackageRecord, name: string, range: string | null): string[] {
  const { workspacePackages, externalInstances } = selectPackageInstallCandidates(workspace, owner, name, range);
  const versioned = workspacePackages.filter(({ manifest }) => typeof manifest.version === "string");
  // Without a lock entry, the selection has the range in place of a version.
  return [...versioned, ...externalInstances].map(({ version }) => version).filter((version) => version !== range);
}

/** The versions of a dependency that the workspace or the lockfile has, where its range does not name one. */
export function installedVersions(workspace: Workspace, owner: PackageRecord, name: string): string[] {
  // As in `startVersion`, a library can accept more versions than the one that it installs for itself.
  const { installRange } = owner.dependencies.get(name)!;
  const installed = installCandidates(workspace, owner, name, installRange);
  // No package of the workspace is at `file:./start.tgz`, and that path does not select a lock entry. Any entry of the name can be the archive.
  const isArchive = installed.length === 0 && declaredLocalPath(owner, installRange) !== undefined;
  const versions = isArchive ? installCandidates(workspace, owner, name, null) : installed;
  return [...new Set(versions)].sort(compareUtf8);
}

/** Decides whether a package uses v1 of TanStack Start: from the range that it declares, or from the lockfile where the range leaves it open. */
export function startVersion(owner: PackageRecord, packageVersions: PackageVersions): StartVersion {
  const name = START_PACKAGES.find((candidate) => owner.dependencies.has(candidate));
  if (name === undefined) return { declared: "unknown", versions: [], support: "unsupported" };
  const { range, installRange } = owner.dependencies.get(name)!;
  // A library can accept more versions than the one that it installs for itself.
  const declared = rangeSupport(range) === "assumed" ? installRange : range;
  const support = rangeSupport(declared);
  if (support !== "assumed") return { declared, versions: [], support };
  // A locked URL or commit tells no version.
  const versions = packageVersions(owner, name).filter((version) => /^v?\d+\.\d/iu.test(version));
  return { declared, versions, support: rangeSupport(versions.join("||")) };
}
