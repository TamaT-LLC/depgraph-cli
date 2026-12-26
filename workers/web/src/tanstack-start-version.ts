import type { PackageRecord } from "./workspace";

/** The versions of a declared dependency that the workspace or the lockfile has. */
export type PackageVersions = (owner: PackageRecord, name: string) => string[];

export interface StartVersion {
  declared: string;
  /** From the lockfile, where the range leaves the version open. */
  versions: readonly string[];
  /** `assumed` when neither the manifest nor the lockfile tells the version, as for `latest` without a lockfile. */
  support: "supported" | "unsupported" | "assumed";
}

const START_PACKAGES = ["@tanstack/react-start", "@tanstack/start"];

const VERSION = "v?\\d+(?:\\.(?:\\d+|x|\\*)){0,2}(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?";
const HYPHEN_RANGE = new RegExp(`^(${VERSION})\\s+-\\s+(${VERSION})$`, "iu");
const COMPARATOR = new RegExp(`^(>=|<=|>|<|[~^=])?(${VERSION})$`, "iu");

interface VersionBound {
  operator: string | null;
  version: string;
}

function isVersionOne({ version }: VersionBound): boolean {
  return /^v?0*1(?!\d)/iu.test(version);
}

function isBelowVersionTwo({ operator, version }: VersionBound): boolean {
  return operator === "<" && /^v?2(?:\.0){0,2}$/iu.test(version);
}

/** The bounds of a range without `||`. Null for text that states no version, such as `latest` or `catalog:`. */
function rangeBounds(range: string): VersionBound[] | null {
  const hyphen = HYPHEN_RANGE.exec(range);
  if (hyphen) return [hyphen[1]!, hyphen[2]!].map((version) => ({ operator: null, version }));
  const comparators = range.replace(/([<>~^=])\s+/gu, "$1").split(/[\s,]+/u).map((part) => COMPARATOR.exec(part));
  if (comparators.some((match) => match === null)) return null;
  return comparators.map((match) => ({ operator: match![1] ?? null, version: match![2]! }));
}

function isVersionOneRange(bounds: readonly VersionBound[]): boolean {
  return bounds.some(isVersionOne) && bounds.every((bound) => isVersionOne(bound) || isBelowVersionTwo(bound));
}

/** The support that all the parts share. */
function sharedSupport(areVersionOne: readonly boolean[]): StartVersion["support"] {
  if (areVersionOne.every(Boolean)) return "supported";
  return areVersionOne.some(Boolean) ? "assumed" : "unsupported";
}

function rangeSupport(declared: string): StartVersion["support"] {
  // `npm:@tanstack/react-start@^1.170.0`, `npm:^1.170.0` and `workspace:^1.170.0` state a range too.
  const range = declared.replace(/^(?:npm|workspace):(?:@?[^@]+@)?/u, "");
  const alternatives = range.split("||").map((alternative) => rangeBounds(alternative.trim()));
  return alternatives.includes(null) ? "assumed" : sharedSupport(alternatives.map((bounds) => isVersionOneRange(bounds!)));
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
  return { declared, versions, support: versions.length > 0 ? sharedSupport(versions.map((version) => isVersionOne({ operator: null, version }))) : support };
}
