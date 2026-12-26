import type { PackageRecord } from "./workspace";

/** The versions of a declared dependency that the workspace or the lockfile has. */
export type PackageVersions = (owner: PackageRecord, name: string) => string[];

export interface StartVersion {
  declared: string;
  /** From the lockfile. Empty where it has none. */
  versions: readonly string[];
  /** `assumed` when neither the lockfile nor the manifest tells the version, as for `latest`. */
  support: "supported" | "unsupported" | "assumed";
}

const START_PACKAGES = ["@tanstack/react-start", "@tanstack/start"];

const VERSION = "v?\\d+(?:\\.(?:\\d+|x|\\*)){0,2}(?:-[0-9A-Za-z.-]+)?";
const SIMPLE_RANGE = new RegExp(`^([~^=])?(${VERSION})$`, "iu");
const HYPHEN_RANGE = new RegExp(`^(${VERSION})\\s+-\\s+(${VERSION})$`, "iu");
const COMPARATOR = new RegExp(`^(>=|<=|>|<)(${VERSION})$`, "iu");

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

function comparatorBounds(range: string): VersionBound[] | null {
  const comparators = range.split(/[\s,]+/u).filter(Boolean).map((part) => COMPARATOR.exec(part));
  if (comparators.some((match) => match === null)) return null;
  return comparators.map((match) => ({ operator: match![1]!, version: match![2]! }));
}

/** The bounds of a range without `||`. Null for text that states no version, such as `latest` or `catalog:`. */
function rangeBounds(range: string): VersionBound[] | null {
  const normalized = range.replace(/^([~^=])\s+/u, "$1").replace(/(>=|<=|>|<)\s+/gu, "$1").trim();
  const simple = SIMPLE_RANGE.exec(normalized);
  if (simple) return [{ operator: simple[1] ?? null, version: simple[2]! }];
  const hyphen = HYPHEN_RANGE.exec(normalized);
  if (hyphen) return [hyphen[1]!, hyphen[2]!].map((version) => ({ operator: null, version }));
  return comparatorBounds(normalized);
}

function isVersionOneRange(bounds: readonly VersionBound[]): boolean {
  return bounds.some(isVersionOne) && bounds.every((bound) => isVersionOne(bound) || isBelowVersionTwo(bound));
}

function rangeSupport(range: string): StartVersion["support"] {
  const alternatives = range.split("||").map((alternative) => rangeBounds(alternative.trim()));
  // An empty range takes any version.
  if (alternatives.some((bounds) => bounds === null || bounds.length === 0)) return "assumed";
  return alternatives.every((bounds) => isVersionOneRange(bounds!)) ? "supported" : "unsupported";
}

/** Whether the versions of the lockfile are v1. */
function lockedSupport(versions: readonly string[]): StartVersion["support"] {
  const ones = versions.filter((version) => isVersionOne({ operator: null, version }));
  if (ones.length === versions.length) return "supported";
  return ones.length > 0 ? "assumed" : "unsupported";
}

/** Decides from the lockfile, or from the manifest without one, whether a package uses v1 of TanStack Start. */
export function startVersion(owner: PackageRecord, packageVersions: PackageVersions): StartVersion {
  const name = START_PACKAGES.find((candidate) => owner.dependencies.has(candidate));
  if (name === undefined) return { declared: "unknown", versions: [], support: "unsupported" };
  const declared = owner.dependencies.get(name)!.range;
  // A locked URL or commit tells no version.
  const versions = packageVersions(owner, name).filter((version) => /^v?\d+\.\d/iu.test(version));
  return { declared, versions, support: versions.length > 0 ? lockedSupport(versions) : rangeSupport(declared) };
}
