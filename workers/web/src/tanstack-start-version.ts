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

/** The names of the package, the current one first. */
export const START_PACKAGES = ["@tanstack/react-start", "@tanstack/start"];

const VERSION = "v?\\d+(?:\\.(?:\\d+|x|\\*)){0,2}(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?";
const HYPHEN_RANGE = new RegExp(`^(${VERSION})\\s+-\\s+(${VERSION})$`, "iu");
const COMPARATOR = new RegExp(`^(?:[<>]=?|[~^=])?${VERSION}$`, "iu");

/** `1.170.3`, `^1`, `>=1.2`. */
function isVersionOne(bound: string): boolean {
  return /^(?:[<>]=?|[~^=])?v?0*1(?!\d)/iu.test(bound);
}

function isBelowVersionTwo(bound: string): boolean {
  return /^<v?2(?:\.0){0,2}$/iu.test(bound);
}

/** The bounds of a range without `||`. Null for text that states no version, such as `latest` or `catalog:`. */
function rangeBounds(range: string): string[] | null {
  const hyphen = HYPHEN_RANGE.exec(range);
  if (hyphen) return [hyphen[1]!, hyphen[2]!];
  const bounds = range.replace(/([<>~^=])\s+/gu, "$1").split(/[\s,]+/u);
  return bounds.every((bound) => COMPARATOR.test(bound)) ? bounds : null;
}

function isVersionOneRange(bounds: readonly string[]): boolean {
  // `>=1.0.0` alone also takes v2.
  const isOpen = bounds.every((bound) => bound.startsWith(">"));
  return !isOpen && bounds.every((bound) => isVersionOne(bound) || isBelowVersionTwo(bound));
}

/** The support of the parts together. A part that is not v1 only can still take v1. */
function sharedSupport(parts: readonly string[][]): StartVersion["support"] {
  if (parts.length > 0 && parts.every(isVersionOneRange)) return "supported";
  return parts.length === 0 || parts.flat().some(isVersionOne) ? "assumed" : "unsupported";
}

function rangeSupport(declared: string): StartVersion["support"] {
  // `npm:@tanstack/react-start@^1.170.0`, `npm:^1.170.0` and `workspace:^1.170.0` state a range too.
  const range = declared.replace(/^(?:npm|workspace):(?:@?[^@]+@)?/u, "");
  const alternatives = range.split("||").map((alternative) => rangeBounds(alternative.trim()));
  return sharedSupport(alternatives.every((bounds) => bounds !== null) ? alternatives : []);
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
  return { declared, versions, support: sharedSupport(versions.map((version) => [version])) };
}
