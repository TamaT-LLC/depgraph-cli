import { rangeMajors } from "./range-majors";
import { compareUtf8 } from "./types";
import { selectPackageInstallCandidates, type PackageRecord, type Workspace } from "./workspace";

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

function rangeSupport(declared: string): StartVersion["support"] {
  // `npm:@tanstack/react-start@^1.170.0`, `npm:^1.170.0` and `workspace:^1.170.0` state a range too.
  const range = declared.replace(/^(?:npm|workspace):(?:@?[^@]+@)?/u, "");
  const alternatives = range.split("||").map((alternative) => rangeMajors(alternative.trim()));
  if (alternatives.every(([first, last]) => first === 1 && last === 1)) return "supported";
  return alternatives.some(([first, last]) => first <= 1 && last >= 1) ? "assumed" : "unsupported";
}

/** The versions of a dependency that the workspace or the lockfile has, where its range does not name one. */
export function installedVersions(workspace: Workspace, owner: PackageRecord, name: string): string[] {
  // As in `startVersion`, a library can accept more versions than the one that it installs for itself.
  const { installRange } = owner.dependencies.get(name)!;
  const { workspacePackages, externalInstances } = selectPackageInstallCandidates(workspace, owner, name, installRange);
  const versioned = workspacePackages.filter(({ manifest }) => typeof manifest.version === "string");
  // Without a lock entry, the selection has the range in place of a version.
  const versions = [...versioned, ...externalInstances].map(({ version }) => version).filter((version) => version !== installRange);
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
