import path from "node:path";

const LISTED_FILES = 10;

/** pnpm also takes these as the manifest of a package. The worker reads neither. */
export function isOtherPnpmManifest(name: string): boolean {
  return name === "package.yaml" || name === "package.json5";
}

/** The manifests of packages that have no `package.json`, which pnpm would take first. */
export function packagesWithoutJson(files: ReadonlySet<string>): string[] {
  return [...files]
    .filter((file) => isOtherPnpmManifest(path.posix.basename(file)) && !files.has(path.posix.join(path.posix.dirname(file), "package.json")))
    .sort();
}

/** Why the packages of a workspace are incomplete. */
export function unreadManifestsReason(files: readonly string[]): string {
  const rest = files.length > LISTED_FILES ? `, and ${files.length - LISTED_FILES} more` : "";
  return `only package.json is read, so these packages are missing and their files count to the package around them: ${files.slice(0, LISTED_FILES).join(", ")}${rest}`;
}
