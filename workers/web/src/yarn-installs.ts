import { createHash } from "node:crypto";
import path from "node:path";

interface YamlEntry {
  readonly indent: number;
  /** The keys from the top of the file down to this entry. */
  readonly path: readonly string[];
  readonly value: string;
}

const YAML_ENTRY = /^(?<indent> *)(?<key>"[^"]*"|'[^']*'|[^\s"'#-][^:#]*?) *:(?: +(?<value>.*))?$/u;

/** Reads each `key: value` on a line of its own. */
function yamlEntries(source: string): YamlEntry[] {
  const entries: YamlEntry[] = [{ indent: -1, path: [], value: "" }];
  let parents = [...entries];
  for (const line of source.replace(/^\uFEFF/u, "").split(/\r?\n/u)) {
    const groups = line.match(YAML_ENTRY)?.groups;
    if (groups === undefined) continue;
    const indent = groups.indent!.length;
    parents = parents.filter((parent) => parent.indent < indent);
    const path = [...parents.at(-1)!.path, groups.key!.replace(/^["']|["']$/gu, "")];
    const entry = { indent, path, value: yamlScalar(groups.value) };
    parents.push(entry);
    entries.push(entry);
  }
  return entries;
}

/** The text of a scalar, or an empty one for a value that is not on this line, such as an anchor or a block. */
function yamlScalar(value = ""): string {
  const quoted = value.match(/^(?:"[^"\\]*"|'[^']*')(?=\s*(?:#.*)?$)/u);
  if (quoted !== null) return quoted[0].slice(1, -1);
  return /^["'{[&*!|>#%@`]/u.test(value) ? "" : value.replace(/\s+#.*$/u, "").trim();
}

/** Reads the block mappings `catalog` and `catalogs` of `.yarnrc.yml`. An entry in another form is left out. */
export function parseYarnCatalogs(source: string | null): Record<string, unknown> {
  const entries = yamlEntries(source ?? "").filter(({ value }) => value !== "");
  const inCatalog = entries.filter(({ path }) => path.length === 2 && path[0] === "catalog");
  const inCatalogs = entries.filter(({ path }) => path.length === 3 && path[0] === "catalogs");
  const ranges = (group: readonly YamlEntry[]) => Object.fromEntries(group.map(({ path, value }) => [path.at(-1)!, value]));
  return {
    catalog: ranges(inCatalog),
    catalogs: Object.fromEntries([...Map.groupBy(inCatalogs, ({ path }) => path[1]!)].map(([name, group]) => [name, ranges(group)])),
  };
}

/** Yarn adds `npm:` to a range without a protocol. */
function withProtocol(range: string): string {
  return /^[a-z][a-z\d+.-]*:/iu.test(range) ? range : `npm:${range}`;
}

/** The keys of `yarn.lock` that can hold the range. Yarn 1 writes it without `npm:`. */
export function yarnDescriptors(name: string, range: string): string[] {
  return [`${name}@${withProtocol(range)}`, `${name}@${range}`];
}

/**
 * The keys that can hold the range for the workspace package in the directory
 * `origin`. Yarn names there where a relative path, such as one of a patch, starts.
 */
export function yarnInstallDescriptors(name: string, { range, origin }: ResolvedRange): string[] {
  return yarnDescriptors(name, range).map(canonicalDescriptor)
    .flatMap((descriptor) => [descriptor, `${descriptor}${ORIGIN}${encodeURIComponent(origin)}`]);
}

const ORIGIN = "::locator=workspace:";

/**
 * Leaves the name of the workspace package out of a key, because Yarn makes one
 * up where the manifest has none. Of what a patch quotes, Yarn 2 to 4 encode
 * less than Yarn 6, which still accepts their spelling in a manifest.
 */
function canonicalDescriptor(descriptor: string): string {
  return descriptor
    .replace(/::locator=[^:]*%40workspace%3A/u, ORIGIN)
    .replace(/(?<=^.[^@]*@patch:)[^#]+/u, (source) => encodeURIComponent(decodedPatchSource(source)));
}

/** Yarn 6 names the workspace package where a relative path starts, as in `::parent=app@workspace:app`, and not its directory. */
export function withParentDirectories<Install>(installs: ReadonlyMap<string, Install>, directories: ReadonlyMap<string, string>): Map<string, Install> {
  return new Map([...installs].map(([descriptor, install]) => [
    descriptor.replace(/::parent=(.+)@workspace:\1$/u, (parent, name: string) => {
      const directory = directories.get(name);
      return directory === undefined ? parent : `${ORIGIN}${encodeURIComponent(directory)}`;
    }),
    install,
  ]));
}

/** What Yarn accepts: `parent/name`, each with an optional `@range` that has no `/`. It warns about any other pattern and ignores it. */
const RESOLUTION_PATTERN = /^(?:(?<parent>(?:@[^/@*]+\/)?[^/@*]+)(?:@(?<parentRange>[^/]+))?\/)?(?<name>(?:@[^/@*]+\/)?[^/@*]+)(?:@(?<range>[^/]+))?$/u;

export interface YarnResolutions {
  readonly entries: readonly (readonly [pattern: string, range: unknown])[];
  /** Before Yarn 4, `lib@npm:^1.0.0` does not match a declared `^1.0.0`. */
  readonly isRangeVerbatim: boolean;
}

interface YarnDependency {
  readonly owner: string;
  readonly name: string;
  readonly declared: string;
  readonly directory: string;
}

export interface ResolvedRange {
  readonly range: string;
  /** The directory of the workspace package that spells the range. */
  readonly origin: string;
}

/** The range that `resolutions` give instead of the declared one. */
export function resolvedYarnRange({ entries, isRangeVerbatim }: YarnResolutions, dependency: YarnDependency): ResolvedRange {
  const spelled = isRangeVerbatim ? (range: string) => range : withProtocol;
  // Yarn applies the first one that matches, and ignores a value that is no string.
  const applied = entries.find(([pattern, range]) => (
    typeof range === "string" && pattern.includes(dependency.name) && resolutionApplies(pattern, dependency, spelled)
  ));
  return applied === undefined ? { range: dependency.declared, origin: dependency.directory } : { range: String(applied[1]), origin: "." };
}

function resolutionApplies(pattern: string, dependency: YarnDependency, spelled: (range: string) => string): boolean {
  const groups = resolutionFor(dependency.name, pattern);
  if (groups === null) return false;
  const { range = dependency.declared } = groups;
  return isFromOwner(groups, dependency) && spelled(range) === spelled(dependency.declared);
}

function isFromOwner({ parent, parentRange }: Partial<Record<string, string>>, { owner, directory }: YarnDependency): boolean {
  if (parent === undefined) return true;
  return parent === owner && [undefined, `workspace:${directory}`].includes(parentRange);
}

/** What Yarn calls a workspace package without a name. */
export function yarnWorkspaceName(directory: string): string {
  const base = directory === "." ? "root-workspace" : path.posix.basename(directory);
  return `${base}-${createHash("sha512").update(directory).digest("hex").slice(0, 6)}`;
}

function resolutionFor(name: string, pattern: string): Partial<Record<string, string>> | null {
  const groups = pattern.match(RESOLUTION_PATTERN)?.groups;
  return groups?.name === name ? groups : null;
}

/** What Yarn 2, 3, 4 and 6 write for a patch that they apply by themselves. */
const BUILTIN_PATCH = /^(?:@[^/]+\/)?[^@/]+@patch:(?<source>[^#]+)#(?:(?:~|optional!)?builtin<[^>]*>|<builtin>)$/u;

/**
 * By descriptor, such as `lib@npm:^1.0.0`, what the entries of `yarn.lock` hold.
 * Yarn patches some packages by itself, and then installs the patched one for
 * the descriptor that the key of the patch quotes. Where that is a relative
 * patch, it starts from the root for every workspace package, and names none.
 */
export function yarnInstallsOf<Install extends { readonly locator: string }>(entries: readonly (readonly [descriptor: string, install: Install])[]): Map<string, Install | undefined> {
  const patched = entries.flatMap(([descriptor, install]) => {
    const source = descriptor.match(BUILTIN_PATCH)?.groups?.source;
    return source === undefined ? [] : [[patchedDescriptor(source), install] as const];
  });
  return new Map([...entries.map(([descriptor, install]) => [canonicalDescriptor(descriptor), install] as const), ...uniqueInstalls(patched)]);
}

/** Two entries can quote the same range in two spellings. */
function uniqueInstalls<Install extends { readonly locator: string }>(entries: readonly (readonly [string, Install])[]): (readonly [string, Install | undefined])[] {
  return [...Map.groupBy(entries, ([descriptor]) => canonicalDescriptor(descriptor))]
    .map(([descriptor, group]) => [descriptor, new Set(group.map(([, { locator }]) => locator)).size === 1 ? group[0]![1] : undefined]);
}

/** Yarn 2 and 3 quote the range without `npm:`. */
function patchedDescriptor(source: string): string {
  const [, name, range] = decodedPatchSource(source).match(/^((?:@[^/]+\/)?[^@/]+)@(.+)$/u) ?? ["", "", ""];
  return `${name}@${withProtocol(range!)}`;
}

function decodedPatchSource(source: string): string {
  try {
    return decodeURIComponent(source);
  } catch {
    return source;
  }
}
