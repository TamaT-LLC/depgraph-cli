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
  return yarnDescriptors(name, range).flatMap((descriptor) => [descriptor, `${descriptor}${ORIGIN}${encodeURIComponent(origin)}`]);
}

const ORIGIN = "::locator=workspace:";

/** Leaves the name of the workspace package out of a key, because Yarn makes one up where the manifest has none. */
function withOrigin(descriptor: string): string {
  return descriptor.replace(/::locator=[^:]*%40workspace%3A/u, ORIGIN);
}

/** Without the longer forms, such as `parent@workspace:directory/name`. */
const RESOLUTION_PATTERN = /^(?:(?<parent>(?:@[^/@]+\/)?[^/@*]+)\/)?(?<name>(?:@[^/@]+\/)?[^/@*]+)(?:@(?<range>[^/]+))?$/u;

export interface YarnResolutions {
  readonly entries: readonly (readonly [pattern: string, range: unknown])[];
  /** Before Yarn 4, `lib@npm:^1.0.0` does not match a declared `^1.0.0`. */
  readonly isRangeVerbatim: boolean;
}

interface YarnDependency {
  readonly owner: string | null;
  readonly name: string;
  readonly declared: string;
  readonly directory: string;
}

export interface ResolvedRange {
  readonly range: string;
  /** The directory of the workspace package that spells the range. */
  readonly origin: string;
}

// Yarn ignores a pattern with a glob, such as `**/name`.
const GLOB_PATTERN = /(?:^|\/)\*+\//u;

/** The range that `resolutions` give instead of the declared one, or `null` when a pattern that may match is in a form that is not read. */
export function resolvedYarnRange({ entries, isRangeVerbatim }: YarnResolutions, dependency: YarnDependency): ResolvedRange | null {
  const related = entries.filter(([pattern]) => canBeFor(pattern, dependency.name) && !GLOB_PATTERN.test(pattern));
  if (related.some(([pattern, range]) => !RESOLUTION_PATTERN.test(pattern) || typeof range !== "string")) return null;
  const spelled = isRangeVerbatim ? (range: string) => range : withProtocol;
  // Yarn applies the first one that matches.
  const applied = related.find(([pattern]) => resolutionApplies(pattern, dependency, spelled));
  return applied === undefined ? { range: dependency.declared, origin: dependency.directory } : { range: String(applied[1]), origin: "." };
}

/** Whether the pattern starts or ends with the package. A longer form can hold paths, so what is between them is not told apart. */
function canBeFor(pattern: string, name: string): boolean {
  if (!pattern.includes(name)) return false;
  const read = pattern.match(RESOLUTION_PATTERN)?.groups?.name;
  return read === undefined ? outerNames(pattern).includes(name) : read === name;
}

function outerNames(pattern: string): string[] {
  return [/^(?:@[^/@]+\/)?[^/@]+/u, /(?<![^/])(?:@[^/@]+\/)?[^/@]+(?=(?:@[^/]*)?$)/u].flatMap((form) => pattern.match(form) ?? []);
}

/** Whether a pattern for the same package also names the owner and the range, if any. */
function resolutionApplies(pattern: string, { owner, declared }: YarnDependency, spelled: (range: string) => string): boolean {
  const { parent = owner, range = declared } = pattern.match(RESOLUTION_PATTERN)!.groups!;
  return parent === owner && spelled(range) === spelled(declared);
}

/** What Yarn 2, 3 and 4 write for a patch that they apply by themselves. */
const BUILTIN_PATCH = /^(?:@[^/]+\/)?[^@/]+@patch:(?<source>[^#]+)#(?:~|optional!)?builtin<[^>]*>$/u;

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
  return new Map([...entries.map(([descriptor, install]) => [withOrigin(descriptor), install] as const), ...uniqueInstalls(patched)]);
}

/** Two entries can quote the same range in two spellings. */
function uniqueInstalls<Install extends { readonly locator: string }>(entries: readonly (readonly [string, Install])[]): (readonly [string, Install | undefined])[] {
  return [...Map.groupBy(entries, ([descriptor]) => withOrigin(descriptor))]
    .map(([descriptor, group]) => [descriptor, new Set(group.map(([, { locator }]) => locator)).size === 1 ? group[0]![1] : undefined]);
}

/** Yarn 2 and 3 quote the range without `npm:`. */
function patchedDescriptor(source: string): string {
  const [, name, range] = decodedPatchSource(source).match(/^((?:@[^/]+\/)?[^@/]+)@(.+)$/u) ?? ["", "", ""];
  return `${name}@${withProtocol(range!)}`;
}

function decodedPatchSource(source: string): string {
  return source.replace(/%([\dA-F]{2})/giu, (_, code: string) => String.fromCharCode(Number.parseInt(code, 16)));
}
