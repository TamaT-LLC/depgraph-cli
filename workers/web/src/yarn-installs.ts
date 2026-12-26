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
}

/** The range that `resolutions` give instead of the declared one, or `null` when a pattern that may match is in a form that is not read, or the range is a directory. */
export function resolvedYarnRange({ entries, isRangeVerbatim }: YarnResolutions, dependency: YarnDependency): string | null {
  // Yarn ignores a pattern with a glob, such as `**/name`.
  const related = entries.filter(([pattern]) => pattern.includes(dependency.name) && !/(?:^|\/)\*+\//u.test(pattern));
  if (related.some(([pattern, range]) => !RESOLUTION_PATTERN.test(pattern) || typeof range !== "string")) return null;
  const spelled = isRangeVerbatim ? (range: string) => range : withProtocol;
  // Yarn applies the first one that matches.
  const applied = related.find(([pattern]) => resolutionApplies(pattern, dependency, spelled));
  return applied === undefined ? dependency.declared : publishedRange(String(applied[1]));
}

function publishedRange(range: string): string | null {
  return /^(?:file|link|portal|workspace):/u.test(range) ? null : range;
}

function resolutionApplies(pattern: string, { owner, name, declared }: YarnDependency, spelled: (range: string) => string): boolean {
  const { name: target, parent = owner, range = declared } = pattern.match(RESOLUTION_PATTERN)!.groups!;
  return target === name && parent === owner && spelled(range) === spelled(declared);
}

/** What Yarn 2, 3 and 4 write for a patch that they apply by themselves. */
const BUILTIN_PATCH = /^(?:@[^/]+\/)?[^@/]+@patch:(?<source>[^#]+)#(?:~|optional!)?builtin<[^>]*>$/u;

/**
 * By descriptor, such as `lib@npm:^1.0.0`, what the entries of `yarn.lock` hold.
 * Yarn patches some packages by itself, and then installs the patched one for
 * the descriptor that the key of the patch quotes.
 */
export function yarnInstallsOf<Install extends { readonly locator: string }>(entries: readonly (readonly [descriptor: string, install: Install])[]): Map<string, Install | undefined> {
  const patched = entries.flatMap(([descriptor, install]) => {
    const source = descriptor.match(BUILTIN_PATCH)?.groups?.source;
    return source === undefined ? [] : [[patchedDescriptor(source), install] as const];
  });
  return new Map([...unboundInstalls(entries), ...unboundInstalls(patched)]);
}

/**
 * The locator names the package that a relative path starts from. The manifest
 * does not spell it, so two packages with the same path are left out.
 */
function unboundInstalls<Install extends { readonly locator: string }>(entries: readonly (readonly [string, Install])[]): (readonly [string, Install | undefined])[] {
  return [...Map.groupBy(entries, ([descriptor]) => descriptor.replace(/::locator=.*$/u, ""))]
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
