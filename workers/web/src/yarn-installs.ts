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
export function parseYarnCatalogs(source: string): Record<string, unknown> {
  const entries = yamlEntries(source).filter(({ value }) => value !== "");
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

const RESOLUTION_PATTERN = /^(?:\*\*\/)*(?:(?<parent>(?:@[^/@]+\/)?[^/@*]+)\/)?(?<name>(?:@[^/@]+\/)?[^/@*]+)(?:@(?<range>.+))?$/u;

/** The range that `resolutions` give instead of the declared one, or `null` when a pattern that may match is in a form that is not read. */
export function resolvedYarnRange(
  resolutions: readonly (readonly [pattern: string, range: unknown])[],
  owner: string | null,
  name: string,
  declared: string,
): string | null {
  const related = resolutions.filter(([pattern]) => pattern.includes(name));
  if (related.some(([pattern, range]) => !RESOLUTION_PATTERN.test(pattern) || typeof range !== "string")) return null;
  // Yarn applies the first one that matches.
  const applied = related.find(([pattern]) => resolutionApplies(pattern, owner, name, declared));
  return applied === undefined ? declared : String(applied[1]);
}

function resolutionApplies(pattern: string, owner: string | null, name: string, declared: string): boolean {
  const target = pattern.match(RESOLUTION_PATTERN)!.groups!;
  const wanted = { parent: owner, range: declared, ...Object.fromEntries(Object.entries(target).filter(([, text]) => text !== undefined)) };
  return target.name === name && wanted.parent === owner && withProtocol(wanted.range) === withProtocol(declared);
}

/**
 * By descriptor, such as `lib@npm:^1.0.0`, what the entries of `yarn.lock` hold.
 * Yarn patches some packages by itself, and then installs the patched one for
 * the descriptor that the key of the patch quotes.
 */
export function yarnInstallsOf<Install>(entries: readonly (readonly [descriptor: string, install: Install])[]): Map<string, Install> {
  const patched = entries.flatMap(([descriptor, install]): [string, Install][] => {
    const source = descriptor.match(/^(?:@[^/]+\/)?[^@/]+@patch:([^#]+)#optional!builtin<[^>]*>$/u)?.[1];
    return source === undefined ? [] : [[decodedPatchSource(source), install]];
  });
  // The binding of a patch file to the package that names it is not in the manifest.
  const plain = entries.map(([descriptor, install]) => [descriptor.replace(/::locator=.*$/u, ""), install] as const);
  return new Map([...plain, ...patched]);
}

function decodedPatchSource(source: string): string {
  return source.replace(/%([\dA-F]{2})/giu, (_, code: string) => String.fromCharCode(Number.parseInt(code, 16)));
}
