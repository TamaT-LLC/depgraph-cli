import { resolvePortableRepositoryPath } from "./fs";

/** A parsed config and its repository-relative directory. A chain lists the parents of a config before it. */
export interface ProjectConfig {
  readonly directory: string;
  readonly config: Record<string, unknown>;
}

const CONFIG_DIRECTORY_VARIABLE = "${configDir}";
/** Directories that a wildcard in `include` never enters. */
const IMPLICITLY_EXCLUDED: ReadonlySet<string> = new Set(["node_modules", "bower_components", "jspm_packages"]);

/** Whether the text continues with the pattern at the offset, where `?` is any character. */
function continuesWith(text: string, offset: number, pattern: string): boolean {
  if (!pattern.includes("?")) return text.startsWith(pattern, offset);
  return offset + pattern.length <= text.length
    && Array.from({ length: pattern.length }, (_, index) => index)
      .every((index) => pattern[index] === "?" || pattern[index] === text[offset + index]);
}

/** Finds each part in order at its first place. A later place cannot match more, so there is no backtracking. */
function containsInOrder(text: string, parts: readonly string[]): boolean {
  let offset = 0;
  return parts.every((part) => {
    while (offset + part.length <= text.length && !continuesWith(text, offset, part)) offset += 1;
    offset += part.length;
    return offset <= text.length;
  });
}

/** Matches the text between the `*` of a pattern that has at least one. */
function matchesParts(parts: readonly string[], segment: string): boolean {
  const start = parts[0]!;
  const end = parts.at(-1)!;
  const endOffset = segment.length - end.length;
  return start.length <= endOffset
    && continuesWith(segment, 0, start)
    && continuesWith(segment, endOffset, end)
    && containsInOrder(segment.slice(start.length, endOffset), parts.slice(1, -1));
}

/** Matches `*` and `?` against the whole segment. */
function matchesWildcards(pattern: string, segment: string): boolean {
  const parts = pattern.split("*");
  if (parts.length > 1) return matchesParts(parts, segment);
  return segment.length === pattern.length && continuesWith(segment, 0, pattern);
}

/** Whether a segment with a wildcard in `include` skips the name: `*` does not mean hidden files or installed packages. */
function isHiddenFrom(pattern: string, segment: string): boolean {
  return IMPLICITLY_EXCLUDED.has(segment) || (segment.startsWith(".") && /^[*?]/u.test(pattern));
}

function matchesIncludedSegment(pattern: string, segment: string): boolean {
  if (!/[*?]/u.test(pattern)) return pattern === segment;
  return !isHiddenFrom(pattern, segment) && matchesWildcards(pattern, segment);
}

/** Adds the positions after a `**`, which can also match no segment. */
function withSkippedGlobstars(pattern: readonly string[], positions: Iterable<number>): Set<number> {
  const reached = new Set(positions);
  // The loop also visits the positions that it adds.
  for (const position of reached) if (pattern[position] === "**") reached.add(position + 1);
  return reached;
}

/** The positions in the pattern after one more path segment. */
function advance(
  pattern: readonly string[],
  positions: ReadonlySet<number>,
  matches: (expected: string) => boolean,
): Set<number> {
  const next = [...positions]
    .filter((position) => position < pattern.length && matches(pattern[position]!))
    .map((position) => pattern[position] === "**" ? position : position + 1);
  return withSkippedGlobstars(pattern, next);
}

function includesPath(pattern: readonly string[], segments: readonly string[]): boolean {
  let positions = withSkippedGlobstars(pattern, [0]);
  for (const segment of segments) {
    positions = advance(pattern, positions, (expected) => matchesIncludedSegment(expected, segment));
  }
  return positions.has(pattern.length);
}

/** `exclude` also covers everything below a directory that it matches. */
function excludesPath(pattern: readonly string[], segments: readonly string[]): boolean {
  let positions = withSkippedGlobstars(pattern, [0]);
  return segments.some((segment) => {
    positions = advance(pattern, positions, (expected) => matchesWildcards(expected, segment));
    return positions.has(pattern.length);
  });
}

/** The value of an option in the last config of the chain that sets it, with paths relative to the repository. */
function inheritedPatterns(chain: readonly ProjectConfig[], option: "files" | "include" | "exclude"): string[][] | undefined {
  const declaring = chain.findLast(({ config }) => Array.isArray(config[option]));
  if (declaring === undefined) return undefined;
  const values = (declaring.config[option] as unknown[]).filter((value): value is string => typeof value === "string");
  return values.flatMap((value) => patternSegments(chain, declaring, value));
}

/** The segments of a path that one config of the chain declares. Empty for one outside the repository. */
function patternSegments(chain: readonly ProjectConfig[], declaring: ProjectConfig, value: string): string[][] {
  const isConfigRelative = value.startsWith(CONFIG_DIRECTORY_VARIABLE);
  const directory = isConfigRelative ? chain.at(-1)!.directory : declaring.directory;
  const relative = isConfigRelative ? `.${value.slice(CONFIG_DIRECTORY_VARIABLE.length)}` : value;
  const segments = repositorySegments(directory, relative);
  return segments === null ? [] : [segments];
}

/** Without `exclude`, TypeScript leaves out the directories that the project writes to. */
function outputDirectories(chain: readonly ProjectConfig[]): string[][] {
  return ["outDir", "declarationDir"].flatMap((option) => {
    const declaring = chain.findLast(({ config }) => typeof compilerOption(config, option) === "string");
    return declaring === undefined ? [] : patternSegments(chain, declaring, compilerOption(declaring.config, option) as string);
  });
}

function compilerOption({ compilerOptions }: Record<string, unknown>, option: string): unknown {
  return (compilerOptions as Record<string, unknown> | null | undefined)?.[option];
}

/** `null` for a path outside the repository, which matches no file of it. */
function repositorySegments(directory: string, value: string): string[] | null {
  const relativePath = resolvePortableRepositoryPath(directory, value);
  return relativePath?.split("/").filter((segment) => segment !== "" && segment !== ".") ?? null;
}

/** As in TypeScript, `src` means `src/**` + `/*`, and an `include` that ends in `**` matches nothing. */
function includePattern(segments: readonly string[]): string[][] {
  const last = segments.at(-1);
  if (last === "**") return [];
  return [last === undefined || !/[.*?]/u.test(last) ? [...segments, "**", "*"] : [...segments]];
}

/** The text that every match starts with: the segments before the first wildcard. */
function literalStart(pattern: readonly string[]): string {
  const wildcard = pattern.findIndex((segment) => /[*?]/u.test(segment));
  return pattern.slice(0, wildcard < 0 ? pattern.length : wildcard).join("/");
}

/**
 * Whether the project of the config contains a file, by its `files`, `include`
 * and `exclude`. The file extension is not considered: `allowJs` and the
 * extensions that a framework adds do not change which paths a project covers.
 */
export function projectFileMatcher(chain: readonly ProjectConfig[]): (relativePath: string) => boolean {
  const files = inheritedPatterns(chain, "files");
  const listed = new Set(files?.map((segments) => segments.join("/")));
  const include = inheritedPatterns(chain, "include") ?? (files === undefined ? [repositorySegments(chain.at(-1)!.directory, "**/*")!] : []);
  const included = include.flatMap(includePattern).map((pattern) => ({ pattern, start: literalStart(pattern) }));
  const excluded = inheritedPatterns(chain, "exclude") ?? outputDirectories(chain);
  return (relativePath) => {
    if (listed.has(relativePath)) return true;
    // Most files are far from most of the projects that a config references.
    const reachable = included.filter(({ start }) => relativePath.startsWith(start));
    if (reachable.length === 0) return false;
    const segments = relativePath.split("/");
    return reachable.some(({ pattern }) => includesPath(pattern, segments))
      && !excluded.some((pattern) => excludesPath(pattern, segments));
  };
}

export interface ConfigReference {
  /** The path as the config spells it. */
  readonly name: string;
  /** The repository-relative config, or `null` for one outside the repository. */
  readonly relativePath: string | null;
}

function referencedConfigPath(directory: string, name: string): string | null {
  const segments = repositorySegments(directory, name);
  if (segments === null) return null;
  return (name.endsWith(".json") ? segments : [...segments, "tsconfig.json"]).join("/");
}

/** What the `references` of a config name. A reference to a directory means its `tsconfig.json`. */
export function referencedConfigs({ directory, config }: ProjectConfig): ConfigReference[] {
  const references: unknown[] = Array.isArray(config.references) ? config.references : [];
  return references
    .map((reference) => (reference as { path?: unknown } | null)?.path)
    .filter((name) => typeof name === "string")
    .map((name) => ({ name, relativePath: referencedConfigPath(directory, name) }));
}
