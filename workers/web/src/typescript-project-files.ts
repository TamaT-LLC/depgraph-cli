import { packageTargetIsSyntacticallyValid } from "./package-targets";
import { resolvePortableRepositoryPath } from "./fs";

/** A parsed config and its repository-relative directory. A chain lists the parents of a config before it. */
export interface ProjectConfig {
  readonly directory: string;
  readonly config: Record<string, unknown>;
}

const CONFIG_DIRECTORY_VARIABLE = "${configDir}";
/** Directories that a wildcard in `include` never enters. */
const IMPLICITLY_EXCLUDED: ReadonlySet<string> = new Set(["node_modules", "bower_components", "jspm_packages"]);

/** One segment of a pattern, compiled once for the many paths that it is compared with. */
interface SegmentPattern {
  readonly isGlobstar: boolean;
  /** Also decides which segments a `**` can stand for. */
  readonly matches: (segment: string) => boolean;
}

const WILDCARD = /[*?]/u;

/** The next row of the table, whose entry `n` tells whether the pattern so far matches the first `n` characters. */
function afterCharacter(matched: readonly boolean[], expected: string, text: string): boolean[] {
  if (expected === "*") {
    const first = matched.indexOf(true);
    return matched.map((_, length) => first >= 0 && length >= first);
  }
  return matched.map((_, length) => length > 0 && matched[length - 1]! && (expected === "?" || expected === text[length - 1]));
}

/** Most patterns have one `*`, as in `*.ts`, and need no table. */
function oneStarMatcher(pattern: string): SegmentPattern["matches"] {
  const [start, end] = pattern.split("*") as [string, string];
  const shortest = start.length + end.length;
  return (segment) => segment.length >= shortest && segment.startsWith(start) && segment.endsWith(end);
}

/** Matches `*` and `?` against the whole segment, without backtracking. */
function wildcardMatcher(pattern: string): SegmentPattern["matches"] {
  if (!WILDCARD.test(pattern)) return (segment) => segment === pattern;
  if (/^\*+$/u.test(pattern)) return () => true;
  if (/^[^*?]*\*[^*?]*$/u.test(pattern)) return oneStarMatcher(pattern);
  const characters = pattern.split("");
  return (segment) => characters.reduce(
    (matched, expected) => afterCharacter(matched, expected, segment),
    Array.from({ length: segment.length + 1 }, (_, length) => length === 0),
  )[segment.length]!;
}

/** A wildcard in `include` does not mean hidden files or installed packages. */
function includedSegmentMatcher(pattern: string): SegmentPattern["matches"] {
  const matches = wildcardMatcher(pattern);
  if (!WILDCARD.test(pattern)) return matches;
  const skipsHidden = /^[*?]/u.test(pattern);
  return (segment) => !IMPLICITLY_EXCLUDED.has(segment) && !(skipsHidden && segment.startsWith(".")) && matches(segment);
}

function compiled(pattern: readonly string[], matcher: typeof wildcardMatcher): SegmentPattern[] {
  return pattern.map((segment) => ({ isGlobstar: segment === "**", matches: matcher(segment) }));
}

function afterGlobstar(matched: readonly boolean[], matches: SegmentPattern["matches"], segments: readonly string[]): boolean[] {
  const next = [matched[0]!];
  for (const [index, segment] of segments.entries()) next.push(matched[index + 1]! || (next[index]! && matches(segment)));
  return next;
}

function afterSegment(matched: readonly boolean[], { isGlobstar, matches }: SegmentPattern, segments: readonly string[]): boolean[] {
  if (isGlobstar) return afterGlobstar(matched, matches, segments);
  return [false, ...segments.map((segment, index) => matched[index]! && matches(segment))];
}

/** Whether the pattern matches the first `n` segments, for each `n`. */
function matchedPrefixes(pattern: readonly SegmentPattern[], segments: readonly string[]): boolean[] {
  return pattern.reduce(
    (matched, expected) => afterSegment(matched, expected, segments),
    [true, ...segments.map(() => false)],
  );
}

function includesPath(pattern: readonly SegmentPattern[], segments: readonly string[]): boolean {
  return matchedPrefixes(pattern, segments)[segments.length]!;
}

/** `exclude` also covers everything below a directory that it matches. */
function excludesPath(pattern: readonly SegmentPattern[], segments: readonly string[]): boolean {
  return matchedPrefixes(pattern, segments).includes(true, 1);
}

/** The value of an option in the last config of the chain that sets it, with paths relative to the repository. */
function inheritedPatterns(chain: readonly ProjectConfig[], option: "files" | "include" | "exclude"): string[][] | undefined {
  const declaring = chain.findLast(({ config }) => Array.isArray(config[option]));
  if (declaring === undefined) return undefined;
  const values = (declaring.config[option] as unknown[]).filter((value): value is string => typeof value === "string");
  return values.flatMap((value) => patternSegments(chain, declaring, value));
}

/** Splits a path that one config of the chain declares. `${configDir}` means the directory of the config that inherits it, which the chain ends with. */
function declaredLocation(chain: readonly ProjectConfig[], declaring: ProjectConfig, value: string): { directory: string; relative: string } {
  if (!value.startsWith(CONFIG_DIRECTORY_VARIABLE)) return { directory: declaring.directory, relative: value };
  return { directory: chain.at(-1)!.directory, relative: `./${value.slice(CONFIG_DIRECTORY_VARIABLE.length).replace(/^[\\/]+/u, "")}` };
}

/** The repository-relative path that one config of the chain declares, or `null` for one outside the repository. */
export function declaredPath(chain: readonly ProjectConfig[], declaring: ProjectConfig, value: string): string | null {
  const { directory, relative } = declaredLocation(chain, declaring, value);
  return resolvePortableRepositoryPath(directory, relative);
}

/** As `declaredPath`, before `.` and `..` are resolved. */
export function declaredTemplate(chain: readonly ProjectConfig[], declaring: ProjectConfig, value: string): string {
  const { directory, relative } = declaredLocation(chain, declaring, value);
  return `${directory}/${relative.replaceAll("\\", "/")}`;
}

/** The segments of a declared path. Empty for one outside the repository. */
function patternSegments(chain: readonly ProjectConfig[], declaring: ProjectConfig, value: string): string[][] {
  const relativePath = declaredPath(chain, declaring, value);
  return relativePath === null ? [] : [pathSegments(relativePath)];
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

function pathSegments(relativePath: string): string[] {
  return relativePath.split("/").filter((segment) => segment !== "" && segment !== ".");
}

/** `null` for a path outside the repository, which matches no file of it. */
function repositorySegments(directory: string, value: string): string[] | null {
  const relativePath = resolvePortableRepositoryPath(directory, value);
  return relativePath === null ? null : pathSegments(relativePath);
}

/** As in TypeScript, `src` means `src/**` + `/*`, and an `include` that ends in `**` matches nothing. */
function includePattern(segments: readonly string[]): string[][] {
  const last = segments.at(-1);
  if (last === "**") return [];
  return [last === undefined || !/[.*?]/u.test(last) ? [...segments, "**", "*"] : [...segments]];
}

/** The text that every match starts with: the segments before the first wildcard. */
function literalStart(pattern: readonly string[]): string {
  const wildcard = pattern.findIndex((segment) => WILDCARD.test(segment));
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
  const included = include.flatMap(includePattern).map((pattern) => (
    { pattern: compiled(pattern, includedSegmentMatcher), start: literalStart(pattern) }
  ));
  const excluded = (inheritedPatterns(chain, "exclude") ?? outputDirectories(chain)).map((pattern) => compiled(pattern, wildcardMatcher));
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

/** What `exports` says about a subpath, or `undefined` when a condition or a pattern decides it. */
function exportedConfig(exports: unknown, subpath: string): unknown {
  if (typeof exports !== "object") return subpath === "" ? exports : undefined;
  return (exports as Record<string, unknown>)[subpath === "" ? "." : `./${subpath}`];
}

/**
 * The files of a workspace package that an `extends` entry may name, relative to
 * the package. There is none when `exports` does not name one as a string, or
 * names one outside the package.
 */
export function packageConfigNames(manifest: Record<string, unknown>, subpath: string): string[] {
  const { exports } = manifest;
  if (exports !== undefined && exports !== null) {
    return [exportedConfig(exports, subpath)].filter((target): target is string => typeof target === "string" && packageTargetIsSyntacticallyValid(target, "exports"));
  }
  const name = [subpath, manifest.tsconfig, "tsconfig.json"].find((candidate) => typeof candidate === "string" && candidate !== "") as string;
  return [name, `${name}.json`, `${name}/tsconfig.json`];
}
