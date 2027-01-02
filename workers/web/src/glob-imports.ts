import path from "node:path";
import { SyntaxKind } from "typescript/unstable/ast";
import { isWithinRoot, normalizeRelative } from "./fs";

/** What `import.meta.glob("./pages/*.ts")` of Vite names. */
export interface GlobImport {
  readonly patterns: readonly string[];
  /** Vite turns an eager glob into static imports, and any other glob into dynamic ones. */
  readonly isEager: boolean;
}

/** More matches than this stay one unresolved site. */
export const MAX_GLOB_MATCHES = 5_000;

type GlobToken = Readonly<{ kind: SyntaxKind; value: string }>;

const GLOB_CALLEE = ["import", ".", "meta", ".", "glob"];
const STRING_KINDS: ReadonlySet<SyntaxKind> = new Set([SyntaxKind.StringLiteral, SyntaxKind.NoSubstitutionTemplateLiteral]);

function kindAt(tokens: readonly GlobToken[], index: number): SyntaxKind | undefined {
  return tokens[index]?.kind;
}

function hasKindAt(tokens: readonly GlobToken[], index: number, kind: SyntaxKind): boolean {
  return kindAt(tokens, index) === kind;
}

const ANGLE_DEPTHS: ReadonlyMap<SyntaxKind, number> = new Map([
  [SyntaxKind.LessThanToken, 1],
  [SyntaxKind.LessThanLessThanToken, 2],
  [SyntaxKind.GreaterThanToken, -1],
]);

/** The index after `<Module>` when it starts at `index`, and otherwise the same index. */
function afterTypeArguments(tokens: readonly GlobToken[], index: number): number {
  let depth = 0;
  const closeOffset = tokens.slice(index).findIndex(({ kind }) => {
    depth += ANGLE_DEPTHS.get(kind) ?? 0;
    return depth === 0;
  });
  return closeOffset > 0 ? index + closeOffset + 1 : index;
}

export function hasTextsAt(tokens: ReadonlyArray<{ readonly text: string }>, index: number, texts: readonly string[]): boolean {
  return texts.every((text, offset) => tokens[index + offset]?.text === text);
}

/** Index of the `(` that opens the arguments of `import.meta.glob<Module>(...)` when the call starts at `index`. */
export function globCallOpenIndex(tokens: ReadonlyArray<GlobToken & { readonly text: string }>, index: number): number | null {
  if (!hasTextsAt(tokens, index, GLOB_CALLEE)) return null;
  const openIndex = afterTypeArguments(tokens, index + GLOB_CALLEE.length);
  return hasKindAt(tokens, openIndex, SyntaxKind.OpenParenToken) ? openIndex : null;
}

/** Splits `"./a", { eager: true }` after the patterns. */
function patternTokens(args: readonly GlobToken[]): readonly GlobToken[] {
  if (args[0]?.kind !== SyntaxKind.OpenBracketToken) return args.slice(0, 1);
  return args.slice(0, args.findIndex(({ kind }) => kind === SyntaxKind.CloseBracketToken) + 1);
}

function literalPatterns(tokens: readonly GlobToken[]): string[] | null {
  const items = tokens.length > 1 ? tokens.slice(1, -1).filter(({ kind }) => kind !== SyntaxKind.CommaToken) : tokens;
  return items.length > 0 && items.every(({ kind }) => STRING_KINDS.has(kind)) ? items.map(({ value }) => value) : null;
}

const FILE_OPTIONS: ReadonlySet<string> = new Set(["base", "caseSensitive", "exhaustive"]);
const PROPERTY_SEPARATORS: ReadonlySet<SyntaxKind | undefined> = new Set([SyntaxKind.OpenBraceToken, SyntaxKind.CommaToken]);
const BRACE_DEPTHS: ReadonlyMap<SyntaxKind, number> = new Map([[SyntaxKind.OpenBraceToken, 1], [SyntaxKind.CloseBraceToken, -1]]);
const EAGER_VALUES: ReadonlyMap<SyntaxKind | undefined, boolean> = new Map([
  [SyntaxKind.TrueKeyword, true],
  [SyntaxKind.FalseKeyword, false],
]);

/** The indexes where the properties of the object start, without those of `{ query: { … } }`. */
function propertyIndexes(object: readonly GlobToken[]): number[] {
  let depth = 0;
  return object.flatMap(({ kind }, index) => {
    const isProperty = depth === 1 && PROPERTY_SEPARATORS.has(kindAt(object, index - 1));
    depth += BRACE_DEPTHS.get(kind) ?? 0;
    return isProperty ? [index] : [];
  });
}

/** Some options change the files, and a spread or a computed name can hold any of them. */
function canChangeFiles({ kind, value }: GlobToken): boolean {
  return kind === SyntaxKind.DotDotDotToken || kind === SyntaxKind.OpenBracketToken || FILE_OPTIONS.has(value);
}

function eagerValue(options: readonly GlobToken[], eagerIndex: number | undefined): boolean | null {
  return eagerIndex === undefined ? false : EAGER_VALUES.get(kindAt(options, eagerIndex + 2)) ?? null;
}

/** Whether the options load the files eagerly, or `null` when they cannot be read. */
function eagerOption(options: readonly GlobToken[]): boolean | null {
  if (!hasKindAt(options, 0, SyntaxKind.OpenBraceToken)) return null;
  const properties = propertyIndexes(options);
  if (properties.some((index) => canChangeFiles(options[index]!))) return null;
  return eagerValue(options, properties.find((index) => options[index]!.value === "eager"));
}

/** The options after the patterns: `, { eager: true }`, a trailing comma or nothing. */
function isEagerAfterPatterns(rest: readonly GlobToken[]): boolean | null {
  if (rest.length === 0) return false;
  if (!hasKindAt(rest, 0, SyntaxKind.CommaToken)) return null;
  return rest.length === 1 ? false : eagerOption(rest.slice(1));
}

/** Reads the arguments of the call. Vite accepts only literals. */
export function readGlobImport(args: readonly GlobToken[]): GlobImport | null {
  const pattern = patternTokens(args);
  const patterns = literalPatterns(pattern);
  const isEager = isEagerAfterPatterns(args.slice(pattern.length));
  return patterns === null || isEager === null ? null : { patterns, isEager };
}

interface LocatedPattern {
  readonly directory: string;
  /** Relative to the directory, which can have special characters in its name, as `[id]` does. */
  readonly pattern: string;
  /** Every match starts with this text. */
  readonly prefix: string;
}

export interface LocatedGlob {
  readonly included: readonly LocatedPattern[];
  readonly excluded: readonly LocatedPattern[];
  /** The deepest directory that holds every match. Vite starts from it. */
  readonly base: string;
}

interface GlobDirectories {
  readonly source: string;
  /** Vite's root, taken as the closest directory with an Astro config or a package. */
  readonly project: string;
}

/** `matchesGlob` expands braces for each file, so a pattern that has more alternatives is not read. */
const MAX_ALTERNATIVES = 32;

/** What a group such as `{a,b}` can become, up to the character that was read last. */
interface BraceGroup {
  readonly finishedBranches: number;
  readonly currentBranch: number;
  readonly outer: BraceGroup | null;
}

const BRACE_STEPS: ReadonlyMap<string, (group: BraceGroup) => BraceGroup> = new Map([
  ["{", (group) => ({ finishedBranches: 0, currentBranch: 1, outer: group })],
  [",", (group) => group.outer === null ? group : { ...group, finishedBranches: group.finishedBranches + group.currentBranch, currentBranch: 1 }],
  ["}", (group) => group.outer === null ? { ...group, currentBranch: Infinity } : { ...group.outer, currentBranch: group.outer.currentBranch * (group.finishedBranches + group.currentBranch) }],
]);

/** Branches of one group add up, and groups next to each other multiply. A brace without its pair has no limit, as `{a},b}` also expands. */
function alternativesOf(pattern: string): number {
  const whole: BraceGroup = { finishedBranches: 0, currentBranch: 1, outer: null };
  const last = Array.from(pattern).reduce((group, character) => BRACE_STEPS.get(character)?.(group) ?? group, whole);
  return last.outer === null ? last.currentBranch : Infinity;
}

/** Whether `matchesGlob` can expand the braces. In braces, `..` is a range or leaves the directory. */
export function canExpand(pattern: string): boolean {
  return !/\{.*\.\./u.test(pattern) && alternativesOf(pattern) <= MAX_ALTERNATIVES;
}

/**
 * Whether Vite and `matchesGlob` agree on it. They read `[…]` and `(…)` differently,
 * unless escaped as in `\[id\]`.
 */
function isReadablePattern(pattern: string): boolean {
  return /^(?:\\[[\]()]|[^\\[(])*$/u.test(pattern) && canExpand(pattern);
}

/** `matchesGlob` has no escapes with a backslash. */
function withoutEscapes(pattern: string): string {
  return pattern.replace(/\\(.)/gu, "[$1]");
}

function fixedPrefix(pattern: string): string {
  return /^[^*?[{]*/u.exec(pattern)![0];
}

function locatedPattern(from: string, text: string): LocatedPattern {
  const relative = path.posix.normalize(text);
  const climbs = /^(?:\.\.\/)*/u.exec(relative)![0];
  const pattern = relative.slice(climbs.length);
  return { directory: path.resolve(from, climbs), pattern, prefix: fixedPrefix(pattern) };
}

/** `anywhere` is the directory of a pattern that starts with `**`. The result is `null` for an alias. */
function locatePattern(text: string, { source, project }: GlobDirectories, anywhere: string): LocatedPattern | null {
  const pattern = withoutEscapes(text);
  if (/^\.{1,2}\//u.test(pattern)) return locatedPattern(source, pattern);
  if (pattern.startsWith("/")) return locatedPattern(project, pattern.replace(/^\/+/u, ""));
  return pattern.startsWith("**") ? locatedPattern(anywhere, pattern) : null;
}

function commonDirectory(left: string, right: string): string {
  return isWithinRoot(left, right) ? left : commonDirectory(path.dirname(left), right);
}

/** The fixed directory of the pattern. Vite takes the parent when the name has a dot. */
function fixedDirectory({ directory, prefix }: LocatedPattern): string {
  const fixed = path.join(directory, prefix.slice(0, prefix.lastIndexOf("/") + 1), ".");
  return path.basename(fixed).includes(".") ? path.dirname(fixed) : fixed;
}

function baseOf(included: readonly LocatedPattern[], project: string): string {
  return included.length === 0 ? project : included.map(fixedDirectory).reduce(commonDirectory);
}

function locatePatterns(patterns: readonly string[], directories: GlobDirectories, anywhere: string): LocatedPattern[] | null {
  const located = patterns.map((pattern) => locatePattern(pattern, directories, anywhere));
  return located.every((item) => item !== null) ? located : null;
}

/** The places that the patterns name, or the reason why they are unknown. */
export function locateGlob(patterns: readonly string[], directories: GlobDirectories): LocatedGlob | string {
  if (!patterns.every(isReadablePattern)) return "glob_pattern_unsupported";
  const exclusions = patterns.filter((pattern) => pattern.startsWith("!"));
  const included = locatePatterns(patterns.filter((pattern) => !exclusions.includes(pattern)), directories, directories.project);
  if (included === null) return "glob_alias_unsupported";
  const base = baseOf(included, directories.project);
  const excluded = locatePatterns(exclusions.map((pattern) => pattern.replace(/^!(.*?)\/?$/u, "$1")), directories, base);
  return excluded === null ? "glob_alias_unsupported" : { included, excluded, base };
}

/** `matchesGlob` ignores case on macOS and Windows, and Vite does not. So capital letters become characters without case. */
function withoutCase(text: string): string {
  return text.replace(/[A-Z]/gu, (letter) => String.fromCodePoint(0xe000 + letter.codePointAt(0)!));
}

export function matchesGlobWithCase(relative: string, pattern: string): boolean {
  return path.posix.matchesGlob(withoutCase(relative), withoutCase(pattern));
}

function matchesPattern({ directory, pattern, prefix }: LocatedPattern, file: string): boolean {
  if (!file.startsWith(`${directory}${path.sep}`)) return false;
  const relative = normalizeRelative(path.relative(directory, file));
  return relative.startsWith(prefix) && matchesGlobWithCase(relative, pattern);
}

/** The path and the directories around it, up to the base. */
function pathsBelow(base: string, below: string): string[] {
  return below === base || !isWithinRoot(base, below) ? [] : [below, ...pathsBelow(base, path.dirname(below))];
}

/** An excluded directory excludes everything in it. */
function isGlobbed(file: string, { included, excluded, base }: LocatedGlob): boolean {
  return included.some((pattern) => matchesPattern(pattern, file))
    && !pathsBelow(base, file).some((below) => excluded.some((pattern) => matchesPattern(pattern, below)));
}

/** The matching files, or `null` when there are more than `MAX_GLOB_MATCHES`. */
export function globbedFiles(files: Iterable<string>, glob: LocatedGlob): string[] | null {
  const matched: string[] = [];
  for (const file of files) {
    if (isGlobbed(file, glob)) matched.push(file);
    if (matched.length > MAX_GLOB_MATCHES) return null;
  }
  return matched;
}
