import path from "node:path";
import { SyntaxKind } from "typescript/unstable/ast";
import { normalizeRelative } from "./fs";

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

const ANGLE_DEPTHS: ReadonlyMap<SyntaxKind, number> = new Map([[SyntaxKind.LessThanToken, 1], [SyntaxKind.GreaterThanToken, -1]]);

/** The index after `<Module>` when it starts at `index`, and otherwise the same index. */
function afterTypeArguments(tokens: readonly GlobToken[], index: number): number {
  let depth = 0;
  const closeOffset = tokens.slice(index).findIndex(({ kind }) => {
    depth += ANGLE_DEPTHS.get(kind) ?? 0;
    return depth === 0;
  });
  return closeOffset > 0 ? index + closeOffset + 1 : index;
}

/** Index of the `(` that opens the arguments of `import.meta.glob<Module>(...)` when the call starts at `index`. */
export function globCallOpenIndex(tokens: ReadonlyArray<GlobToken & { readonly text: string }>, index: number): number | null {
  if (!GLOB_CALLEE.every((text, offset) => tokens[index + offset]?.text === text)) return null;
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

const FILE_OPTIONS: ReadonlySet<string> = new Set(["base", "exhaustive"]);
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

/** `base` and `exhaustive` change the files, and a spread can hold any option. */
function changesFiles({ kind, value }: GlobToken): boolean {
  return kind === SyntaxKind.DotDotDotToken || FILE_OPTIONS.has(value);
}

function eagerValue(options: readonly GlobToken[], eagerIndex: number | undefined): boolean | null {
  return eagerIndex === undefined ? false : EAGER_VALUES.get(kindAt(options, eagerIndex + 2)) ?? null;
}

/** Whether the options load the files eagerly, or `null` when they cannot be read. */
function eagerOption(options: readonly GlobToken[]): boolean | null {
  if (!hasKindAt(options, 0, SyntaxKind.OpenBraceToken)) return null;
  const properties = propertyIndexes(options);
  if (properties.some((index) => changesFiles(options[index]!))) return null;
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

export interface LocatedPattern {
  readonly isNegated: boolean;
  readonly directory: string;
  /** Relative to the directory, which can have special characters in its name, as `[id]` does. */
  readonly pattern: string;
  /** Every match starts with this text. */
  readonly prefix: string;
}

interface GlobDirectories {
  readonly source: string;
  readonly repository: string;
  /** Vite's root, taken as the closest directory with an Astro config or a package. */
  readonly project: string;
}

/** Whether Vite and `matchesGlob` agree on it. They read `[…]` and `(…)` differently, unless escaped as in `\[id\]`. */
function isReadablePattern(pattern: string): boolean {
  return /^(?:\\[[\]()]|[^\\[(])*$/u.test(pattern);
}

/** `matchesGlob` has no escapes with a backslash. */
function withoutEscapes(pattern: string): string {
  return pattern.replace(/\\(.)/gu, "[$1]");
}

function fixedPrefix(pattern: string): string {
  return /^[^*?[\]{}()!+@|]*/u.exec(pattern)![0];
}

function locatedPattern(isNegated: boolean, from: string, text: string): LocatedPattern {
  const relative = path.posix.normalize(text);
  const climbs = /^(?:\.\.\/)*/u.exec(relative)![0];
  const pattern = relative.slice(climbs.length);
  return { isNegated, directory: path.resolve(from, climbs), pattern, prefix: fixedPrefix(pattern) };
}

function locateFromRoot(isNegated: boolean, pattern: string, { repository, project }: GlobDirectories): LocatedPattern {
  // An exclusion that starts with `**` applies everywhere, also outside the project.
  if (isNegated && pattern.startsWith("**")) return locatedPattern(isNegated, repository, pattern);
  return locatedPattern(isNegated, project, pattern.replace(/^\/+/u, ""));
}

function locatePattern(text: string, directories: GlobDirectories): LocatedPattern | null {
  const isNegated = text.startsWith("!");
  const pattern = withoutEscapes(text.replace(/^!/u, ""));
  if (/^\.{1,2}\//u.test(pattern)) return locatedPattern(isNegated, directories.source, pattern);
  return /^(?:\/|\*\*)/u.test(pattern) ? locateFromRoot(isNegated, pattern, directories) : null;
}

function matchesPattern({ directory, pattern, prefix }: LocatedPattern, file: string): boolean {
  if (!file.startsWith(`${directory}${path.sep}`)) return false;
  const relative = normalizeRelative(path.relative(directory, file));
  return relative.startsWith(prefix) && path.posix.matchesGlob(relative, pattern);
}

/** The places that the patterns name, or the reason why they are unknown. */
export function locatePatterns(patterns: readonly string[], directories: GlobDirectories): LocatedPattern[] | string {
  if (!patterns.every(isReadablePattern)) return "glob_pattern_unsupported";
  const located = patterns.map((pattern) => locatePattern(pattern, directories));
  return located.every((item) => item !== null) ? located : "glob_alias_unsupported";
}

function isGlobbed(file: string, patterns: readonly LocatedPattern[]): boolean {
  const matches = (isNegated: boolean): boolean => patterns.some((item) => item.isNegated === isNegated && matchesPattern(item, file));
  return matches(false) && !matches(true);
}

/** The matching files, or `null` when there are more than `MAX_GLOB_MATCHES`. */
export function globbedFiles(files: Iterable<string>, patterns: readonly LocatedPattern[]): string[] | null {
  const matched: string[] = [];
  for (const file of files) {
    if (isGlobbed(file, patterns)) matched.push(file);
    if (matched.length > MAX_GLOB_MATCHES) return null;
  }
  return matched;
}
