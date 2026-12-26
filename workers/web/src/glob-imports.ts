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

/** The index after `<Module>` when it starts at `index`, and otherwise the same index. */
function afterTypeArguments(tokens: readonly GlobToken[], index: number): number {
  if (!hasKindAt(tokens, index, SyntaxKind.LessThanToken)) return index;
  return tokens.findIndex((_, at) => (
    at > index && hasKindAt(tokens, at - 1, SyntaxKind.GreaterThanToken) && hasKindAt(tokens, at, SyntaxKind.OpenParenToken)
  ));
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

const EAGER_VALUES: ReadonlyMap<SyntaxKind | undefined, boolean> = new Map([
  [SyntaxKind.TrueKeyword, true],
  [SyntaxKind.FalseKeyword, false],
]);

/** `base` changes the files, and a spread can hold any option. */
function isReadableObject(options: readonly GlobToken[]): boolean {
  return hasKindAt(options, 0, SyntaxKind.OpenBraceToken)
    && !options.some(({ kind, value }) => kind === SyntaxKind.DotDotDotToken || value === "base");
}

/** Whether the options load the files eagerly, or `null` when they cannot be read. */
function eagerOption(options: readonly GlobToken[]): boolean | null {
  if (!isReadableObject(options)) return null;
  const index = options.findIndex(({ value }) => value === "eager");
  return index < 0 ? false : EAGER_VALUES.get(kindAt(options, index + 2)) ?? null;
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
  readonly projectRoot: string;
}

function locatedPattern(isNegated: boolean, from: string, relative: string): LocatedPattern {
  const climbs = /^(?:\.\.\/)*/u.exec(relative)![0];
  const pattern = relative.slice(climbs.length);
  return { isNegated, directory: path.resolve(from, climbs), pattern, prefix: /^[^*?[\]{}()!+@\\|]*/u.exec(pattern)![0] };
}

function locatePattern(text: string, { source, projectRoot }: GlobDirectories): LocatedPattern | null {
  const isNegated = text.startsWith("!");
  const pattern = isNegated ? text.slice(1) : text;
  if (/^\.{1,2}\//u.test(pattern)) return locatedPattern(isNegated, source, path.posix.normalize(pattern));
  if (/^(?:\/|\*\*)/u.test(pattern)) return locatedPattern(isNegated, projectRoot, pattern.replace(/^\/+/u, ""));
  return null;
}

function matchesPattern({ directory, pattern, prefix }: LocatedPattern, file: string): boolean {
  if (!file.startsWith(`${directory}${path.sep}`)) return false;
  const relative = normalizeRelative(path.relative(directory, file));
  return relative.startsWith(prefix) && path.posix.matchesGlob(relative, pattern);
}

/** The places that the patterns name, or `null` when a pattern starts with an alias. */
export function locatePatterns(patterns: readonly string[], directories: GlobDirectories): LocatedPattern[] | null {
  const located = patterns.map((pattern) => locatePattern(pattern, directories));
  return located.every((item) => item !== null) ? located : null;
}

/** The matching files, or `null` when there are more than `MAX_GLOB_MATCHES`. */
export function globbedFiles(files: Iterable<string>, patterns: readonly LocatedPattern[]): string[] | null {
  const matches = (file: string, isNegated: boolean): boolean => (
    patterns.some((item) => item.isNegated === isNegated && matchesPattern(item, file))
  );
  const matched: string[] = [];
  for (const file of files) {
    if (!matches(file, false) || matches(file, true)) continue;
    if (matched.length === MAX_GLOB_MATCHES) return null;
    matched.push(file);
  }
  return matched;
}
