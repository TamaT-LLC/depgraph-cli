/**
 * The patterns of `workspaces` and of pnpm-workspace.yaml. The analysis plan
 * applies the same rules in `workspace_globs.rs`, and both are tested with
 * `fixtures/web-workspace-globs-v1.json`.
 */

/** Each `{` and `[` may be read to the end of the pattern. */
const MAX_BRACKETS = 32;
const MAX_PATTERN_LENGTH = 4_096;
/** The characters that expanding the braces of one workspace may write. */
const MAX_EXPANDED_LENGTH = 16_384;
/** The same with the patterns that turn out not to fit, which leave `MAX_EXPANDED_LENGTH` to the others. */
const MAX_ATTEMPTED_LENGTH = 16 * MAX_EXPANDED_LENGTH;

interface ExpansionBudget {
  remaining: number;
  attempts: number;
}

/**
 * Package managers, or their versions, disagree on extglobs and other groups,
 * ranges such as `{1..3}`, `[!a]`, `[[:alpha:]]`, escapes, a second
 * `!`, and a leading slash.
 */
const AMBIGUOUS = /^[!/]|[\\(|]|\[[!:.=]/u;

/** Whether braces hold a range such as `1..3`. One expression for both checks would backtrack. */
function hasRange(pattern: string): boolean {
  return (pattern.match(/\{[^{},]*\}/gu) ?? []).some((group) => group.includes(".."));
}

/** One part of a pattern. A repeating step matches any run of the values that it accepts. */
interface Step<Value> {
  readonly repeats: boolean;
  readonly accepts: (value: Value) => boolean;
}

interface BraceGroup {
  readonly start: number;
  readonly end: number;
  readonly choices: readonly string[];
}

/** Where the commas and the `}` of `{` at `start` are. */
function braceBoundaries(pattern: string, start: number): number[] {
  const boundaries: number[] = [];
  let depth = 0;
  for (const { 0: mark, index } of pattern.slice(start).matchAll(/[{},]/gu)) {
    depth += { "{": 1, ",": 0, "}": -1 }[mark]!;
    if (`${mark}${depth}` === ",1") boundaries.push(start + index);
    if (depth === 0) return [...boundaries, start + index];
  }
  return [];
}

/** The group that `{` at `start` opens. Braces without a comma are plain text. */
function braceGroupAt(pattern: string, start: number): BraceGroup | null {
  const ends = braceBoundaries(pattern, start);
  if (ends.length < 2) return null;
  const choices = ends.map((end, index) => pattern.slice((ends[index - 1] ?? start) + 1, end));
  return { start, end: ends.at(-1)!, choices };
}

function firstBraceGroup(pattern: string): BraceGroup | null {
  for (let index = pattern.indexOf("{"); index >= 0; index = pattern.indexOf("{", index + 1)) {
    const group = braceGroupAt(pattern, index);
    if (group !== null) return group;
  }
  return null;
}

function chosenPatterns(pattern: string, { start, end, choices }: BraceGroup): string[] {
  return choices.map((choice) => `${pattern.slice(0, start)}${choice}${pattern.slice(end + 1)}`);
}

/** `null` when the pattern does not fit into the budget. */
function expandBraces(pattern: string, budget: ExpansionBudget): string[] | null {
  const pending = [pattern];
  const expanded: string[] = [];
  let { remaining } = budget;
  for (let current = pending.pop(); current !== undefined; current = pending.pop()) {
    const group = firstBraceGroup(current);
    if (group === null) expanded.push(current);
    else {
      const length = group.choices.length * current.length;
      if (length > Math.min(remaining, budget.attempts)) return null;
      remaining -= length;
      budget.attempts -= length;
      pending.push(...chosenPatterns(current, group));
    }
  }
  budget.remaining = remaining;
  return expanded;
}

/** The segments below the workspace root, or `null` for a path that leaves it. */
function patternSegments(pattern: string): string[] | null {
  const segments: string[] = [];
  for (const segment of pattern.split("/").filter((part) => part !== "" && part !== ".")) {
    if (segment !== "..") segments.push(segment);
    else if (segments.pop() === undefined) return null;
  }
  return segments;
}

/** Tests the members of a class, such as `ab`, `a-z`, or `^a`. */
function characterClass(members: string): (character: string) => boolean {
  const isNegated = members.startsWith("^");
  const ranges = [...members.slice(isNegated ? 1 : 0).matchAll(/(.)(?:-(.))?/gsu)]
    .map(([, first, last = first]) => [first!.codePointAt(0)!, last!.codePointAt(0)!] as const);
  return (character) => {
    const code = character.codePointAt(0)!;
    return ranges.some(([first, last]) => first <= code && code <= last) !== isNegated;
  };
}

/** A class in brackets, where `]` as the first member is plain text, or one character. */
const TOKEN = /\[(?:\^.|[^^])[^\]]*\]|./gsu;

function characterStep(token: string): Step<string> {
  if (token === "*" || token === "?") return { repeats: token === "*", accepts: () => true };
  if (token.length > 2) return { repeats: false, accepts: characterClass(token.slice(1, -1)) };
  return { repeats: false, accepts: (character) => character === token };
}

/** Whether the steps match all values. The table keeps this from backtracking. */
function matchesInOrder<Value>(steps: readonly Step<Value>[], values: readonly Value[]): boolean {
  let matched = [true, ...values.map(() => false)];
  for (const { repeats, accepts } of steps) {
    const next = [repeats && matched[0]!];
    const skipped = repeats ? matched : [];
    values.forEach((value, index) => {
      const reached = (repeats ? next : matched)[index]!;
      next.push(skipped[index + 1] || (reached && accepts(value)));
    });
    matched = next;
  }
  return matched[values.length]!;
}

function segmentMatcher(segment: string): (name: string) => boolean {
  const steps = (segment.match(TOKEN) ?? []).map(characterStep);
  // pnpm also selects a directory whose own name is `[a]`.
  return (name) => name === segment
    || ((!name.startsWith(".") || segment.startsWith(".")) && matchesInOrder(steps, [...name]));
}

function pathMatcher(segments: readonly string[]): (path: string) => boolean {
  const steps = segments.map((segment) => segment === "**"
    ? { repeats: true, accepts: (name: string) => !name.startsWith(".") }
    : { repeats: false, accepts: segmentMatcher(segment) });
  return (path) => matchesInOrder(steps, path.split("/"));
}

function isUnsupported(pattern: string): boolean {
  return pattern.length > MAX_PATTERN_LENGTH
    || pattern.split(/[[{]/u).length > MAX_BRACKETS + 1
    || AMBIGUOUS.test(pattern)
    || hasRange(pattern);
}

/** The paths of one pattern without its `!`, with `null` for each part that is not supported. */
function patternPaths(pattern: string, budget: ExpansionBudget): readonly (readonly string[] | null)[] {
  if (isUnsupported(pattern)) return [null];
  return expandBraces(pattern, budget)?.map(patternSegments) ?? [null];
}

export interface WorkspaceGlobs {
  /** Whether a directory, relative to the workspace root, is a member. */
  readonly includes: (path: string) => boolean;
  /** Whether an unsupported pattern may select a directory that is not a member. */
  readonly mayInclude: (path: string) => boolean;
  /** Patterns that were ignored, at least in part: too large, outside the workspace, or read differently by package managers. */
  readonly unsupported: readonly string[];
}

/**
 * Exclusions are absolute for ownership: a later positive pattern does not
 * re-admit a package that the workspace declaration excludes.
 */
export function workspaceGlobs(patterns: readonly string[]): WorkspaceGlobs {
  const budget = { remaining: MAX_EXPANDED_LENGTH, attempts: MAX_ATTEMPTED_LENGTH };
  const rules = patterns.map((pattern) => {
    // `!(a)` is an extglob, and `!!a` can include.
    const isExclusion = /^!(?![!(])/u.test(pattern);
    return { pattern, isExclusion, paths: patternPaths(isExclusion ? pattern.slice(1) : pattern, budget) };
  });
  const matchersOf = (exclusion: boolean) => rules
    .filter(({ isExclusion }) => isExclusion === exclusion)
    .flatMap(({ paths }) => paths.filter((segments) => segments !== null).map(pathMatcher));
  const [included, excluded] = [matchersOf(false), matchersOf(true)];
  const isExcluded = (path: string) => excluded.some((matches) => matches(path));
  const unsupported = rules.filter(({ paths }) => paths.includes(null));
  const hasUnsupportedInclusion = unsupported.some(({ isExclusion }) => !isExclusion);
  return {
    includes: (path) => included.some((matches) => matches(path)) && !isExcluded(path),
    mayInclude: (path) => hasUnsupportedInclusion && !isExcluded(path),
    unsupported: unsupported.map(({ pattern }) => pattern),
  };
}
