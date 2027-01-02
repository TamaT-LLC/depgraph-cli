/** The first npm that reads `package-lock.json` only, also where there is an `npm-shrinkwrap.json`. */
const FIRST_MAJOR_WITHOUT_SHRINKWRAP = 12;

const COMPARATOR = /^(\^|~|=|>=|>|<=|<|)v?(\d+)((?:\.[^.\s]+)*)$/u;

/** The verdict of an upper bound: `<12.0.0` leaves out npm 12, `<12.1.0` does not. */
function upperBoundVerdict(operator: string, major: number, rest: string): true | null {
  if (major < FIRST_MAJOR_WITHOUT_SHRINKWRAP) return true;
  const isFirstExcluded = operator === "<" && major === FIRST_MAJOR_WITHOUT_SHRINKWRAP && /^[.0]*$/u.test(rest);
  return isFirstExcluded ? true : null;
}

function lowerBoundVerdict(operator: string, major: number): boolean | null {
  if (major >= FIRST_MAJOR_WITHOUT_SHRINKWRAP) return false;
  return operator.startsWith(">") ? null : true;
}

/** What one comparator of a range proves, or null when both kinds of npm satisfy it. */
function comparatorVerdict(comparator: string): boolean | null {
  const match = COMPARATOR.exec(comparator);
  if (match === null) return null;
  const [operator, major, rest] = [match[1]!, match[2]!, match[3]!];
  return operator.startsWith("<")
    ? upperBoundVerdict(operator, Number(major), rest)
    : lowerBoundVerdict(operator, Number(major));
}

function commonVerdict(verdicts: readonly (boolean | null)[]): boolean | null {
  const [first = null, ...others] = new Set(verdicts);
  return others.length === 0 ? first : null;
}

function rangeVerdict(range: string): boolean | null {
  return commonVerdict(range.split("||").map((alternative) => {
    if (alternative.includes(" - ")) return null;
    const comparators = alternative.trim().replaceAll(/([<>=~^])\s+/gu, "$1").split(/\s+/u);
    return comparators.map(comparatorVerdict).find((verdict) => verdict !== null) ?? null;
  }));
}

/**
 * Whether the npm of these declared versions or ranges reads
 * `npm-shrinkwrap.json`, or null when they do not tell.
 */
export function npmReadsShrinkwrap(versions: readonly unknown[]): boolean | null {
  return commonVerdict(versions.map((version) => typeof version === "string" ? rangeVerdict(version) : null));
}
