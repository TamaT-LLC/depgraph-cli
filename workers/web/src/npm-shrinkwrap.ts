/** The first npm that reads `package-lock.json` only, also where there is an `npm-shrinkwrap.json`. */
const FIRST_MAJOR_WITHOUT_SHRINKWRAP = 12;

const COMPARATOR = /^(\^|~|=|>=|>|<=|<|)v?(\d+)((?:\.[^.\s]+)*)$/u;

/** The major of the first version that a bound takes in or leaves out: `>11` starts at 12, `<12.0.1` ends in 12. */
function boundMajor(operator: string, major: number, rest: string): number {
  const isPastMajor = operator === ">" ? !/\d/u.test(rest) : operator === "<" && !/^[.0xX*-]*$/u.test(rest);
  return isPastMajor ? major + 1 : major;
}

function upperBoundVerdict(operator: string, major: number): true | null {
  const firstExcluded = operator === "<" ? major : major + 1;
  return firstExcluded <= FIRST_MAJOR_WITHOUT_SHRINKWRAP ? true : null;
}

function lowerBoundVerdict(operator: string, major: number): boolean | null {
  if (major >= FIRST_MAJOR_WITHOUT_SHRINKWRAP) return false;
  return operator.startsWith(">") ? null : true;
}

/** What one comparator of a range proves, or null when both kinds of npm satisfy it. */
function comparatorVerdict(comparator: string): boolean | null {
  const match = COMPARATOR.exec(comparator);
  if (match === null) return null;
  const operator = match[1]!;
  const verdict = operator.startsWith("<") ? upperBoundVerdict : lowerBoundVerdict;
  return verdict(operator, boundMajor(operator, Number(match[2]), match[3]!));
}

function commonVerdict(verdicts: readonly (boolean | null)[]): boolean | null {
  const [first = null, ...others] = new Set(verdicts);
  return others.length === 0 ? first : null;
}

function rangeVerdict(range: string): boolean | null {
  return commonVerdict(range.split("||").map((alternative) => {
    const comparators = alternative.trim()
      .replace(/^(\S+)\s+-\s+(\S+)$/u, ">=$1 <=$2")
      .replaceAll(/([<>=~^])\s+/gu, "$1")
      .split(/\s+/u);
    return comparators.map(comparatorVerdict).find((verdict) => verdict !== null) ?? null;
  }));
}

/**
 * Whether the npm of these declared versions or ranges reads
 * `npm-shrinkwrap.json`, or null when none tells or two contradict each other.
 */
export function npmReadsShrinkwrap(versions: readonly unknown[]): boolean | null {
  const verdicts = versions.map((version) => typeof version === "string" ? rangeVerdict(version) : null);
  return commonVerdict(verdicts.filter((verdict) => verdict !== null));
}
