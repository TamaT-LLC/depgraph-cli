import { rangeMajors } from "./range-majors";

/** The first npm that reads `package-lock.json` only, also where there is an `npm-shrinkwrap.json`. */
const FIRST_MAJOR_WITHOUT_SHRINKWRAP = 12;

function commonVerdict(verdicts: readonly (boolean | null)[]): boolean | null {
  const [first = null, ...others] = new Set(verdicts);
  return others.length === 0 ? first : null;
}

/** Whether every npm of the range reads `npm-shrinkwrap.json`, or null when only some do. */
function rangeVerdict(range: string): boolean | null {
  return commonVerdict(range.split("||").map((alternative) => {
    const [first, last] = rangeMajors(alternative.trim());
    if (last < FIRST_MAJOR_WITHOUT_SHRINKWRAP) return true;
    return first >= FIRST_MAJOR_WITHOUT_SHRINKWRAP ? false : null;
  }));
}

/**
 * Whether the declared npm reads `npm-shrinkwrap.json`. Each declaration is a
 * list of alternative versions or ranges. The result is null when no
 * declaration tells, or when two contradict each other.
 */
export function npmReadsShrinkwrap(declarations: readonly (readonly unknown[])[]): boolean | null {
  const verdicts = declarations.map((alternatives) => (
    commonVerdict(alternatives.map((version) => typeof version === "string" ? rangeVerdict(version) : null))
  ));
  return commonVerdict(verdicts.filter((verdict) => verdict !== null));
}
