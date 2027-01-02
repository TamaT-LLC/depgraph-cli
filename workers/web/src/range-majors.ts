const VERSION = "v?(\\d+)((?:\\.(?:\\d+|x|\\*)){0,2})(?:-([0-9A-Za-z.-]+))?(?:\\+[0-9A-Za-z.-]+)?";
const COMPARATOR = new RegExp(`^([<>]=?|[~^=])?${VERSION}$`, "iu");

/** The major versions that a range takes, from the first to the last. */
type Majors = readonly [number, number];

const ANY_MAJOR: Majors = [0, Number.POSITIVE_INFINITY];

const isAtMajor = (rest: string): boolean => !/[1-9]/u.test(rest);

/** By operator, the majors that a comparator takes. `rest` is the version after its major. */
const COMPARED_MAJORS: Readonly<Record<string, (major: number, rest: string, prereleaseMajors: ReadonlySet<number>) => Majors>> = {
  ">=": (major) => [major, ANY_MAJOR[1]],
  // `>1` and `>1.x` start at v2, and `>1.0.0` in v1.
  ">": (major, rest) => [/\d/u.test(rest) ? major : major + 1, ANY_MAJOR[1]],
  "<=": (major) => [0, major],
  // `<2.0.0` ends in v1, and `<2.1.0` in v2. `>=2.0.0-beta.1 <2.0.0` takes the later prereleases of v2.
  "<": (major, rest, prereleaseMajors) => [0, isAtMajor(rest) && !prereleaseMajors.has(major) ? major - 1 : major],
};
const sameMajor = (major: number): Majors => [major, major];

/** The majors whose first version has prereleases in the range. `<2.0.0-rc.1` alone is meant to end in v1. */
function majorsWithPrereleases(bounds: readonly RegExpExecArray[]): Set<number> {
  const stated = bounds.filter(([, operator, , rest, prerelease]) => operator !== "<" && prerelease !== undefined && isAtMajor(rest!));
  return new Set(stated.map(([, , major]) => Number(major)));
}

/** The majors of one alternative of a range. Text that states no version, such as `latest` or `catalog:`, takes any. */
export function rangeMajors(range: string): Majors {
  const comparators = range.replace(/^(\S+)\s+-\s+(?=\S+$)/u, ">=$1 <=").replace(/([<>~^=])\s+/gu, "$1").split(/[\s,]+/u);
  const bounds = comparators.map((comparator) => COMPARATOR.exec(comparator));
  if (!bounds.every((bound) => bound !== null)) return ANY_MAJOR;
  const prereleaseMajors = majorsWithPrereleases(bounds);
  const majors = bounds.map(([, operator, major, rest]) => (COMPARED_MAJORS[operator ?? "="] ?? sameMajor)(Number(major), rest!, prereleaseMajors));
  return [Math.max(...majors.map(([first]) => first)), Math.min(...majors.map(([, last]) => last))];
}
