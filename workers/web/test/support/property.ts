/**
 * Generated test cases without a property testing dependency.
 *
 * A property draws its input from {@link Choices}. Every draw is recorded, so
 * a failing case is a list of small integers that can be replayed exactly.
 * Shrinking edits that list, deleting spans and lowering values towards zero,
 * and keeps an edit when the property still fails. Generators do not need
 * their own shrinkers: drawing `0` must give the simplest value (`below`,
 * `chance`, `pick`, `subset` and `shuffle` follow that rule).
 *
 * Environment overrides, for one test at a time:
 *
 * - `DEPGRAPH_PROPERTY_CASES`: how many cases to run.
 * - `DEPGRAPH_PROPERTY_SEED`: the run seed; by default it is derived from the
 *   property name, so every run of a test sees the same cases.
 * - `DEPGRAPH_PROPERTY_REPLAY`: a comma-separated choice list from a failure
 *   report; runs only that case.
 *
 * The Rust side has the same helper in `depgraph-core`'s `property_testing`.
 */

const MAX_DRAWS = 100_000;
const MAX_SHRINK_RUNS = 2_000;
const MASK64 = (1n << 64n) - 1n;

/** splitmix64, used to expand a seed into generator state. */
function splitmix64(state: { value: bigint }): bigint {
  state.value = (state.value + 0x9e3779b97f4a7c15n) & MASK64;
  let mixed = state.value;
  mixed = ((mixed ^ (mixed >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
  mixed = ((mixed ^ (mixed >> 27n)) * 0x94d049bb133111ebn) & MASK64;
  return mixed ^ (mixed >> 31n);
}

const rotl = (value: number, shift: number) => ((value << shift) | (value >>> (32 - shift))) >>> 0;

/** xoshiro128**, seeded with two splitmix64 outputs. */
export class Xoshiro128 {
  readonly #state: Uint32Array;

  constructor(seed: bigint) {
    const state = { value: seed & MASK64 };
    const words = [splitmix64(state), splitmix64(state)];
    this.#state = Uint32Array.from(words.flatMap((word) => [Number(word & 0xffffffffn), Number(word >> 32n)]));
  }

  next(): number {
    const state = this.#state;
    const result = Math.imul(rotl(Math.imul(state[1]!, 5) >>> 0, 7), 9) >>> 0;
    const shifted = state[1]! << 9;
    state[2]! ^= state[0]!;
    state[3]! ^= state[1]!;
    state[1]! ^= state[2]!;
    state[0]! ^= state[3]!;
    state[2]! ^= shifted;
    state[3] = rotl(state[3]!, 11);
    return result;
  }

  /** Uniform in `0..bound` for `bound <= 2 ** 32`, by rejecting the biased tail. */
  below(bound: number): number {
    const threshold = 2 ** 32 - (2 ** 32 % bound);
    for (;;) {
      const value = this.next();
      if (value < threshold) return value % bound;
    }
  }
}

/** The source a property draws its input from. */
export class Choices {
  readonly drawn: number[] = [];
  readonly #random: Xoshiro128 | undefined;
  readonly #replay: readonly number[];

  private constructor(random: Xoshiro128 | undefined, replay: readonly number[]) {
    this.#random = random;
    this.#replay = replay;
  }

  static random(seed: bigint): Choices {
    return new Choices(new Xoshiro128(seed), []);
  }

  static replay(choices: readonly number[]): Choices {
    return new Choices(undefined, choices);
  }

  /** An integer in `0..bound`; `0` is the simplest. */
  below(bound: number): number {
    if (!Number.isInteger(bound) || bound <= 0 || bound > 2 ** 32) throw new RangeError(`bad bound ${bound}`);
    if (this.drawn.length >= MAX_DRAWS) throw new Error(`a case drew more than ${MAX_DRAWS} values`);
    const value =
      this.#random === undefined
        ? Math.min(this.#replay[this.drawn.length] ?? 0, bound - 1)
        : this.#random.below(bound);
    this.drawn.push(value);
    return value;
  }

  /** `true` with probability `percent`/100; the simplest is `false`. */
  chance(percent: number): boolean {
    return this.below(100) >= 100 - Math.min(percent, 100);
  }

  /** One of `values`; the simplest is the first. */
  pick<T>(values: readonly T[]): T {
    return values[this.below(values.length)]!;
  }

  /** The values each kept with probability `percent`/100; the simplest is none. */
  subset<T>(values: readonly T[], percent: number): T[] {
    return values.filter(() => this.chance(percent));
  }

  /** A permutation of `values`; the simplest is their order. */
  shuffle<T>(values: readonly T[]): T[] {
    const shuffled = [...values];
    for (let index = shuffled.length - 1; index > 0; index--) {
      const other = index - this.below(index + 1);
      [shuffled[index], shuffled[other]] = [shuffled[other]!, shuffled[index]!];
    }
    return shuffled;
  }
}

/**
 * Run `property` on generated cases; throw a replayable report on the
 * smallest failing case found. Returns the number of cases run.
 */
export function check(name: string, cases: number, property: (choices: Choices) => void): number {
  const outcome = (choices: Choices): string | undefined => {
    try {
      property(choices);
      return undefined;
    } catch (error) {
      return error instanceof Error ? error.message : String(error);
    }
  };
  const replay = envChoices("DEPGRAPH_PROPERTY_REPLAY");
  if (replay !== undefined) {
    const cause = outcome(Choices.replay(replay));
    if (cause !== undefined) throw new Error(report(name, "replay", replay, 0, cause));
    return 1;
  }
  const seed = envNumber("DEPGRAPH_PROPERTY_SEED") ?? nameSeed(name);
  const count = Number(envNumber("DEPGRAPH_PROPERTY_CASES") ?? cases);
  for (let index = 0; index < count; index++) {
    const choices = Choices.random(caseSeed(seed, index));
    if (outcome(choices) === undefined) continue;
    const { best, runs } = shrink(choices.drawn, (candidate) => {
      const replayed = Choices.replay(candidate);
      return outcome(replayed) === undefined ? undefined : replayed.drawn;
    });
    const cause = outcome(Choices.replay(best)) ?? "the shrunk case no longer fails";
    throw new Error(report(name, `seed ${seed}, case ${index}`, best, runs, cause));
  }
  return count;
}

/** The run seed when none is given: FNV-1a of the property name's UTF-8 bytes. */
function nameSeed(name: string): bigint {
  let hash = 0xcbf29ce484222325n;
  for (const byte of new TextEncoder().encode(name)) hash = ((hash ^ BigInt(byte)) * 0x100000001b3n) & MASK64;
  return hash;
}

function caseSeed(seed: bigint, index: number): bigint {
  return splitmix64({ value: (seed ^ (BigInt(index) * 0x9e3779b97f4a7c15n)) & MASK64 });
}

function envNumber(name: string): bigint | undefined {
  const value = process.env[name];
  if (value === undefined) return undefined;
  if (!/^\s*\d+\s*$/.test(value)) throw new Error(`${name} must be an unsigned integer, not ${JSON.stringify(value)}`);
  return BigInt(value.trim());
}

function envChoices(name: string): number[] | undefined {
  const value = process.env[name];
  if (value === undefined) return undefined;
  const choices = parseChoices(value);
  if (choices === undefined) throw new Error(`${name} must list integers, not ${JSON.stringify(value)}`);
  return choices;
}

export function parseChoices(value: string): number[] | undefined {
  const parts = value
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part !== "");
  return parts.every((part) => /^\d+$/.test(part)) ? parts.map(Number) : undefined;
}

function report(name: string, origin: string, choices: readonly number[], runs: number, cause: string): string {
  const shrunk = runs > 0 ? `, shrunk in ${runs} runs` : "";
  return `property ${JSON.stringify(name)} failed (${origin})${shrunk}\nreplay: DEPGRAPH_PROPERTY_REPLAY=${choices.join(",")}\ncause: ${cause}`;
}

/** Whether `left` is simpler: fewer draws, then smaller draws. */
function simpler(left: readonly number[], right: readonly number[]): boolean {
  if (left.length !== right.length) return left.length < right.length;
  const index = left.findIndex((value, position) => value !== right[position]);
  return index >= 0 && left[index]! < right[index]!;
}

/**
 * Shrink a failing choice list. `fails` replays a candidate and returns the
 * choices it drew when the property still fails.
 */
function shrink(
  start: readonly number[],
  fails: (candidate: number[]) => number[] | undefined,
): { best: number[]; runs: number } {
  let best = [...start];
  let runs = 0;
  const attempt = (candidate: number[]): boolean => {
    if (runs >= MAX_SHRINK_RUNS || !simpler(candidate, best)) return false;
    runs += 1;
    const drawn = fails(candidate);
    if (drawn === undefined || !simpler(drawn, best)) return false;
    best = drawn;
    return true;
  };
  for (;;) {
    const before = best.join(",");
    for (const size of [8, 4, 2, 1]) {
      let start = 0;
      while (start + size <= best.length) {
        const candidate = best.filter((_, index) => index < start || index >= start + size);
        // Deleting elements of a collection also needs its drawn length
        // lowered, which is usually the draw just before.
        const shorter = [...candidate];
        const lowered = start > 0 && shorter[start - 1]! > 0;
        if (lowered) shorter[start - 1]! -= 1;
        if (!attempt(candidate) && !(lowered && attempt(shorter))) start += 1;
      }
    }
    for (let index = 0; index < best.length; index++) {
      // Binary search for the smallest value that still fails. A replay can
      // draw fewer values, so `best` may get shorter.
      let low = 0;
      let high = best[index]!;
      while (low < high && index < best.length) {
        const middle = low + Math.floor((high - low) / 2);
        const candidate = [...best];
        candidate[index] = middle;
        if (attempt(candidate)) high = Math.min(best[index] ?? 0, middle);
        else low = middle + 1;
      }
    }
    if (best.join(",") === before || runs >= MAX_SHRINK_RUNS) return { best, runs };
  }
}
