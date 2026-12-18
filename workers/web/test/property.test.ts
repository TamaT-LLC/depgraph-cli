import assert from "node:assert/strict";
import { test } from "node:test";
import { Choices, check, parseChoices, Xoshiro128 } from "./support/property";

test("the generator matches the reference sequences", () => {
  // Computed with an independent splitmix64 + xoshiro128** implementation.
  for (const [seed, expected] of [
    [0n, [3737715805, 2584255861, 2876756834]],
    [42n, [1776835114, 4165204688, 17111135]],
  ] as const) {
    const random = new Xoshiro128(seed);
    assert.deepEqual([random.next(), random.next(), random.next()], expected, `seed ${seed}`);
  }
});

test("draws stay in range and replay exactly", () => {
  const random = Choices.random(7n);
  const bounds = Array.from({ length: 199 }, (_, index) => index + 1);
  const values = bounds.map((bound) => random.below(bound));
  assert.ok(values.every((value, index) => value >= 0 && value < bounds[index]!));
  const replayed = Choices.replay(random.drawn);
  assert.deepEqual(
    bounds.map((bound) => replayed.below(bound)),
    values,
  );
  // A replay past its end, or above a bound, gives the simplest value.
  const short = Choices.replay([9]);
  assert.deepEqual([short.below(3), short.below(3)], [2, 0]);
});

test("the simplest draws give the simplest values", () => {
  const zeros = Choices.replay([]);
  assert.equal(zeros.chance(99), false);
  assert.equal(zeros.pick(["first", "second"]), "first");
  assert.deepEqual(zeros.subset([1, 2, 3], 99), []);
  assert.deepEqual(zeros.shuffle([1, 2, 3, 4]), [1, 2, 3, 4]);
});

test("a failure shrinks to the smallest case and reports how to replay it", () => {
  // Fails when any of up to 20 values below 1,000 is at least 600.
  const property = (choices: Choices) => {
    const values = Array.from({ length: choices.below(20) }, () => choices.below(1_000));
    assert.ok(
      values.every((value) => value < 600),
      `too large: ${JSON.stringify(values)}`,
    );
  };
  assert.throws(
    () => check("too large", 200, property),
    (error: Error) => {
      // One value, exactly at the boundary.
      assert.match(error.message, /\nreplay: DEPGRAPH_PROPERTY_REPLAY=1,600\n/);
      assert.match(error.message, /\ncause: too large: \[600\]$/);
      assert.match(error.message, /\(seed \d+, case \d+\), shrunk in \d+ runs/);
      return true;
    },
  );
});

test("a passing property runs every case", () => {
  assert.equal(
    check("passes", 50, (choices) => {
      choices.below(10);
    }),
    50,
  );
});

test("choice lists round-trip through the report format", () => {
  assert.deepEqual(parseChoices([0, 7, 12].join(",")), [0, 7, 12]);
  assert.deepEqual(parseChoices(" 1, 2 ,"), [1, 2]);
  assert.equal(parseChoices("1,x"), undefined);
});
