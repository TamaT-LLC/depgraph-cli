import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ALL_LOCKFILE_READS,
  LockfileReadRecorder,
  MAX_LOCKFILE_QUERIES,
  parseLockfileProjectionQueries,
} from "../src/lockfile-witness";

const GLOBAL = { manager: "pnpm", lockfile: "pnpm-lock.yaml", scopes: [], issues: [] };

function recorder(instances: Record<string, unknown>, global: unknown = GLOBAL) {
  const witness = new LockfileReadRecorder();
  witness.setGlobal(global);
  const map = witness.record("instances:.", new Map(Object.entries(instances)));
  return { witness, map };
}

test("reads are the sorted keys looked up, and a projection covers only those facts", () => {
  const before = recorder({ hono: ["4.0.0"], "left-pad": ["1.3.0"], zod: ["3.0.0"] });
  assert.deepEqual(before.map.get("zod"), ["3.0.0"]);
  assert.equal(before.map.has("hono"), true);
  assert.equal(before.map.has("missing"), false);
  const reads = before.witness.reads();
  assert.deepEqual(reads, ["instances:.\0hono", "instances:.\0missing", "instances:.\0zod"]);

  // An entry nobody read may change, appear or disappear.
  const unrelated = recorder({ hono: ["4.0.0"], zod: ["3.0.0"], "is-number": ["7.0.0"] });
  assert.equal(unrelated.witness.projection(reads), before.witness.projection(reads));

  // A fact that was read changes the digest, including one that appears.
  for (const changed of [
    { hono: ["4.1.0"], zod: ["3.0.0"] },
    { zod: ["3.0.0"] },
    { hono: ["4.0.0"], zod: ["3.0.0"], missing: ["1.0.0"] },
  ]) {
    assert.notEqual(recorder(changed).witness.projection(reads), before.witness.projection(reads));
  }

  // The lockfile selection and its issues are always part of the digest.
  const otherGlobal = recorder(
    { hono: ["4.0.0"], zod: ["3.0.0"] },
    { ...GLOBAL, issues: [["web.lockfile_parse_failed", "pnpm-lock.yaml", "bad"]] },
  );
  assert.notEqual(otherGlobal.witness.projection(reads), before.witness.projection(reads));

  // A label this workspace does not have is an absent fact, not a match.
  const absent = ["importers:packages/app\0hono"];
  assert.notEqual(before.witness.projection(absent), before.witness.projection([]));
});

test("enumerating a recorded map makes every fact part of the witness", () => {
  const enumerations: Array<(map: Map<string, unknown>) => unknown> = [
    (map) => map.size,
    (map) => [...map],
    (map) => [...map.keys()],
    (map) => [...map.values()],
    (map) => [...map.entries()],
    (map) => {
      map.forEach(() => {});
    },
  ];
  for (const enumerate of enumerations) {
    const { witness, map } = recorder({ hono: ["4.0.0"] });
    enumerate(map);
    assert.equal(witness.reads(), ALL_LOCKFILE_READS);
    const unrelated = recorder({ hono: ["4.0.0"], "is-number": ["7.0.0"] });
    assert.notEqual(
      unrelated.witness.projection(ALL_LOCKFILE_READS),
      witness.projection(ALL_LOCKFILE_READS),
    );
  }
});

test("recorded lockfile facts are read-only and labels are unique", () => {
  const { witness, map } = recorder({ hono: ["4.0.0"] });
  assert.throws(() => map.set("hono", []), /read-only/);
  assert.throws(() => map.delete("hono"), /read-only/);
  assert.throws(() => map.clear(), /read-only/);
  assert.throws(() => witness.record("instances:.", new Map()), /not unique/);
});

test("projection queries are validated before they can influence a scan", () => {
  assert.deepEqual(parseLockfileProjectionQueries([["instances:.\0hono"], "*", []]), [
    ["instances:.\0hono"],
    "*",
    [],
  ]);
  for (const invalid of [
    "*",
    [["no-separator"]],
    [[1]],
    ["**"],
    Array.from({ length: MAX_LOCKFILE_QUERIES + 1 }, () => []),
  ]) {
    assert.throws(() => parseLockfileProjectionQueries(invalid), /lockfile_projection_queries/);
  }
});
