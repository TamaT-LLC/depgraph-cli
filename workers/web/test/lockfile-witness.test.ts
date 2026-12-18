import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { walkFiles } from "../src/fs";
import {
  ALL_LOCKFILE_READS,
  LockfileReadRecorder,
  MAX_LOCKFILE_QUERIES,
  MAX_REPORTED_READ_BYTES,
  parseLockfileProjectionQueries,
} from "../src/lockfile-witness";
import {
  discoverWorkspace,
  selectPackageInstallCandidates,
  type LockInstance,
  type Workspace,
} from "../src/workspace";

const GLOBAL = { manager: "pnpm", lockfile: "pnpm-lock.yaml", scopes: [], issues: [] };

function recorder(instances: Record<string, object>, global: unknown = GLOBAL) {
  const witness = new LockfileReadRecorder(global);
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
  const enumerations: Array<(map: ReadonlyMap<string, unknown>) => unknown> = [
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

/** Deterministic generator (mulberry32), so a failing case reproduces from its seed. */
function generator(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296;
  };
}

test("for generated lockfiles, a projection changes exactly when a fact that was read changes", () => {
  const names = ["hono", "@scope/pkg", "zod", "é", "constructor", "__proto__", "a".repeat(200)];
  const facts: LockInstance[][] = [
    [],
    [{ version: "1.0.0", locator: "npm:a@1.0.0" }],
    [{ version: "2.0.0", locator: "npm:a@2.0.0" }],
    [{ version: "1.0.0", locator: "npm:a@1.0.0" }, { version: "2.0.0", locator: "npm:a@2.0.0" }],
  ];
  const witnessed = (entries: ReadonlyArray<[string, LockInstance[]]>, looked: readonly string[]) => {
    const witness = new LockfileReadRecorder(GLOBAL);
    const map = witness.record("instances:.", new Map(entries));
    for (const name of looked) map.get(name);
    return witness;
  };
  const checked = { unread: 0, read: 0, order: 0 };
  for (let seed = 1; seed <= 500; seed++) {
    const random = generator(seed);
    const pick = <T>(values: readonly T[]): T => values[Math.floor(random() * values.length)]!;
    const entries = names.filter(() => random() < 0.6).map((name): [string, LockInstance[]] => [name, pick(facts)]);
    const looked = names.filter(() => random() < 0.4);
    const reads = witnessed(entries, looked).reads();
    const digest = witnessed(entries, looked).projection(reads);
    const context = `seed ${seed}`;

    // Entries nobody read may change, appear or disappear, in any order.
    const unread = new Map(entries);
    for (const name of names.filter((name) => !looked.includes(name))) {
      if (random() < 0.5) unread.delete(name);
      else unread.set(name, pick(facts));
    }
    const shuffled = [...unread].sort(() => random() - 0.5);
    assert.equal(witnessed(shuffled, looked).projection(reads), digest, context);
    checked.unread += 1;

    // The order of the reads does not matter.
    const reordered = witnessed(entries, [...looked].reverse());
    assert.deepEqual(reordered.reads(), reads, context);
    assert.equal(reordered.projection(reads), digest, context);
    checked.order += 1;

    // A fact that was read changes the digest: its instances, or whether it exists.
    if (looked.length === 0) continue;
    const name = pick(looked);
    const current = new Map(entries).get(name);
    const others = [undefined, ...facts].filter((fact) => JSON.stringify(fact) !== JSON.stringify(current));
    const next = pick(others);
    const changed = new Map(entries);
    if (next === undefined) changed.delete(name);
    else changed.set(name, next);
    assert.notEqual(witnessed([...changed], looked).projection(reads), digest, `${context}: ${name}`);
    checked.read += 1;
  }
  // Every property was exercised, not skipped by the generator.
  assert.deepEqual(checked, { unread: 500, read: checked.read, order: 500 });
  assert.ok(checked.read > 300, `only ${checked.read} cases changed a fact that was read`);
});

test("a read list too large for the profile event is reported as every fact", () => {
  const { witness, map } = recorder({});
  const name = "x".repeat(1_000);
  let index = 0;
  while (JSON.stringify(witness.reads()).length <= MAX_REPORTED_READ_BYTES / 2) map.get(`${name}${index++}`);
  assert.ok(Array.isArray(witness.reads()));
  while (index < (2 * MAX_REPORTED_READ_BYTES) / name.length) map.get(`${name}${index++}`);
  assert.equal(witness.reads(), ALL_LOCKFILE_READS);
});

test("the read list limit counts UTF-8 bytes of the encoded property, not characters", () => {
  const { witness, map } = recorder({});
  // Each name is 1,000 characters but 3,000 bytes in UTF-8.
  const names = Array.from({ length: 128 }, (_, index) => `${"あ".repeat(1_000)}${index}`);
  for (const name of names) map.get(name);
  assert.ok(JSON.stringify(names).length * 2 < MAX_REPORTED_READ_BYTES, "far below the limit in characters");
  assert.equal(witness.reads(), ALL_LOCKFILE_READS);
});

test("a read ID longer than core accepts reports every fact", () => {
  const { witness, map } = recorder({});
  // 3,000 characters, 9,000 bytes in UTF-8.
  map.get("あ".repeat(3_000));
  assert.equal(witness.reads(), ALL_LOCKFILE_READS);
});

test("recorded lockfile facts are read-only and labels are unique", () => {
  const { witness, map } = recorder({ hono: ["4.0.0"] });
  // The type rejects every write, including one to a shared fact value: the
  // projection hashes the same values the analysis read.
  // @ts-expect-error A recorded map has no `set`.
  assert.throws(() => map.set("hono", []), /read-only/);
  // @ts-expect-error A recorded map has no `delete`.
  assert.throws(() => map.delete("hono"), /read-only/);
  // @ts-expect-error A recorded map has no `clear`.
  assert.throws(() => map.clear(), /read-only/);
  const versions = witness.record("instances:typed", new Map([["hono", ["4.0.0"]]]));
  // A compile-time check only: the closure never runs.
  // @ts-expect-error A recorded value is read-only.
  void (() => versions.get("hono")?.push("5.0.0"));
  const instances = witness.record(
    "instances:instances",
    new Map<string, LockInstance[]>([["hono", [{ version: "4.0.0", locator: "npm:hono@4.0.0" }]]]),
  );
  void (() => {
    // @ts-expect-error A recorded instance is read-only.
    instances.get("hono")![0]!.version = "5.0.0";
  });
  // Nor can a workspace swap a recorded map for one that records nothing.
  void ((workspace: Workspace) => {
    // @ts-expect-error The workspace keeps its recorded instances.
    workspace.lockInstances = new Map();
    // @ts-expect-error A scope keeps its recorded instances.
    workspace.scopes[0]!.lockInstances = new Map();
    // @ts-expect-error A recorded importer resolution is read-only.
    workspace.scopes[0]!.importerResolutions!.get("hono")!.version = "5.0.0";
    // @ts-expect-error A scope keeps its recorded importer resolutions.
    workspace.scopes[0]!.importerResolutions = new Map();
    // @ts-expect-error The workspace keeps its scopes.
    workspace.scopes[0] = workspace.scopes[1]!;
    // @ts-expect-error The workspace keeps its recorder.
    workspace.lockfileReads = new LockfileReadRecorder(null);
  });
  assert.throws(() => witness.record("instances:.", new Map()), /not unique/);
  // A recorded value is an object, so an absent fact cannot look like one:
  // a projection records both as `null`.
  // @ts-expect-error A recorded value cannot be null.
  void (() => witness.record("instances:nullable", new Map([["hono", null]])));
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

test("an importer without its own lock entry reads every same-name instance of its scope", async (context) => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), "depgraph-lockfile-witness-")));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const write = async (relative: string, text: string) => {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), text);
  };
  await write("package.json", JSON.stringify({ name: "root", private: true }));
  await write("pnpm-workspace.yaml", "packages:\n  - packages/*\n");
  for (const name of ["p0", "p1"]) {
    await write(`packages/${name}/package.json`, JSON.stringify({ name, version: "1.0.0", dependencies: { hono: "^4.0.0" } }));
  }
  // p0 has no importer entry, so its candidates come from the scope's instances.
  const lockfile = (p1: string, extra = "") => [
    "lockfileVersion: '9.0'", "", "importers:", "", "  .: {}", "",
    "  packages/p1:", "    dependencies:", "      hono:", `        specifier: ^4.0.0`, `        version: ${p1}`, "",
    "packages:", "", "  hono@4.6.0:", "    resolution: {integrity: sha512-aaaa}", "",
    ...(p1 === "4.6.0" ? [] : [`  hono@${p1}:`, "    resolution: {integrity: sha512-bbbb}", ""]),
    extra, "snapshots:", "", "  hono@4.6.0: {}", ...(p1 === "4.6.0" ? [] : [`  hono@${p1}: {}`]), "",
  ].join("\n");
  const projection = async (text: string, reads?: string[] | "*") => {
    await write("pnpm-lock.yaml", text);
    const workspace = await discoverWorkspace(root, await walkFiles(root));
    const owner = workspace.packages.find((record) => record.name === "p0")!;
    selectPackageInstallCandidates(workspace, owner, "hono");
    const read = reads ?? workspace.lockfileReads.reads();
    return { reads: read, digest: workspace.lockfileReads.projection(read) };
  };
  const before = await projection(lockfile("4.6.0"));
  assert.ok(Array.isArray(before.reads) && before.reads.some((read) => read.endsWith("\0hono")), JSON.stringify(before.reads));
  const unrelated = await projection(lockfile("4.6.0", "  is-number@7.0.0:\n    resolution: {integrity: sha512-cccc}\n"), before.reads);
  assert.equal(unrelated.digest, before.digest);
  // Another importer's new hono instance is a candidate of p0 as well.
  const sibling = await projection(lockfile("4.7.0"), before.reads);
  assert.notEqual(sibling.digest, before.digest);
});
