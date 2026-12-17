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
import { discoverWorkspace, selectPackageInstallCandidates } from "../src/workspace";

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
