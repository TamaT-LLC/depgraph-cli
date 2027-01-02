import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import {
  inventoryFiles,
  inventoryFilesFromManifest,
  nodeModulesProbes,
  nodeModulesReads,
  readJson,
  readUtf8,
  resolveWithinRoot,
} from "../src/fs";

test("a run reports the node_modules paths it probed, absent candidates included", async (context) => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), "depgraph-web-probes-")));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "node_modules", "hono"), { recursive: true });
  await writeFile(path.join(root, "node_modules", "hono", "package.json"), "{}");
  await writeFile(path.join(root, "package.json"), "{}");
  assert.equal(await readJson(root, path.join(root, "packages", "p0", "node_modules", "hono", "package.json")), null);
  assert.deepEqual(await readJson(root, path.join(root, "node_modules", "hono", "package.json")), {});
  assert.deepEqual(await readJson(root, path.join(root, "package.json")), {});
  const probes = nodeModulesProbes(root);
  assert.notEqual(probes, null);
  assert.deepEqual(
    (probes as string[]).filter((probe) => probe.endsWith("hono/package.json")),
    ["node_modules/hono/package.json", "packages/p0/node_modules/hono/package.json"],
  );
  assert.ok(!(probes as string[]).includes("package.json"), "paths outside node_modules are keyed as sources");
});

test("a run reports paths it read through a node_modules link and the bytes it read", async (context) => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), "depgraph-web-linked-probes-")));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "vendor", "lib"), { recursive: true });
  await mkdir(path.join(root, "node_modules"), { recursive: true });
  await writeFile(path.join(root, "vendor", "lib", "package.json"), "{\"name\":\"lib\"}");
  await writeFile(path.join(root, "vendor", "other.ts"), "");
  await symlink("../vendor/lib", path.join(root, "node_modules", "lib"));
  const directory = await resolveWithinRoot(root, path.join(root, "node_modules", "lib"));
  assert.equal(directory, path.join(root, "vendor", "lib"));
  assert.deepEqual(await readJson(root, path.join(directory, "package.json")), { name: "lib" });
  assert.equal(await readUtf8(root, path.join(root, "vendor", "other.ts")), "");
  const probes = nodeModulesProbes(root);
  assert.notEqual(probes, null);
  const linked = (probes as string[]).filter((probe) => probe.includes("lib"));
  assert.deepEqual(linked, ["node_modules/lib", "vendor/lib/package.json"]);
  assert.ok(!(probes as string[]).includes("vendor/other.ts"), "only paths under a link target are reported");
  const reads = nodeModulesReads(root, linked);
  assert.equal(reads.read, "01");
  const sha = (value: string) => createHash("sha256").update(value).digest("hex");
  assert.equal(reads.digest, sha(`vendor/lib/package.json\0${sha("{\"name\":\"lib\"}")}\n`));
});

test("a file linked from node_modules reports the files beside it, and a file read with two contents matches nothing", async (context) => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), "depgraph-web-linked-file-")));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "vendor-file"), { recursive: true });
  await mkdir(path.join(root, "node_modules", "single"), { recursive: true });
  await writeFile(path.join(root, "vendor-file", "index.d.ts"), "export * from './inner';");
  await writeFile(path.join(root, "vendor-file", "inner.d.ts"), "first");
  await symlink("../../vendor-file/index.d.ts", path.join(root, "node_modules", "single", "index.d.ts"));
  assert.equal(await readUtf8(root, path.join(root, "node_modules", "single", "index.d.ts")), "export * from './inner';");
  const inner = path.join(root, "vendor-file", "inner.d.ts");
  assert.equal(await readUtf8(root, inner), "first");
  await writeFile(inner, "second");
  assert.equal(await readUtf8(root, inner), "second");
  const probes = nodeModulesProbes(root);
  assert.notEqual(probes, null);
  const linked = (probes as string[]).filter((probe) => probe.includes("single") || probe.startsWith("vendor-file/"));
  assert.deepEqual(linked, ["node_modules/single/index.d.ts", "vendor-file/inner.d.ts"]);
  const reads = nodeModulesReads(root, ["vendor-file/inner.d.ts"]);
  assert.equal(reads.read, "1");
  const sha = (value: string) => createHash("sha256").update(value).digest("hex");
  assert.equal(reads.digest, sha("vendor-file/inner.d.ts\0changed\n"));
});

test("direct reads reject symlinks whose real target is outside the canonical scan root", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-confinement-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  const root = path.join(parent, "repo");
  const outside = path.join(parent, "outside");
  await Promise.all([mkdir(root), mkdir(outside)]);
  await writeFile(path.join(root, "inside.json"), JSON.stringify({ scope: "inside" }));
  await writeFile(path.join(outside, "secret.json"), JSON.stringify({ scope: "outside-secret" }));
  try {
    await symlink(path.join(outside, "secret.json"), path.join(root, "linked.json"));
  } catch (error) {
    context.skip(`symlink unavailable: ${String(error)}`);
    return;
  }

  assert.deepEqual(await readJson(root, path.join(root, "inside.json")), { scope: "inside" });
  assert.equal(await resolveWithinRoot(root, path.join(root, "linked.json")), null);
  assert.equal(await readUtf8(root, path.join(root, "linked.json")), null);
  assert.equal(await readJson(root, path.join(root, "linked.json")), null);
});

test("core repository inventory confines Web source enumeration", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-inventory-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  const root = path.join(parent, "repo");
  await Promise.all([
    mkdir(path.join(root, "src"), { recursive: true }),
    mkdir(path.join(root, ".branches", "feature", ".next"), { recursive: true }),
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "inventory" })),
    writeFile(path.join(root, "src", "app.ts"), "export const app = true;\n"),
    writeFile(path.join(root, ".branches", "feature", ".next", "generated.ts"), "ignored\n"),
  ]);
  const inventoryFile = path.join(parent, "inventory.json");
  await writeFile(inventoryFile, JSON.stringify({
    contract_version: "depgraph-repository-file-inventory-v1",
    paths: ["package.json", "src/app.ts"],
  }));

  const inventory = await inventoryFilesFromManifest(root, inventoryFile);
  const canonicalRoot = await realpath(root);
  assert.deepEqual(
    inventory.files.map((file) => path.relative(canonicalRoot, file).replaceAll("\\", "/")),
    ["package.json", "src/app.ts"],
  );
  assert.deepEqual(inventory.issues, []);
});

test("a scan without a core inventory skips the files that Yarn generates", async (context) => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), "depgraph-web-yarn-")));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, ".yarn", "releases"), { recursive: true });
  await writeFile(path.join(root, ".yarn", "releases", "yarn-4.19.0.cjs"), "");
  await writeFile(path.join(root, ".pnp.loader.mjs"), "");
  await writeFile(path.join(root, "app.ts"), "");
  const inventory = await inventoryFiles(root);
  assert.deepEqual(inventory.files.map((file) => path.relative(root, file)), ["app.ts"]);
});

test("a core inventory that lists the Yarn loaders keeps them out of the scan", async (context) => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), "depgraph-web-yarn-")));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "packages", "app"), { recursive: true });
  const paths = [".pnp.cjs", ".pnp.loader.mjs", "app.ts", "packages/app/.pnp.loader.mjs"];
  for (const relative of paths) await writeFile(path.join(root, relative), "");
  const manifest = path.join(root, "inventory.json");
  await writeFile(manifest, JSON.stringify({ contract_version: "depgraph-repository-file-inventory-v1", paths }));
  const inventory = await inventoryFilesFromManifest(root, manifest);
  assert.deepEqual(inventory.files.map((file) => path.relative(root, file)), [".pnp.cjs", "app.ts"]);
});
