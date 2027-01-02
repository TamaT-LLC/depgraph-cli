import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { discoverWorkspace } from "../src/workspace";

const PNPM_LOCK = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      ms:
        specifier: ^2.0.0
        version: 2.1.1

packages:

  ms@2.1.1:
    resolution: {integrity: sha512-a}

snapshots:

  ms@2.1.1: {}
`;
const NPM_LOCK = JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/ms": { version: "2.1.2" } } });
const BUN_LOCK = JSON.stringify({ lockfileVersion: 1, workspaces: { "": {} }, packages: { ms: ["ms@2.1.3", "", {}, "sha512-x"] } });

const pnpm = { "pnpm-lock.yaml": PNPM_LOCK };
const npm = { "package-lock.json": NPM_LOCK };
const bun = { "bun.lock": BUN_LOCK };

/** What the scan takes from a root with these manifest fields and lockfiles. */
async function detect(context: TestContext, fields: Record<string, unknown>, lockfiles: Record<string, string>, directory = ".") {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-package-manager-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const contents = {
    "package.json": JSON.stringify({ name: "app", dependencies: { ms: "^2.0.0" }, ...fields }),
    ...lockfiles,
  };
  await mkdir(path.join(root, directory), { recursive: true });
  const files = await Promise.all(Object.entries(contents).map(async ([name, content]) => {
    const file = path.join(root, directory, name);
    await writeFile(file, content);
    return file;
  }));
  const workspace = await discoverWorkspace(root, files);
  const scope = workspace.scopes.find((candidate) => candidate.root === directory)!;
  return {
    manager: scope.manager,
    versions: (scope.lockInstances.get("ms") ?? []).map((instance) => instance.version),
    issues: workspace.issues.map((issue) => [issue.code, issue.path]),
    reasons: workspace.issues.map((issue) => issue.reason),
  };
}

const engines = (...names: unknown[]) => ({
  devEngines: { packageManager: names.length === 1 ? { name: names[0] } : names.map((name) => ({ name })) },
});

test("devEngines.packageManager names the package manager when packageManager does not", async (context) => {
  for (const [name, version] of [["pnpm", "2.1.1"], ["npm", "2.1.2"], ["bun", "2.1.3"]]) {
    assert.deepEqual(
      await detect(context, engines(name), { ...pnpm, ...npm, ...bun }),
      { manager: name, versions: [version], issues: [], reasons: [] },
    );
  }
  assert.equal((await detect(context, engines("pnpm"), { ...pnpm, ...npm }, "apps/site")).manager, "pnpm");
});

test("alternatives in devEngines.packageManager count only when one of them has a lockfile", async (context) => {
  assert.equal((await detect(context, engines("yarn", "pnpm"), { ...pnpm, ...npm })).manager, "pnpm");
  assert.equal((await detect(context, engines("pnpm", "pnpm"), { ...pnpm, ...npm })).manager, "pnpm");
  const open = await detect(context, engines("npm", "pnpm"), { ...pnpm, ...npm });
  assert.equal(open.manager, "ambiguous");
  assert.deepEqual(open.issues, [
    ["web.package_manager_ambiguous", "package-lock.json"],
    ["web.package_manager_ambiguous", "pnpm-lock.yaml"],
  ]);
});

test("packageManager decides among the alternatives of devEngines", async (context) => {
  const fields = { packageManager: "npm@11.0.0", ...engines("pnpm", "npm") };
  assert.deepEqual((await detect(context, fields, { ...pnpm, ...npm })).versions, ["2.1.2"]);
});

test("fields that name different package managers are reported unless one lockfile decides", async (context) => {
  const fields = { packageManager: "npm@11.0.0", ...engines("pnpm") };
  const reason = "packageManager names npm, but devEngines.packageManager names pnpm; no lockfile was selected";
  const open = await detect(context, fields, { ...pnpm, ...npm });
  assert.deepEqual(open, {
    manager: "ambiguous",
    versions: [],
    issues: [["web.package_manager_ambiguous", "package-lock.json"], ["web.package_manager_ambiguous", "pnpm-lock.yaml"]],
    reasons: [reason, reason],
  });
  assert.deepEqual(
    await detect(context, fields, pnpm),
    { manager: "pnpm", versions: ["2.1.1"], issues: [], reasons: [] },
  );
  const unlocked = { manager: "npm", versions: [], issues: [], reasons: [] };
  assert.deepEqual(await detect(context, fields, {}), unlocked);
  assert.deepEqual(await detect(context, fields, bun), unlocked);
});

test("a devEngines.packageManager without a lockfile does not hide another lockfile", async (context) => {
  assert.equal((await detect(context, engines("pnpm"), {})).manager, "pnpm");
  assert.deepEqual((await detect(context, engines("pnpm"), npm)).versions, ["2.1.2"]);
  assert.equal((await detect(context, engines("pnpm"), { ...npm, ...bun })).issues.length, 2);
});

test("a devEngines.packageManager without a known name declares nothing", async (context) => {
  for (const devEngines of [null, "pnpm", {}, { packageManager: null }, { packageManager: [null, {}] }, { packageManager: { name: "other" } }]) {
    const result = await detect(context, { devEngines }, pnpm);
    assert.deepEqual(result, { manager: "pnpm", versions: ["2.1.1"], issues: [], reasons: [] }, JSON.stringify(devEngines));
    assert.equal((await detect(context, { packageManager: "npm@11.0.0", devEngines }, { ...pnpm, ...npm })).manager, "npm");
  }
});
