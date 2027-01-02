import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { pnpmWorkspaceFlag } from "../src/pnpm-workspace";
import { selectPackageInstallCandidates } from "../src/workspace";
import { discoverRepository } from "./support/repository";

type Dependencies = Readonly<Record<string, readonly [specifier: string, version: string]>>;

/** A lockfile of pnpm with these importers. An instance has the name that its version gives, or that of the dependency. */
function pnpmLock(importers: Readonly<Record<string, Dependencies>>): string {
  const blocks = Object.entries(importers).map(([importer, dependencies]) => {
    const entries = Object.entries(dependencies).map(([name, [specifier, version]]) => (
      `      ${name}:\n        specifier: ${specifier}\n        version: ${version}\n`
    ));
    return entries.length === 0 ? `  ${importer}: {}\n` : `  ${importer}:\n    dependencies:\n${entries.join("")}`;
  });
  const instances = Object.values(importers).flatMap((dependencies) => Object.entries(dependencies))
    .filter(([, [, version]]) => !version.startsWith("link:"))
    .map(([name, [, version]]) => `  ${name}@${version}: {}\n`);
  return `lockfileVersion: '9.0'\n\nimporters:\n\n${blocks.join("\n")}\nsnapshots:\n\n${instances.join("\n")}`;
}

const APP = { name: "app", version: "1.0.0", dependencies: { ms: "^2.1.0", lib: "workspace:^", near: "1.0.0" } };
const SPLIT = {
  "package.json": JSON.stringify({ name: "root", private: true, packageManager: "pnpm@12.30.1" }),
  "pnpm-workspace.yaml": "packages:\n  - packages/*\nsharedWorkspaceLockfile: false\n",
  "pnpm-lock.yaml": pnpmLock({ ".": {} }),
  "packages/app/package.json": JSON.stringify(APP),
  "packages/app/pnpm-lock.yaml": pnpmLock({ ".": { ms: ["^2.1.0", "2.1.3"], lib: ["workspace:^", "link:../lib"], near: ["1.0.0", "1.0.0"] } }),
  "packages/lib/package.json": JSON.stringify({ name: "lib", version: "1.0.0", dependencies: { ms: "^2.0.0" } }),
  "packages/lib/pnpm-lock.yaml": pnpmLock({ ".": { ms: ["^2.0.0", "2.0.0"] } }),
};

async function select(context: TestContext, contents: Readonly<Record<string, string>>, owner: string, name: string) {
  const workspace = await discoverRepository(context, contents);
  assert.deepEqual(workspace.issues, []);
  const record = workspace.packages.find(({ relativePath }) => relativePath === owner)!;
  const { workspacePackages, externalInstances, precision } = selectPackageInstallCandidates(workspace, record, name);
  return [...workspacePackages, ...externalInstances].map(({ locator }) => `${locator} ${precision}`);
}

test("a package that the lockfile of the workspace leaves out has its own pnpm-lock.yaml", async (context) => {
  assert.deepEqual(await select(context, SPLIT, "packages/app", "ms"), ["pnpm:ms@2.1.3 exact"]);
  assert.deepEqual(await select(context, SPLIT, "packages/lib", "ms"), ["pnpm:ms@2.0.0 exact"]);
  assert.deepEqual(await select(context, SPLIT, "packages/app", "lib"), ["pnpm:workspace:lib@1.0.0#packages/lib exact"]);
  const stale = { ...SPLIT, "pnpm-workspace.yaml": "packages:\n  - packages/*\nsharedWorkspaceLockfile: true\n" };
  assert.deepEqual(await select(context, stale, "packages/app", "ms"), ["pnpm:ms@^2.1.0 heuristic"]);
  // Without the setting, which an `.npmrc` of pnpm 10 can hold.
  const unset = { ...SPLIT, "pnpm-workspace.yaml": "packages:\n  - packages/*\n" };
  assert.deepEqual(await select(context, unset, "packages/app", "ms"), ["pnpm:ms@2.1.3 exact"]);
});

test("sharedWorkspaceLockfile decides between two lockfiles that both lock a package", async (context) => {
  const shared = pnpmLock({ ".": {}, "packages/app": { ms: ["^2.1.0", "2.1.1"] }, "packages/lib": {} });
  const both = { ...SPLIT, "pnpm-lock.yaml": shared };
  assert.deepEqual(await select(context, both, "packages/app", "ms"), ["pnpm:ms@2.1.3 exact"]);
  for (const setting of ["", "sharedWorkspaceLockfile: true # default\n"]) {
    const contents = { ...both, "pnpm-workspace.yaml": `packages:\n  - packages/*\n${setting}` };
    assert.deepEqual(await select(context, contents, "packages/app", "ms"), ["pnpm:ms@2.1.1 exact"], setting);
    // The lockfile lists the package, without the dependency.
    assert.deepEqual(await select(context, contents, "packages/lib", "ms"), ["pnpm:ms@2.1.1 exact"], setting);
  }
});

test("a package finds what only the root of the workspace declares", async (context) => {
  const contents = {
    ...SPLIT,
    "pnpm-lock.yaml": pnpmLock({ ".": { vitest: ["^3.0.0", "3.2.0"], ms: ["1.0.0", "1.0.0"], react: ["19.0.0", "19.0.0"] } }),
    "packages/app/package.json": JSON.stringify({ ...APP, peerDependencies: { react: "^19.0.0" } }),
    "packages/app/pnpm-lock.yaml": pnpmLock({ ".": { ms: ["^2.1.0", "2.1.3"], vitest: ["3.0.0", "3.0.0"] } }),
  };
  assert.deepEqual(await select(context, contents, "packages/app", "react"), ["pnpm:react@19.0.0 exact"]);
  assert.deepEqual(await select(context, contents, "packages/app", "vitest"), ["pnpm:vitest@3.2.0 heuristic"]);
  assert.deepEqual(await select(context, contents, "packages/app", "ms"), ["pnpm:ms@2.1.3 exact"]);
});

test("a lockfile of the workspace that cannot be read keeps its packages", async (context) => {
  const contents = { ...SPLIT, "pnpm-lock.yaml": "<<<<<<< HEAD\n" };
  assert.equal((await discoverRepository(context, contents)).packageScopes.size, 2);
  const unset = await discoverRepository(context, { ...contents, "pnpm-workspace.yaml": "packages:\n  - packages/*\n" });
  assert.equal(unset.packageScopes.size, 0);
});

test("a setting of pnpm-workspace.yaml is read in each form that YAML gives it", () => {
  for (const source of [
    "flag: false", "\uFEFFflag: False # comment\r\n", "packages: []\n'flag' : FALSE", '{"packages": [], "flag": false}', '{\n  "flag":false\n}',
  ]) assert.equal(pnpmWorkspaceFlag(source, "flag"), false, source);
  assert.equal(pnpmWorkspaceFlag("flag: true", "flag"), true);
  for (const source of ["", "  flag: false", "# flag: false", "flag: falsey", "otherflag: false"]) {
    assert.equal(pnpmWorkspaceFlag(source, "flag"), null, source);
  }
});

test("a broken pnpm-lock.yaml of a package is reported, and the one of another manager is not read", async (context) => {
  const broken = await discoverRepository(context, { ...SPLIT, "packages/app/pnpm-lock.yaml": "<<<<<<< HEAD\n" });
  assert.deepEqual(broken.issues.map(({ code, path }) => [code, path]), [["web.lockfile_invalid", "packages/app/pnpm-lock.yaml"]]);
  const npm = await discoverRepository(context, {
    "package.json": JSON.stringify({ name: "root", workspaces: ["packages/*"], packageManager: "npm@11.0.0" }),
    "packages/app/package.json": JSON.stringify(APP),
    "packages/app/pnpm-lock.yaml": SPLIT["packages/app/pnpm-lock.yaml"],
  });
  assert.equal(npm.packageScopes.size, 0);
});
