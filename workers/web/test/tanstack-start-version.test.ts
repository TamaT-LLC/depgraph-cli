import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { scan } from "../src/scanner";
import { walkFiles } from "../src/fs";
import { startVersion } from "../src/tanstack-start-version";
import type { DependencySection, PackageRecord } from "../src/workspace";

const UNSUPPORTED = "web.tanstack_start_version_unsupported";
const UNRESOLVED = "web.tanstack_start_version_unresolved";

function pnpmLock(specifier: string, version: string): string {
  return `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      '@tanstack/react-start':
        specifier: '${specifier}'
        version: ${version}

packages:

  '@tanstack/react-start@${version}':
    resolution: {integrity: sha512-a}

snapshots:

  '@tanstack/react-start@${version}': {}
`;
}

/** The number of server functions, and the codes of the reports on the version. */
async function scanVersion(context: TestContext, range: string, files: Record<string, string> = {}): Promise<[number, string[]]> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-tanstack-start-version-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const appFiles = {
    "package.json": JSON.stringify({ name: "app", private: true, type: "module", dependencies: { "@tanstack/react-router": "1.172.1", "@tanstack/react-start": range } }),
    "src/routes/__root.tsx": 'import { createRootRoute } from "@tanstack/react-router"; export const Route = createRootRoute();',
    "src/posts.ts": 'import { createServerFn } from "@tanstack/react-start"; export const getPosts = createServerFn().handler(async () => ["a"]);',
    ...files,
  };
  for (const [relative, source] of Object.entries(appFiles)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  const model = await scan(root, await walkFiles(root));
  const reports = model.diagnostics.filter(({ code }) => code.startsWith("web.tanstack_start_version"));
  assert.ok(reports.every(({ path: file, evidence }) => file === "package.json" && evidence?.[0]?.path === "src/routes/__root.tsx"));
  return [model.nodes.filter(({ kind }) => kind === "server_function").length, reports.map(({ code }) => code)];
}

test("a version that the manifest does not state comes from the lockfile", async (context) => {
  for (const range of ["latest", "*", "catalog:"]) {
    assert.deepEqual(await scanVersion(context, range, { "pnpm-lock.yaml": pnpmLock(range, "1.170.3") }), [1, []], range);
    assert.deepEqual(await scanVersion(context, range, { "pnpm-lock.yaml": pnpmLock(range, "2.0.0") }), [0, [UNSUPPORTED]], range);
  }
});

test("without a lockfile, an open version is read as v1 with a report", async (context) => {
  for (const range of ["latest", "*", "catalog:"]) assert.deepEqual(await scanVersion(context, range), [1, [UNRESOLVED]], range);
  assert.deepEqual(await scanVersion(context, "^1.169.0"), [1, []]);
  assert.deepEqual(await scanVersion(context, "^2.0.0"), [0, [UNSUPPORTED]]);
});

test("a workspace package tells its version, if it has one", async (context) => {
  const vendored = (version: object): Record<string, string> => ({
    "pnpm-workspace.yaml": "packages:\n  - packages/*\n",
    "packages/start/package.json": JSON.stringify({ name: "@tanstack/react-start", private: true, ...version }),
  });
  assert.deepEqual(await scanVersion(context, "workspace:*", vendored({ version: "1.170.3" })), [1, []]);
  assert.deepEqual(await scanVersion(context, "workspace:*", vendored({})), [1, [UNRESOLVED]]);
});

test("the range for development selects the version, not the open peer range beside it", async (context) => {
  const manifest = { name: "app", private: true, type: "module", dependencies: { "@tanstack/react-router": "1.172.1" }, peerDependencies: { "@tanstack/react-start": "*" } };
  const files = (developed: string): Record<string, string> => ({
    "pnpm-workspace.yaml": "packages:\n  - packages/*\n",
    "package.json": JSON.stringify({ ...manifest, devDependencies: { "@tanstack/react-start": developed } }),
    "packages/start/package.json": JSON.stringify({ name: "@tanstack/react-start", private: true, version: "2.0.0" }),
    // Another package of the workspace uses the published version.
    "pnpm-lock.yaml": pnpmLock("^1.170.0", "1.170.3").replace("  .:\n", "  packages/other:\n"),
    "packages/other/package.json": JSON.stringify({ name: "other", private: true, dependencies: { "@tanstack/react-start": "^1.170.0" } }),
  });
  assert.deepEqual(await scanVersion(context, "", files("workspace:*")), [0, [UNSUPPORTED]]);
  assert.deepEqual(await scanVersion(context, "", files("^1.0.0 || ^3.0.0")), [1, []]);
});

test("only the lockfile tells the version of an archive", async (context) => {
  const archive = { "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/@tanstack/react-start": { version: "2.0.0", resolved: "file:start.tgz" } } }) };
  const manifest = {
    name: "app", private: true, type: "module", dependencies: { "@tanstack/react-router": "1.172.1" },
    peerDependencies: { "@tanstack/react-start": "*" }, devDependencies: { "@tanstack/react-start": "file:./start.tgz" },
  };
  assert.deepEqual(await scanVersion(context, "", { "package.json": JSON.stringify(manifest), ...archive }), [0, [UNSUPPORTED]]);
  assert.deepEqual(await scanVersion(context, "file:./start.tgz", archive), [0, [UNSUPPORTED]]);
  assert.deepEqual(await scanVersion(context, "file:./start.tgz"), [1, [UNRESOLVED]]);
});

test("the range decides, and the locked versions where it is open", () => {
  const support = (range: string, versions: string[], installRange = range): string => {
    const dependencies = new Map([["@tanstack/start", { range, section: "dependencies" as DependencySection, installRange }]]);
    return startVersion({ dependencies } as PackageRecord, () => versions).support;
  };
  const cases: Array<[string, string[], string]> = [
    [">=1.0.0 <2", [], "supported"], ["1.x", [], "supported"], ["1.1.0 - 1.9.0", [], "supported"], ["^1.2 || ~1.5.1", [], "supported"], ["v1.0.0-beta.2", [], "supported"],
    ["^0.9.0", [], "unsupported"], ["^2", ["1.170.3", "2.0.0"], "unsupported"], ["^1", ["1.170.3", "2.0.0"], "supported"], ["^2.0.0 <2.5.0", [], "unsupported"],
    ["npm:@tanstack/react-start@^2.0.0", [], "unsupported"], ["npm:@tanstack/react-start@^1.0.0", [], "supported"], ["npm:^2.0.0", [], "unsupported"], ["workspace:@tanstack/react-start@^2.0.0", [], "unsupported"], ["workspace:~1.2.0", [], "supported"], ["1.170.3+build.2", [], "supported"], ["~ 1.2", [], "supported"], ["workspace:*", ["1.170.3"], "supported"],
    ["^1.0.0 || ^2.0.0", [], "assumed"], [">=2", [], "unsupported"], [">=1.0.0", [], "assumed"], [">=1.0.0", ["2.1.0"], "unsupported"], [">=1.0.0 <3.0.0", ["1.170.3"], "supported"], ["1.0.0 - 2.5.0", [], "assumed"], ["10.0.0", [], "unsupported"],
    ["<2.0.0", [], "assumed"], ["<2", ["0.9.1"], "unsupported"], [">=0.5.0 <1.0.0", [], "unsupported"], ["<1", [], "unsupported"], [">1", [], "unsupported"], [">1.x <3", [], "unsupported"], [">1.2.0 <2", [], "supported"], [">=0.5.0", ["1.170.3"], "supported"], ["<=1.5", [], "assumed"], [">=1.2 <2.1", [], "assumed"],
    [">=1.0.0-beta.1 <1.0.0", [], "supported"], [">=1.0.0-0 <1.0.0", [], "supported"], ["<1.0.0", [], "unsupported"], ["<1.0.0-rc.1", [], "unsupported"], [">=1.0.0-beta.1 <1.0.0-rc.1", [], "supported"], [">=0.9.0-beta.1 <1.0.0", [], "unsupported"], [">=1.0.0 <2.0.0-0", [], "supported"], [">=1.0.0-beta.1 <2.0.0", [], "supported"], [">=2.0.0-beta.1 <2.0.0", [], "unsupported"], [">=1.0.0 <2.0.0-rc.1", [], "supported"],
    ["", [], "assumed"], ["^1.0.0 || *", [], "assumed"], ["beta", [], "assumed"], ["https://example.com/start.tgz", ["https://example.com/start.tgz"], "assumed"],
    ["^1.0.0 || ^2.0.0", ["1.170.3"], "supported"], ["^1.0.0 || ^2.0.0", ["2.1.0"], "unsupported"], ["latest", ["1.170.3", "2.1.0"], "assumed"],
  ];
  for (const [range, versions, expected] of cases) assert.equal(support(range, versions), expected, `${range} ${versions.join()}`);
  // An open peer range beside the version for development.
  assert.equal(support("^1.0.0 || ^2.0.0", [], "^2.0.0"), "unsupported");
  assert.equal(support("*", [], "^1.170.0"), "supported");
});
