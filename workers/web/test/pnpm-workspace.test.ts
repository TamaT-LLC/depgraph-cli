import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test, type TestContext } from "node:test";
import { pnpmPackagesSources, pnpmWorkspacePackages } from "../src/pnpm-workspace";
import { discoverRepository } from "./support/repository";

async function sharedTable<T>(name: string): Promise<(T & { source: string })[]> {
  const table = JSON.parse(await readFile(new URL(`../../../fixtures/${name}`, import.meta.url), "utf8"));
  assert.ok(table.length > 0);
  return table;
}

test("pnpm-workspace.yaml is read as the shared table says", async () => {
  const table = await sharedTable<{ packages: string[] | null }>("pnpm-workspace-packages-v1.json");
  for (const { source, packages } of table) assert.deepEqual(pnpmWorkspacePackages(source), packages, JSON.stringify(source));
});

test("include of pnpm-workspace.yaml is read as the shared table says", async () => {
  const table = await sharedTable<{ sources: string[] | null }>("pnpm-workspace-include-v1.json");
  for (const { source, sources } of table) assert.deepEqual(pnpmPackagesSources(source), sources, JSON.stringify(source));
});

const INCLUDING = {
  "package.json": JSON.stringify({ name: "root", private: true }),
  "pnpm-workspace.yaml": "include:\n  ./config/ws.yaml: [packages]\n",
  "config/ws.yaml": "packages:\n  - ../packages/*\n  - '!../packages/skipped'\n  - ./tools/*\n  - local\n",
  "packages/app/package.json": JSON.stringify({ name: "app" }),
  "packages/skipped/package.json": JSON.stringify({ name: "skipped" }),
  "config/tools/tool/package.json": JSON.stringify({ name: "tool" }),
  "config/local/package.json": JSON.stringify({ name: "local" }),
  "other/package.json": JSON.stringify({ name: "other" }),
};

async function members(context: TestContext, changes: Readonly<Record<string, string>>) {
  const workspace = await discoverRepository(context, { ...INCLUDING, ...changes });
  return {
    members: workspace.packages.filter(({ relativePath, workspaceRoot }) => workspaceRoot === "." && relativePath !== ".").map(({ name }) => name).sort(),
    unread: workspace.issues.map(({ code, path }) => `${code} ${path}`),
  };
}

test("packages in an included file are relative to that file", async (context) => {
  const expected = { members: ["app", "local", "tool"], unread: [] };
  assert.deepEqual(await members(context, {}), expected);
  assert.deepEqual(await members(context, { "pnpm-workspace.yaml": "include:\n  ./config/ws.yaml: '*'\n" }), expected);
  assert.deepEqual(
    await members(context, { "pnpm-workspace.yaml": "packages: [other]\ninclude:\n  ./config/ws.yaml: [catalog]\n  '@acme/policy': [trustPolicy]\n" }),
    { members: ["other"], unread: [] },
  );
});

test("a source of packages that is not read is reported", async (context) => {
  for (const source of ["./missing.yaml", "../outside.yaml", "./config/ws.json", "'@acme/policy'"]) {
    assert.deepEqual(
      await members(context, { "pnpm-workspace.yaml": `include:\n  ${source}: [packages]\n` }),
      { members: [], unread: ["web.pnpm_workspace_unsupported pnpm-workspace.yaml"] },
      source,
    );
  }
  const unread = { members: [], unread: ["web.pnpm_workspace_unsupported pnpm-workspace.yaml"] };
  assert.deepEqual(await members(context, { "config/ws.yaml": "packages: *list\n" }), unread);
  assert.deepEqual(await members(context, { "pnpm-workspace.yaml": "packages: [other]\ninclude:\n  ./config/ws.yaml: [packages]\n" }), unread);
});

test("the packages of the workspace do not depend on an include in a form that is not read", async (context) => {
  assert.deepEqual(
    await members(context, { "pnpm-workspace.yaml": "packages: [other]\ninclude: {./config/ws.yaml: [catalog]}\n" }),
    { members: ["other"], unread: [] },
  );
});

test("an included file can be outside the directory of the workspace", async (context) => {
  const workspace = await discoverRepository(context, {
    "web/package.json": JSON.stringify({ name: "web", private: true }),
    "web/pnpm-workspace.yaml": "include:\n  ../config/ws.yaml: [packages]\n",
    "config/ws.yaml": "packages:\n  - ../web/apps/*\n",
    "web/apps/a/package.json": JSON.stringify({ name: "a" }),
  });
  assert.deepEqual(workspace.issues, []);
  assert.equal(workspace.packages.find(({ name }) => name === "a")?.workspaceRoot, "web");
});

test("a pattern of an included file that is not applied is reported as in pnpm-workspace.yaml", async (context) => {
  for (const pattern of ["!!../packages/*", "!(a|b)", "../../packages/*"]) {
    assert.deepEqual(
      await members(context, { "config/ws.yaml": `packages:\n  - '${pattern}'\n` }),
      { members: [], unread: ["web.workspace_pattern_unsupported pnpm-workspace.yaml"] },
      pattern,
    );
  }
  assert.deepEqual(
    await members(context, { "pnpm-workspace.yaml": "include:\n  './!shared/ws.yaml': '*'\n", "!shared/ws.yaml": "packages:\n  - ./tools/*\n" }),
    { members: [], unread: ["web.workspace_pattern_unsupported pnpm-workspace.yaml"] },
  );
});
