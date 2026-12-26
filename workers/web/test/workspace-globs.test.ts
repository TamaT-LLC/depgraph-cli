import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { discoverWorkspace } from "../src/workspace";
import { workspaceGlobs } from "../src/workspace-globs";

interface Table {
  directories: string[];
  cases: { patterns: string[]; members: string[]; unsupported?: string[] }[];
}

test("workspace patterns select the members of the shared table", async () => {
  const table: Table = JSON.parse(await readFile(new URL("../../../fixtures/web-workspace-globs-v1.json", import.meta.url), "utf8"));
  assert.ok(table.cases.length > 0);
  for (const { patterns, members, unsupported = [] } of table.cases) {
    const globs = workspaceGlobs(patterns);
    assert.deepEqual(table.directories.filter((directory) => globs.includes(directory)), members, JSON.stringify(patterns));
    assert.deepEqual(globs.unsupported, unsupported, JSON.stringify(patterns));
  }
});

test("hostile workspace patterns are bounded", () => {
  const name = "a".repeat(255);
  for (const [pattern, isUnsupported] of [
    [`${"{a,b}".repeat(11)}*`, true],
    ["{".repeat(33), true],
    ["[".repeat(33), true],
    [`{${".".repeat(4_000)}`, false],
    [`${"{".repeat(24)}${"{a,b}".repeat(5)}`, false],
    [`{${",".repeat(3_000)}}${"a".repeat(1_000)}`, true],
    [`${"*a".repeat(1_000)}b`, false],
    ["a".repeat(4_097), true],
  ] as const) {
    const globs = workspaceGlobs([pattern]);
    assert.equal(globs.includes(name), false);
    assert.equal(globs.unsupported.length, isUnsupported ? 1 : 0);
  }
  // The patterns of one workspace share the limit.
  const many = Array.from({ length: 100 }, (_, index) => `${"{a,b}".repeat(8)}${index}`);
  assert.ok(workspaceGlobs(many).unsupported.length > 0);
  // A pattern that does not fit leaves the limit to the others.
  const oversized = `{${",".repeat(3_000)}}${"a".repeat(1_000)}`;
  assert.equal(workspaceGlobs([oversized, "{packages,apps}/a"]).includes("apps/a"), true);
});

test("an ignored workspace pattern is reported with the file that declares it", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-workspace-pattern-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const sources: Record<string, string> = {
    "package.json": JSON.stringify({ name: "root", workspaces: ["packages/*", "!packages/@(a|b)"] }),
    "packages/a/package.json": JSON.stringify({ name: "a" }),
    "nested/package.json": JSON.stringify({ name: "nested" }),
    "examples/demo/package.json": JSON.stringify({ name: "demo" }),
    "nested/libs/1/package.json": JSON.stringify({ name: "one" }),
    "nested/examples/demo/package.json": JSON.stringify({ name: "nested-demo" }),
    "nested/pnpm-workspace.yaml": "packages:\n  - 'libs/{1..2}'\n  - '!examples/**'\n",
  };
  for (const [relative, source] of Object.entries(sources)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  const { issues, packages, possibleMemberPaths } = await discoverWorkspace(root, Object.keys(sources).map((file) => path.join(root, file)));
  assert.deepEqual(issues.map(({ code, path: file }) => [code, file]), [
    ["web.workspace_pattern_unsupported", "nested/pnpm-workspace.yaml"],
    ["web.workspace_pattern_unsupported", "package.json"],
  ]);
  assert.match(issues[1]!.reason, /!packages\/@\(a\|b\)/u);
  // The root's ignored pattern can only remove members.
  assert.deepEqual([...possibleMemberPaths], ["nested/libs/1"]);
  assert.equal(packages.find(({ name }) => name === "a")?.workspaceRoot, ".");
});
