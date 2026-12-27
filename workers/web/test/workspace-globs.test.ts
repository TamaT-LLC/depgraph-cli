import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { discoverWorkspace } from "../src/workspace";
import { workspaceGlobs } from "../src/workspace-globs";

interface Table {
  directories: string[];
  cases: { patterns: string[]; members: string[]; unsupported?: string[]; undecided?: string[] }[];
}

test("workspace patterns select the members of the shared table", async () => {
  const table: Table = JSON.parse(await readFile(new URL("../../../fixtures/web-workspace-globs-v1.json", import.meta.url), "utf8"));
  assert.ok(table.cases.length > 0);
  let undecidedCases = 0;
  let fullyDecidedCases = 0;
  for (const { patterns, members, unsupported = [], undecided } of table.cases) {
    const globs = workspaceGlobs(patterns);
    assert.deepEqual(table.directories.filter((directory) => globs.includes(directory)), members, JSON.stringify(patterns));
    assert.deepEqual(globs.unsupported, unsupported, JSON.stringify(patterns));
    if (undecided === undefined) continue;
    const possible = table.directories.filter((directory) => !globs.includes(directory) && globs.mayInclude(directory));
    assert.deepEqual(possible, undecided, JSON.stringify(patterns));
    if (undecided.length > 0) undecidedCases += 1;
    else fullyDecidedCases += 1;
  }
  assert.ok(undecidedCases > 0);
  assert.ok(fullyDecidedCases > 0);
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
  const twoGroups = `{a,b,c,d}{x,y}${"*".repeat(4_082)}`;
  for (const oversized of [`{${",".repeat(3_000)}}${"a".repeat(1_000)}`, twoGroups]) {
    const globs = workspaceGlobs(["**", oversized, "!{packages,apps}/**"]);
    assert.deepEqual(["libs/a", "apps/a"].map(globs.includes), [true, false]);
  }
  // Unless too many of them were expanded in part.
  assert.equal(workspaceGlobs([...Array.from({ length: 20 }, () => twoGroups), "{packages,apps}/a"]).includes("apps/a"), false);
});

test("a pattern of pnpm-workspace.yaml that is too long leaves the others", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-workspace-long-pattern-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "packages", "a"), { recursive: true });
  await writeFile(path.join(root, "package.json"), JSON.stringify({ name: "root" }));
  await writeFile(path.join(root, "packages", "a", "package.json"), JSON.stringify({ name: "a" }));
  const files = ["package.json", "packages/a/package.json", "pnpm-workspace.yaml"].map((file) => path.join(root, file));
  // The limit counts UTF-16, so 2,000 characters of three bytes fit.
  for (const [pattern, isTooLong] of [["a".repeat(4_097), true], ["\u3042".repeat(2_000), false]] as const) {
    for (const source of [`packages:\n  - packages/*\n  - '${pattern}'\n`, `packages: ["packages/*", "${pattern}"]\n`]) {
      await writeFile(files[2]!, source);
      const { issues, packages } = await discoverWorkspace(root, files);
      assert.equal(packages.find(({ name }) => name === "a")?.workspaceRoot, ".");
      assert.deepEqual(issues.map(({ code }) => code), isTooLong ? ["web.workspace_pattern_unsupported"] : []);
    }
  }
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
