import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { projectFileMatcher, referencedConfigs, type ProjectConfig } from "../src/typescript-project-files";

interface ProjectFilesCase {
  name: string;
  configs: ProjectConfig[];
  contains: string[];
  omits: string[];
}

// The analysis planner in depgraph-core runs the same cases.
const cases = JSON.parse(await readFile(new URL("./fixtures/typescript-project-files.json", import.meta.url), "utf8")) as ProjectFilesCase[];

test("project files follow files, include and exclude", () => {
  assert.equal(cases.length, 11);
  for (const { name, configs, contains, omits } of cases) {
    const containsFile = projectFileMatcher(configs);
    assert.deepEqual([...contains, ...omits].filter(containsFile), contains, name);
  }
});

test("project file patterns stay bounded for repeated wildcards", { timeout: 2_000 }, () => {
  const containsFile = projectFileMatcher([{ directory: ".", config: { include: [`${"**/a*".repeat(200)}/${"*a".repeat(200)}b`] } }]);
  assert.equal(containsFile(`${"a/".repeat(500)}${"a".repeat(500)}`), false);
});

test("references name a config file or the tsconfig.json of a directory", () => {
  const config = { references: [{ path: "./tsconfig.app.json" }, { path: "../lib" }, { path: "../../outside" }, { path: 1 }, null] };
  assert.deepEqual(referencedConfigs({ directory: "app", config }), [
    { name: "./tsconfig.app.json", relativePath: "app/tsconfig.app.json" },
    { name: "../lib", relativePath: "lib/tsconfig.json" },
    { name: "../../outside", relativePath: null },
  ]);
  assert.deepEqual(referencedConfigs({ directory: "app", config: { references: "./lib" } }), []);
});
