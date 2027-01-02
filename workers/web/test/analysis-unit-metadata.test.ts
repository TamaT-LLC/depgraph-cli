import assert from "node:assert/strict";
import { test } from "node:test";
import { parseAnalysisUnitRequest } from "../src/analysis-unit";
import { scan } from "../src/scanner";
import { writeRepository } from "./support/repository";

const MANIFEST = JSON.stringify({ name: "demo", version: "1.0.0", type: "module" });

async function scanUnit(
  { root, files }: { root: string; files: string[] },
  unit: { unitRoot: string; source: string; auxiliary: string[]; chunkIndex?: number },
): Promise<{ diagnostics: string[]; completeness: string[]; reasons: string[] }> {
  const model = await scan(root, files, [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2",
    unit_id: `web:${unit.unitRoot}`,
    adapter: "web",
    unit_root: unit.unitRoot,
    source_paths: [unit.source],
    context_paths: [unit.source],
    auxiliary_paths: unit.auxiliary,
    stage: "syntax",
    chunk_id: `chunk-${unit.chunkIndex ?? 0}`,
    chunk_index: unit.chunkIndex ?? 0,
    chunk_count: 2,
    context_fingerprint: "e".repeat(64),
  }));
  return {
    diagnostics: model.diagnostics
      .filter((diagnostic) => diagnostic.severity !== "info")
      .map((diagnostic) => `${diagnostic.code} ${diagnostic.path}: ${diagnostic.message}`),
    completeness: model.coverage.completeness,
    reasons: model.coverage.reasons,
  };
}

test("an unreadable TypeScript config chain is reported and leaves the unit incomplete", async (context) => {
  const scanConfigs = async (configs: Readonly<Record<string, string>>) => scanUnit(
    await writeRepository(context, { "package.json": MANIFEST, "src/main.ts": "export const x = 1;\n", ...configs }),
    {
      unitRoot: ".",
      source: "src/main.ts",
      auxiliary: ["package.json", ...Object.keys(configs).filter((name) => name.startsWith("tsconfig")).sort()],
    },
  );
  const cases: Array<[Record<string, string>, string]> = [
    [{ "tsconfig.json": '{"extends":"./.generated/tsconfig.json"}' }, "tsconfig.json: extended config is missing or a symlink: ./.generated/tsconfig.json"],
    [{ "tsconfig.json": '{"extends":"@tsconfig/node24/tsconfig.json"}' }, "tsconfig.json: package-based config extends was not loaded in safe mode: @tsconfig/node24/tsconfig.json"],
    [{ "tsconfig.json": '{"compilerOptions":{' }, "tsconfig.json: config is not valid static JSONC"],
    [{ "tsconfig.json": '{"extends":"./tsconfig.base.json"}', "tsconfig.base.json": "{" }, "tsconfig.base.json: config is not valid static JSONC"],
    [{ "tsconfig.json": '{"extends":"./base.json"}', "base.json": "{" }, "tsconfig.json: base.json: config is not valid static JSONC"],
    [
      { "tsconfig.json": '{"extends":"./base.json"}', "base.json": '{"extends":"./tsconfig.json"}' },
      "tsconfig.json: cyclic tsconfig/jsconfig extends chain",
    ],
  ];
  for (const [configs, expected] of cases) {
    const result = await scanConfigs(configs);
    assert.deepEqual(result.diagnostics, [`web.static_config_unresolved ${expected}`]);
    assert.deepEqual(result.completeness, []);
    assert.ok(result.reasons.includes("project_metadata_unresolved"));
  }

  for (const readable of [
    { "tsconfig.json": '{"extends":"./tsconfig.base.json"}', "tsconfig.base.json": "{}" },
    { "tsconfig.json": '{"extends":"./tsconfig.base"}', "tsconfig.base.json": "{}" },
    { "tsconfig.json": "// TypeScript reads this as {}\n" },
  ]) {
    assert.deepEqual(await scanConfigs(readable), { diagnostics: [], completeness: ["syntax-complete"], reasons: [] });
  }
});

test("a pnpm workspace file that is not read is reported and leaves the scan incomplete", async (context) => {
  const { root, files } = await writeRepository(context, {
    "package.json": MANIFEST,
    "pnpm-workspace.yaml": "packages:\n  - *shared\n",
    "packages/a/package.json": JSON.stringify({ name: "a" }),
    "packages/a/main.ts": "export const x = 1;\n",
  });
  const model = await scan(root, files);
  const reported = model.diagnostics.filter((diagnostic) => diagnostic.code === "web.pnpm_workspace_unsupported");
  assert.deepEqual(reported.map((diagnostic) => [diagnostic.severity, diagnostic.path]), [["error", "pnpm-workspace.yaml"]]);
  const standalone = model.diagnostics.find((diagnostic) => diagnostic.code === "web.package_manifest_standalone");
  assert.match(standalone?.message ?? "", /not selected by the workspace patterns that were read/u);
  assert.equal(model.coverage.completeness.includes("syntax-complete"), false);
});

test("a package whose own pnpm-lock.yaml is broken is incomplete", async (context) => {
  const project = await writeRepository(context, {
    "package.json": JSON.stringify({ name: "root", packageManager: "pnpm@12.0.0" }),
    "pnpm-workspace.yaml": "packages:\n  - packages/*\nsharedWorkspaceLockfile: false\n",
    "packages/a/package.json": MANIFEST,
    "packages/a/pnpm-lock.yaml": "<<<<<<< HEAD\n",
    "packages/a/main.ts": "export const x = 1;\n",
  });
  const result = await scanUnit(project, {
    unitRoot: "packages/a",
    source: "packages/a/main.ts",
    auxiliary: ["package.json", "packages/a/package.json", "packages/a/pnpm-lock.yaml", "pnpm-workspace.yaml"],
  });
  assert.ok(result.diagnostics.some((line) => line.startsWith("web.lockfile_invalid packages/a/pnpm-lock.yaml:")));
  assert.deepEqual(result.completeness, []);
  assert.ok(result.reasons.includes("project_metadata_unresolved"));
});

test("a package that an ignored workspace pattern may select is incomplete", async (context) => {
  const project = await writeRepository(context, {
    "pnpm-workspace.yaml": "packages:\n  - 'packages/@(a|b)'\n",
    "packages/a/package.json": MANIFEST,
    "packages/a/main.ts": "export const x = 1;\n",
  });
  const result = await scanUnit(project, {
    unitRoot: "packages/a",
    source: "packages/a/main.ts",
    auxiliary: ["packages/a/package.json", "pnpm-workspace.yaml"],
  });
  assert.ok(result.diagnostics.some((line) => line.startsWith("web.workspace_pattern_unsupported pnpm-workspace.yaml:")));
  assert.deepEqual(result.completeness, []);
  assert.ok(result.reasons.includes("project_metadata_unresolved"));
});

test("shared metadata problems are reported by their owner and keep every reader incomplete", async (context) => {
  const project = await writeRepository(context, {
    "package.json": JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }),
    "pnpm-lock.yaml": "garbage\n",
    "tsconfig.base.json": '{"extends":"@tsconfig/node24/tsconfig.json"}',
    ...Object.fromEntries(["a", "b"].flatMap((name) => [
      [`packages/${name}/package.json`, JSON.stringify({ name, version: "1.0.0" })],
      [`packages/${name}/tsconfig.json`, '{"extends":"../../tsconfig.base.json"}'],
      [`packages/${name}/src/index.ts`, "export const value = 1;\n"],
    ])),
  });
  const own = (name: string): string[] => [`packages/${name}/package.json`, `packages/${name}/tsconfig.json`];
  const owner = await scanUnit(project, {
    unitRoot: "packages/a", source: "packages/a/src/index.ts", auxiliary: [...own("a"), "pnpm-lock.yaml", "tsconfig.base.json"],
  });
  assert.deepEqual(owner.diagnostics.map((diagnostic) => diagnostic.split(":")[0]).sort(), [
    "web.lockfile_invalid pnpm-lock.yaml",
    "web.static_config_unresolved tsconfig.base.json",
  ]);
  assert.deepEqual(owner.completeness, []);

  const reader = { unitRoot: "packages/b", source: "packages/b/src/index.ts", auxiliary: own("b") };
  assert.deepEqual(await scanUnit(project, reader), {
    diagnostics: [], completeness: [], reasons: ["project_metadata_unresolved"],
  });
  assert.deepEqual(await scanUnit(project, { ...reader, auxiliary: [], chunkIndex: 1 }), {
    diagnostics: [], completeness: ["syntax-complete"], reasons: [],
  });
});
