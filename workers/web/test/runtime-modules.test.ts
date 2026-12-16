import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { ModuleResolver, type RawDependency, type Resolution } from "../src/imports";
import { isDeclarationFilePath, isRuntimeProvidedModule } from "../src/runtime-modules";
import { discoverWorkspace } from "../src/workspace";

function dependency(specifier: string, typeOnly = false): RawDependency {
  return {
    kind: typeOnly ? "type_import" : "import",
    edgeKind: "imports",
    specifier,
    literal: true,
    typeOnly,
    evidence: {
      kind: "source",
      extractor: "test",
      extractor_version: "1",
      path: "src/index.ts",
      start_line: 1,
      start_column: 1,
      end_line: 1,
      end_column: 1,
    },
  };
}

async function fixture(context: TestContext, files: Record<string, string>): Promise<{
  root: string;
  resolve: (specifier: string, typeOnly?: boolean) => Promise<Resolution>;
}> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-runtime-module-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const all = { "package.json": JSON.stringify({ name: "worker", version: "1.0.0", private: true }), "src/index.ts": "export {};\n", ...files };
  const absolute = Object.keys(all).map((relative) => path.join(root, relative));
  for (const [relative, text] of Object.entries(all)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), text);
  }
  const workspace = await discoverWorkspace(root, absolute);
  const resolver = await ModuleResolver.create(workspace, absolute);
  const owner = workspace.packages.find((record) => record.name === "worker");
  assert.ok(owner, "the fixture package must be discovered");
  const source = path.join(root, "src/index.ts");
  return { root, resolve: async (specifier, typeOnly = false) => await resolver.resolve(dependency(specifier, typeOnly), source, owner) };
}

function relativeTargets(root: string, resolution: Resolution): string[] {
  return resolution.targets.map((target) => target.kind === "file"
    ? path.relative(root, target.absolutePath).replaceAll("\\", "/")
    : target.kind === "external_package" ? `external:${target.locator}@${target.version}` : target.kind);
}

test("only the exact cloudflare:workers specifier is a runtime-provided module", () => {
  assert.equal(isRuntimeProvidedModule("cloudflare:workers"), true);
  for (const specifier of ["cloudflare:worker", "cloudflare:workers/internal", "Cloudflare:workers", "workerd:workers", " cloudflare:workers"]) {
    assert.equal(isRuntimeProvidedModule(specifier), false, specifier);
  }
  assert.equal(isDeclarationFilePath("/repo/types/cloudflare-workers.d.ts"), true);
  assert.equal(isDeclarationFilePath("/repo/types/env.d.mts"), true);
  assert.equal(isDeclarationFilePath("/repo/src/shim.ts"), false);
});

test("value and type-only cloudflare:workers imports resolve to the runtime boundary", async (context) => {
  const { root, resolve } = await fixture(context, {});
  for (const typeOnly of [false, true]) {
    const resolution = await resolve("cloudflare:workers", typeOnly);
    assert.equal(resolution.status, "external", `typeOnly=${typeOnly}`);
    assert.equal(resolution.precision, "exact", `typeOnly=${typeOnly}`);
    assert.equal(resolution.reason, "runtime_provided_module", `typeOnly=${typeOnly}`);
    assert.deepEqual(relativeTargets(root, resolution), ["external:cloudflare:workers@runtime"]);
  }
});

test("misspelled and unknown schemes keep the ordinary unproven package behaviour", async (context) => {
  const { root, resolve } = await fixture(context, {});
  for (const specifier of ["cloudflare:worker", "workerd:workers", "cloudflare:workers/internal"]) {
    const resolution = await resolve(specifier);
    assert.equal(resolution.precision, "heuristic", specifier);
    assert.notEqual(resolution.reason, "runtime_provided_module", specifier);
    const targets = relativeTargets(root, resolution);
    assert.equal(targets.length, 1, specifier);
    assert.ok(targets[0]!.startsWith("external:npm:"), `${specifier}: ${targets[0]}`);
  }
});

test("a declaration-only path alias types the runtime module without becoming its implementation", async (context) => {
  const { root, resolve } = await fixture(context, {
    "tsconfig.json": JSON.stringify({ compilerOptions: { paths: { "cloudflare:workers": ["./types/cloudflare-workers.d.ts"] } } }),
    "types/cloudflare-workers.d.ts": "export declare abstract class WorkerEntrypoint {}\n",
  });
  const value = await resolve("cloudflare:workers");
  assert.equal(value.status, "external");
  assert.equal(value.precision, "exact");
  assert.equal(value.reason, "runtime_provided_module_declarations_from_path_alias");
  assert.deepEqual(relativeTargets(root, value), ["external:cloudflare:workers@runtime"]);

  const typeOnly = await resolve("cloudflare:workers", true);
  assert.equal(typeOnly.status, "resolved");
  assert.equal(typeOnly.precision, "exact");
  assert.deepEqual(relativeTargets(root, typeOnly), ["types/cloudflare-workers.d.ts"]);
});

test("a path alias to an implementation file keeps the existing file resolution", async (context) => {
  const { root, resolve } = await fixture(context, {
    "tsconfig.json": JSON.stringify({ compilerOptions: { paths: { "cloudflare:workers": ["./test/cloudflare-workers-shim.ts"] } } }),
    "test/cloudflare-workers-shim.ts": "export abstract class WorkerEntrypoint {}\n",
  });
  const resolution = await resolve("cloudflare:workers");
  assert.equal(resolution.status, "resolved");
  assert.deepEqual(relativeTargets(root, resolution), ["test/cloudflare-workers-shim.ts"]);
});

test("a path alias that finds no file falls back to a heuristic runtime boundary", async (context) => {
  const { root, resolve } = await fixture(context, {
    "tsconfig.json": JSON.stringify({ compilerOptions: { paths: { "cloudflare:workers": ["./types/missing.d.ts"] } } }),
  });
  const resolution = await resolve("cloudflare:workers");
  assert.equal(resolution.status, "external");
  assert.equal(resolution.precision, "heuristic");
  assert.equal(resolution.reason, "path_alias_target_not_found,runtime_provided_module");
  assert.deepEqual(relativeTargets(root, resolution), ["external:cloudflare:workers@runtime"]);
});
