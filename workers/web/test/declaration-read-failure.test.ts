import assert from "node:assert/strict";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { ANALYSIS_UNIT_CONTRACT_VERSION, parseAnalysisUnitRequest } from "../src/analysis-unit";
import { hadUnexpectedFailure, readUtf8Within, walkFiles } from "../src/fs";
import { scan } from "../src/scanner";

async function fixture(context: { after(fn: () => Promise<void>): void }): Promise<string> {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), "depgraph-declaration-failure-")));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const sources: Record<string, string> = {
    "package.json": JSON.stringify({ name: "fixture", dependencies: { library: "1.0.0" } }),
    "index.ts": "import { create } from 'library';\ncreate().run();\n",
    "node_modules/library/package.json": JSON.stringify({ name: "library", version: "1.0.0", types: "./index.d.ts" }),
    "node_modules/library/index.d.ts": "export declare function create(): { run(): void };\n",
  };
  for (const [relative, source] of Object.entries(sources)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return root;
}

/** The read witness of a semantic unit run over `root`. */
async function semanticWitness(root: string): Promise<Record<string, string>> {
  const model = await scan(root, await walkFiles(root), [], undefined, parseAnalysisUnitRequest({
    contract_version: ANALYSIS_UNIT_CONTRACT_VERSION,
    unit_id: "web:root",
    adapter: "web",
    unit_root: ".",
    stage: "semantic",
    context_paths: ["index.ts"],
    source_paths: ["index.ts"],
    auxiliary_paths: [],
    context_fingerprint: "d".repeat(64),
    chunk_id: "chunk-0",
    chunk_index: 0,
    chunk_count: 1,
    witness_line_bytes: 1 << 20,
    witness_stream_bytes: 1 << 26,
  }));
  assert.ok(model.readWitness !== undefined, "a unit run with witness limits reports a witness");
  return model.readWitness;
}

// Runs first: a failure is noted for the rest of the process.
test("a semantic run without a file system failure reports its lockfile reads", async (context) => {
  const witness = await semanticWitness(await fixture(context));
  assert.equal(hadUnexpectedFailure(), false);
  assert.ok(witness.web_lockfile_reads !== undefined, JSON.stringify(witness));
  assert.ok(witness.web_lockfile_projection !== undefined, JSON.stringify(witness));
});

test("a declaration that exists but cannot be opened is noted as a failure", async (context) => {
  const root = await fixture(context);
  const promises = createRequire(import.meta.url)("node:fs/promises") as typeof import("node:fs/promises");
  const open = promises.open;
  let refused = 0;
  promises.open = (async (file: Parameters<typeof open>[0], ...rest: unknown[]) => {
    if (String(file).endsWith(".d.ts")) {
      refused += 1;
      throw Object.assign(new Error("too many open files"), { code: "EMFILE" });
    }
    return await (open as (...args: unknown[]) => ReturnType<typeof open>)(file, ...rest);
  }) as typeof open;
  syncBuiltinESMExports();
  context.after(() => { promises.open = open; syncBuiltinESMExports(); });
  const witness = await semanticWitness(root);
  assert.ok(refused > 0, "the scan must try to open the declaration");
  assert.equal(hadUnexpectedFailure(), true);
  // The run may have missed a file that exists: without its lockfile reads,
  // core does not store it.
  assert.equal(witness.web_lockfile_reads, undefined, JSON.stringify(witness));
  assert.equal(witness.web_lockfile_projection, undefined, JSON.stringify(witness));
  assert.ok(witness.web_node_modules_probes !== undefined, "the rest of the witness is still reported");
});

test("a file that opens but cannot be read has no text", async (context) => {
  const root = await fixture(context);
  const promises = createRequire(import.meta.url)("node:fs/promises") as typeof import("node:fs/promises");
  const open = promises.open;
  let closed = 0;
  promises.open = (async () => ({
    stat: async () => { throw Object.assign(new Error("input/output error"), { code: "EIO" }); },
    close: async () => { closed += 1; },
  })) as unknown as typeof open;
  syncBuiltinESMExports();
  context.after(() => { promises.open = open; syncBuiltinESMExports(); });
  assert.equal(await readUtf8Within(root, path.join(root, "package.json"), 1024), null);
  assert.equal(closed, 1);
});
