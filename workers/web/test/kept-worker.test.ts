import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { test, type TestContext } from "node:test";

const WORKER = path.resolve(import.meta.dirname, "../dist/worker.mjs");
const FINISHED = '{"analysis_unit_finished":true}';

const SOURCES: Readonly<Record<string, string>> = {
  "package.json": JSON.stringify({ name: "fixture", private: true, type: "module", dependencies: { dependency: "1.0.0" } }),
  "node_modules/dependency/package.json": JSON.stringify({ name: "dependency", version: "1.0.0", types: "index.d.ts" }),
  "node_modules/dependency/index.d.ts": "export declare function load(name: string): number;\n",
  "src/shared.ts": 'export interface Shape { name: string }\nexport class Base {}\nexport function area(shape: Shape): number { return shape.missing; }\n',
  // The types of `ping` and `pong` form a cycle, which the compiler reports.
  "src/left.ts": 'import { load } from "dependency";\nimport { area, type Shape } from "./shared";\nimport { pong } from "./right";\nexport const ping = () => pong();\nexport const left = (shape: Shape): number => area(shape) + load("left");\n',
  "src/right.tsx": 'import { Base, area } from "./shared";\nimport { left, ping } from "./left";\nexport class Right extends Base {}\nexport const pong = () => ping();\nexport const right = (): number => area({ name: 1 }) + left({ name: "b" });\n',
  "src/global.d.ts": "declare const area: string;\ninterface Shape { global: true }\n",
};
const COMMON_CONTEXT = ["src/left.ts", "src/right.tsx", "src/shared.ts"];

interface Unit {
  readonly stage: "syntax" | "semantic";
  readonly source: string;
  readonly context: readonly string[];
}

interface Fixture {
  readonly root: string;
  readonly inventory: string;
  readonly requests: readonly string[];
}

function unitRequest(unit: Unit, index: number, count: number): Record<string, unknown> {
  return {
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:fixture", adapter: "web", unit_root: ".",
    source_paths: [unit.source], context_paths: unit.context, auxiliary_paths: [],
    stage: unit.stage, chunk_id: `chunk-${index}`, chunk_index: index, chunk_count: count,
    context_fingerprint: "a".repeat(64), witness_line_bytes: 1_048_576, witness_stream_bytes: 1_073_741_824,
  };
}

async function writeFixture(context: TestContext, units: readonly Unit[]): Promise<Fixture> {
  const directory = await mkdtemp(path.join(os.tmpdir(), "depgraph-kept-worker-"));
  context.after(async () => rm(directory, { recursive: true, force: true }));
  const root = path.join(directory, "root");
  for (const [relative, source] of Object.entries(SOURCES)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  const inventory = path.join(directory, "inventory");
  await writeFile(inventory, JSON.stringify({
    contract_version: "depgraph-repository-file-inventory-v1",
    paths: ["package.json", ...COMMON_CONTEXT, "src/global.d.ts"].sort(),
  }));
  const requests = await Promise.all(units.map(async (unit, index) => {
    const file = path.join(directory, `unit-${index}.json`);
    await writeFile(file, JSON.stringify(unitRequest(unit, index, units.length)));
    return file;
  }));
  return { root, inventory, requests };
}

interface UnitRun {
  readonly events: readonly string[];
  readonly finished: boolean;
}

/** Runs the units one after another in the same worker process. */
async function runUnits(fixture: Fixture, requests: readonly string[], keep: boolean): Promise<{ runs: UnitRun[]; code: number | null }> {
  const [first, ...others] = requests;
  const worker = spawn(process.execPath, [
    WORKER, "--root", fixture.root, "--scan-id", "kept", "--analysis-unit", first!, "--inventory-file", fixture.inventory,
  ], {
    env: { ...process.env, ...(keep ? { DEPGRAPH_ANALYSIS_UNIT_REQUESTS: "stdin" } : {}) },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const exit = once(worker, "exit");
  let errors = "";
  worker.stderr.on("data", (chunk: Buffer) => { errors += chunk.toString(); });
  const runs: UnitRun[] = [];
  let events: string[] = [];
  const askForNext = (): void => {
    const request = others.shift();
    if (request === undefined) worker.stdin.end();
    else worker.stdin.write(`${JSON.stringify({ analysis_unit: request, inventory_file: fixture.inventory })}\n`);
  };
  for await (const line of createInterface({ input: worker.stdout })) {
    if (line !== FINISHED) {
      events.push(line);
      continue;
    }
    runs.push({ events, finished: true });
    events = [];
    askForNext();
  }
  if (events.length > 0) runs.push({ events, finished: false });
  const [code] = await exit as [number | null];
  assert.equal(errors.split("\n").filter((line) => line === FINISHED).length, runs.filter((run) => run.finished).length);
  return { runs, code };
}

test("units of one worker report what each reports in a worker of its own", async (context) => {
  const units: readonly Unit[] = [
    { stage: "syntax", source: "src/left.ts", context: COMMON_CONTEXT },
    { stage: "semantic", source: "src/left.ts", context: COMMON_CONTEXT },
    { stage: "semantic", source: "src/right.tsx", context: COMMON_CONTEXT },
    // One more file changes the types that every other file sees.
    { stage: "semantic", source: "src/right.tsx", context: ["src/global.d.ts", ...COMMON_CONTEXT] },
    { stage: "semantic", source: "src/shared.ts", context: ["src/shared.ts"] },
    { stage: "semantic", source: "src/left.ts", context: COMMON_CONTEXT },
  ];
  const fixture = await writeFixture(context, units);
  const kept = await runUnits(fixture, fixture.requests, true);
  assert.equal(kept.code, 0);
  assert.equal(kept.runs.length, units.length);
  for (const [index, request] of fixture.requests.entries()) {
    const alone = await runUnits(fixture, [request], false);
    assert.equal(alone.code, 0);
    assert.deepEqual(kept.runs[index], { events: alone.runs[0]!.events, finished: true });
  }
  // The units differ, and only the one without `left.ts` does not say that it read the package.
  assert.equal(new Set(kept.runs.map((run) => run.events.join("\n"))).size, units.length);
  const reads = kept.runs.map((run) => run.events.some((line) => line.includes("node_modules/dependency/index.d.ts")));
  assert.deepEqual(reads, [true, true, true, true, false, true]);
});

test("a unit that fails ends the worker", async (context) => {
  const units: readonly Unit[] = [
    { stage: "syntax", source: "src/left.ts", context: COMMON_CONTEXT },
    { stage: "semantic", source: "src/absent.ts", context: COMMON_CONTEXT },
    { stage: "syntax", source: "src/right.tsx", context: COMMON_CONTEXT },
  ];
  const fixture = await writeFixture(context, units);
  const { runs, code } = await runUnits(fixture, fixture.requests, true);
  assert.equal(code, 3);
  assert.deepEqual(runs.map((run) => run.finished), [true]);
});
