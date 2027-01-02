import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { parseAnalysisUnitRequest, type AnalysisUnitRequest } from "../src/analysis-unit";
import { NOOP_PROGRESS } from "../src/progress";
import { NO_SCAN_CACHE, openScanCache, type ScanCache } from "../src/scan-cache";
import { scan } from "../src/scanner";

async function temporaryDirectory(context: TestContext, name: string): Promise<string> {
  const directory = await mkdtemp(path.join(os.tmpdir(), `depgraph-${name}-`));
  context.after(async () => rm(directory, { recursive: true, force: true }));
  return directory;
}

const SOURCES: Readonly<Record<string, string>> = {
  "package.json": JSON.stringify({ name: "fixture", private: true, type: "module" }),
  "src/shared.ts": 'export interface Shape { name: string }\nexport function area(shape: Shape): number { return shape.missing; }\n',
  // The types of `ping` and `pong` form a cycle, which the compiler reports.
  "src/left.ts": 'import { area, type Shape } from "./shared";\nimport { pong } from "./right";\nexport const ping = () => pong();\nexport const left = (shape: Shape): number => area(shape);\n',
  "src/right.tsx": 'import { area } from "./shared";\nimport { left, ping } from "./left";\nexport const pong = () => ping();\nexport const right = (): number => area({ name: 1 }) + left({ name: "b" });\n',
};
const CONTEXT_PATHS = ["src/left.ts", "src/right.tsx", "src/shared.ts"];

function unitRequest(stage: "syntax" | "semantic", index: number, sourcePath: string): AnalysisUnitRequest {
  return parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:fixture", adapter: "web", unit_root: ".",
    source_paths: [sourcePath], context_paths: CONTEXT_PATHS, auxiliary_paths: index === 0 ? ["package.json"] : [],
    stage, chunk_id: `chunk-${index}`, chunk_index: index, chunk_count: CONTEXT_PATHS.length,
    context_fingerprint: "a".repeat(64),
  });
}

/** Counts the entries that `cache` returned, by their kind. */
function countingHits(cache: ScanCache): { cache: ScanCache; hits: Record<string, number> } {
  const hits: Record<string, number> = { source: 0, diagnostics: 0 };
  return {
    hits,
    cache: <T>(kind: string, inputs: readonly string[]) => {
      const entry = cache<T>(kind, inputs);
      return {
        read: () => {
          const value = entry.read();
          if (value !== undefined) hits[kind]! += 1;
          return value;
        },
        write: entry.write,
      };
    },
  };
}

test("an entry is returned as written, and an unreadable one is missing", async (context) => {
  const directory = await temporaryDirectory(context, "scan-cache");
  const cache = openScanCache(directory);
  const entry = cache<{ value: unknown[] }>("source", ["a.ts", "text"]);
  assert.equal(entry.read(), undefined);
  entry.write({ value: ["é", 1, null] });
  assert.deepEqual(entry.read(), { value: ["é", 1, null] });
  assert.equal(cache("source", ["a.tst", "ext"]).read(), undefined);
  assert.equal(cache("diagnostics", ["a.ts", "text"]).read(), undefined);
  const names = await readdir(directory);
  assert.equal(names.length, 1);
  const file = path.join(directory, names[0]!);
  const written = await readFile(file, "utf8");
  const other = cache<{ value: unknown[] }>("source", ["b.ts", "text"]);
  other.write({ value: [] });
  const [otherName] = (await readdir(directory)).filter((name) => name !== names[0]);
  const changed = written.replace(",1,null]", ",2,null]");
  assert.notEqual(changed, written);
  const damaged = ['{"value":', "{}", "null", "", changed, await readFile(path.join(directory, otherName!), "utf8")];
  for (const contents of damaged) {
    await writeFile(file, contents);
    assert.equal(entry.read(), undefined, contents);
  }
  entry.write({ value: ["é", 1, null] });
  assert.deepEqual(entry.read(), { value: ["é", 1, null] });
  // A directory that disappears costs time, not the unit.
  await rm(directory, { recursive: true });
  cache("source", ["b.ts", "text"]).write({ value: [] });
  assert.equal(openScanCache(undefined), NO_SCAN_CACHE);
  assert.equal(openScanCache("relative"), NO_SCAN_CACHE);
  assert.equal(openScanCache(path.join(directory, "absent")), NO_SCAN_CACHE);
});

test("units that share a cache report what they report without one", async (context) => {
  const root = await temporaryDirectory(context, "scan-cache-root");
  const files = await Promise.all(Object.entries(SOURCES).map(async ([relative, source]) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, source);
    return file;
  }));
  const requests = (["syntax", "semantic"] as const)
    .flatMap((stage) => CONTEXT_PATHS.map((sourcePath, index) => unitRequest(stage, index, sourcePath)));
  const scanUnits = async (cache: ScanCache): Promise<unknown[]> => {
    const models = [];
    for (const request of requests) models.push(await scan(root, files, [], NOOP_PROGRESS, request, cache));
    return models;
  };
  const expected = await scanUnits(NO_SCAN_CACHE);
  assert.match(JSON.stringify(expected), /'ping' implicitly has return type 'any'/u);
  assert.match(JSON.stringify(expected), /'pong' implicitly has return type 'any'/u);

  const directory = await temporaryDirectory(context, "scan-cache-units");
  const shared = countingHits(openScanCache(directory));
  assert.deepEqual(await scanUnits(shared.cache), expected);
  // Each semantic unit reads its two context-only files, and only the first
  // one checks the types.
  assert.deepEqual(shared.hits, { source: 6, diagnostics: 2 });

  const entries = await readdir(directory);
  for (const contents of ["{", "{}", "null"]) {
    for (const entry of entries) await writeFile(path.join(directory, entry), contents);
    const damaged = countingHits(openScanCache(directory));
    assert.deepEqual(await scanUnits(damaged.cache), expected);
    // The first unit that finds a damaged entry writes it again. Two units
    // read each source.
    assert.deepEqual(damaged.hits, { source: 3, diagnostics: 2 });
  }
});
