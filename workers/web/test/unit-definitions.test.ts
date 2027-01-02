import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { parseAnalysisUnitRequest } from "../src/analysis-unit";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";
import type { Evidence, GraphEdge, GraphNode } from "../src/types";

const SOURCES: Readonly<Record<string, string>> = {
  "package.json": JSON.stringify({ name: "fixture", private: true, type: "module" }),
  "src/base.ts": [
    "export interface Named { name: string }",
    "export abstract class Box<T> { constructor(readonly value: T) {} open(): T { const read = () => this.value; return read(); } }",
    "export namespace Shapes { export namespace Round { export class Ball extends Box<Named> {} } }",
    "export class Unused extends Box<number> { idle(): void {} }",
  ].join("\n"),
  "src/middle.ts": [
    'import { Box, type Named, Shapes } from "./base";',
    "export class Crate extends Box<Named | string> { static of(name: string): Crate { return new Crate({ name }); } }",
    "export function pick(value: Named): string;",
    "export function pick(value: string): string;",
    "export function pick(value: Named | string): string { return typeof value === 'string' ? value : value.name; }",
    "export const ball = (): Shapes.Round.Ball => new Shapes.Round.Ball({ name: 'ball' });",
  ].join("\n"),
  "src/top.ts": [
    'import { ball, Crate, pick } from "./middle";',
    "export class Chest extends Crate { override open(): never { throw new Error(pick('empty')); } }",
    "const chest = Crate.of(pick({ name: 'top' }));",
    "export default function () { return [chest.open(), ball().open()]; }",
  ].join("\n"),
};
const SOURCE_PATHS = Object.keys(SOURCES).filter((relative) => relative.endsWith(".ts")).sort();

type Model = Awaited<ReturnType<typeof scan>>;

async function writeFixture(context: TestContext, sources: Readonly<Record<string, string>>): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-unit-definitions-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, source] of Object.entries(sources)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return root;
}

async function scanUnit(root: string, source: string, contextPaths: readonly string[]): Promise<Model> {
  return await scan(root, await walkFiles(root), [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:fixture", adapter: "web", unit_root: ".",
    source_paths: [source], context_paths: [...contextPaths], auxiliary_paths: [],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1, context_fingerprint: "a".repeat(64),
  }));
}

/** An edge by what it connects, because units number their profiles differently. */
function semanticEdges(model: Model, source: string): string[] {
  const nodes = new Map(model.nodes.map((node) => [node.id, node]));
  const label = (id: string): string => {
    const node = nodes.get(id) as GraphNode;
    return `${node.kind}:${node.display_name}@${String(node.properties.source_path ?? node.properties.path)}`;
  };
  const isFrom = (evidence: readonly Evidence[]): boolean => evidence[0]?.kind === "semantic" && evidence[0].path === source;
  return model.edges
    .filter((edge: GraphEdge) => edge.phase === "semantic" && isFrom(edge.evidence))
    .map((edge) => `${label(edge.source)} -${edge.kind}-> ${label(edge.target)} line ${edge.evidence[0]!.start_line}`)
    .sort();
}

test("an analysis unit emits the definitions of its files that a scan of everything emits", async (context) => {
  const root = await writeFixture(context, SOURCES);
  const whole = await scan(root, await walkFiles(root));
  assert.equal(whole.typeScriptProject.definitionGraphStatus, "ready");
  for (const source of SOURCE_PATHS) {
    const unit = await scanUnit(root, source, SOURCE_PATHS);
    assert.equal(unit.typeScriptProject.definitionGraphStatus, "ready");
    const expected = semanticEdges(whole, source);
    assert.ok(expected.length > 5, `${source} has ${expected.length} semantic edges`);
    assert.deepEqual(semanticEdges(unit, source), expected);
  }
});

test("a definition from another file reaches a unit together with its owner", async (context) => {
  const root = await writeFixture(context, SOURCES);
  const unit = await scanUnit(root, "src/top.ts", SOURCE_PATHS);
  const byId = new Map(unit.nodes.map((node) => [node.id, node]));
  const imported = unit.nodes.filter((node) => (
    (node.kind === "symbol" || node.kind === "type") && node.properties.source_path !== "src/top.ts"
  ));
  assert.deepEqual(imported.map((node) => node.display_name).sort(), ["Crate", "ball", "of", "pick"]);
  for (const node of imported) {
    const owners = unit.edges.filter((edge) => edge.kind === "declares" && edge.target === node.id);
    assert.ok(owners.length > 0, `${node.display_name} has no owner`);
    assert.ok(owners.every((edge) => byId.has(edge.source)));
  }
  assert.equal(unit.nodes.some((node) => node.display_name === "Unused"), false);
});

test("a definition with a too long identity discards the graph of a unit that never names it", async (context) => {
  // The name fits the raw contract, and only the package makes it too long.
  const name = "N".repeat(500);
  const root = await writeFixture(context, {
    ...SOURCES,
    "src/middle.ts": `${SOURCES["src/middle.ts"]}\nnamespace ${Array(7).fill(name).join(".")} { export interface ${name} { value: string } }`,
  });
  const unit = await scanUnit(root, "src/top.ts", SOURCE_PATHS);
  assert.equal(unit.typeScriptProject.definitionGraphStatus, "failed");
  assert.deepEqual(
    unit.diagnostics.filter((item) => item.code === "web.typescript_semantic_delta_discarded").map((item) => item.message),
    ["TypeScript semantic graph was discarded atomically after contract validation failed; syntax graph output was preserved: TypeScript canonical resolver exceeds its UTF-16 length limit"],
  );
});
