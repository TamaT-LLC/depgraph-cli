import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";

test("next/dynamic resolves a component loaded through import.defer()", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-next-dynamic-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "app"));
  const files = {
    "package.json": JSON.stringify({ name: "next-dynamic", version: "1.0.0", dependencies: { next: "16.0.0", react: "19.0.0" } }),
    "app/panel.tsx": "export default function Panel() { return <p>panel</p>; }\n",
    "app/page.tsx": [
      'import dynamic from "next/dynamic";',
      'const Lazy = dynamic(() => import.defer("./panel"));',
      "export default function Page() { return <Lazy />; }",
      "",
    ].join("\n"),
  };
  await Promise.all(Object.entries(files).map(([file, source]) => writeFile(path.join(root, file), source)));

  const model = await scan(root, await walkFiles(root));

  const names = new Map(model.nodes.map((node) => [node.id, node.display_name]));
  const renders = model.edges.filter((edge) => (
    edge.kind === "renders" && edge.evidence.some((evidence) => evidence.properties?.occurrence_kind === "next_dynamic_render")
  ));
  assert.deepEqual(renders.map((edge) => [names.get(edge.source), names.get(edge.target), edge.resolution_status]), [
    ["Page", "Panel", "resolved"],
  ]);
  assert.deepEqual(model.diagnostics.filter((diagnostic) => diagnostic.code === "web.next_dynamic_import_unresolved"), []);
});
