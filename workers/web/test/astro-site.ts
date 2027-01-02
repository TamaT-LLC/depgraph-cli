import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { TestContext } from "node:test";
import { parseAnalysisUnitRequest, validateAnalysisUnitForRoot, type AnalysisUnitRequest } from "../src/analysis-unit";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";
import type { ScanModel } from "../src/types";

type Files = Readonly<Record<string, string>>;

/** Writes a package that depends on Astro, and removes it after the test. */
export async function writeSite(context: TestContext, files: Files): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-astro-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const siteFiles = { "package.json": '{"name":"site","private":true,"dependencies":{"astro":"7.5.3"}}', ...files };
  for (const [relative, source] of Object.entries(siteFiles)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return root;
}

export async function scanSite(context: TestContext, files: Files): Promise<ScanModel> {
  const root = await writeSite(context, files);
  return scan(root, await walkFiles(root));
}

/** Scans the sources that one semantic batch of the package owns. */
export async function scanBatch(
  root: string,
  files: string[],
  paths: Pick<AnalysisUnitRequest, "source_paths" | "context_paths" | "auxiliary_paths">,
): Promise<ScanModel> {
  const request = parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:site", adapter: "web", unit_root: ".", ...paths,
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1, context_fingerprint: "d".repeat(64),
  });
  await validateAnalysisUnitForRoot(root, files, request);
  return scan(root, files, [], undefined, request);
}
