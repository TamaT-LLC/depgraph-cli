import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { TestContext } from "node:test";
import { walkFiles } from "../../src/fs";
import { scan } from "../../src/scanner";
import type { ScanModel } from "../../src/types";

/** Scans a repository that has only these files. */
export async function scanFiles(context: TestContext, files: Readonly<Record<string, string>>): Promise<ScanModel> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-scan-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, source] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return scan(root, await walkFiles(root));
}
