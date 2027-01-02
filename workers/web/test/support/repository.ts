import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { TestContext } from "node:test";
import { discoverWorkspace, type Workspace } from "../../src/workspace";

/** Writes the files, by their path, into a repository of their own. */
export async function writeRepository(context: TestContext, contents: Readonly<Record<string, string>>): Promise<{ root: string; files: string[] }> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-repository-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files = await Promise.all(Object.entries(contents).map(async ([relative, content]) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, content);
    return file;
  }));
  return { root, files };
}

/** What the worker finds in a repository of these files. */
export async function discoverRepository(context: TestContext, contents: Readonly<Record<string, string>>): Promise<Workspace> {
  const { root, files } = await writeRepository(context, contents);
  return discoverWorkspace(root, files);
}
