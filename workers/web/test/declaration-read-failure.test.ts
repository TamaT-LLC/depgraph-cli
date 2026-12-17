import assert from "node:assert/strict";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { hadUnexpectedFailure, walkFiles } from "../src/fs";
import { scan } from "../src/scanner";

test("a declaration that exists but cannot be opened is noted as a failure", async (context) => {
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
  await scan(root, await walkFiles(root));
  assert.ok(refused > 0, "the scan must try to open the declaration");
  assert.equal(hadUnexpectedFailure(), true);
});
