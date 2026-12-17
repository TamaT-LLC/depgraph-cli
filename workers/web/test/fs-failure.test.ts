import assert from "node:assert/strict";
import { mkdtemp, rm, symlink } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { hadUnexpectedFailure, readUtf8 } from "../src/fs";

test("absence is expected, but another file system error is noted for the run", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-fs-failure-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  assert.equal(await readUtf8(root, path.join(root, "node_modules/hono/package.json")), null);
  assert.equal(hadUnexpectedFailure(), false, "a missing package is not a failure");
  // A symbolic link loop fails with ELOOP, not with absence.
  await symlink("loop", path.join(root, "loop"));
  assert.equal(await readUtf8(root, path.join(root, "loop")), null);
  assert.equal(hadUnexpectedFailure(), true);
});
