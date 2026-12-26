import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { pnpmWorkspacePackages } from "../src/pnpm-workspace";

test("pnpm-workspace.yaml is read as the shared table says", async () => {
  const table: { source: string; packages: string[] | null }[] = JSON.parse(
    await readFile(new URL("../../../fixtures/pnpm-workspace-packages-v1.json", import.meta.url), "utf8"),
  );
  assert.ok(table.length > 0);
  for (const { source, packages } of table) assert.deepEqual(pnpmWorkspacePackages(source), packages, JSON.stringify(source));
});
