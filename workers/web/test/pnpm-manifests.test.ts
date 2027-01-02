import assert from "node:assert/strict";
import { test } from "node:test";
import { discoverRepository } from "./support/repository";

const REPOSITORY = {
  "package.json": JSON.stringify({ name: "root", private: true }),
  "pnpm-workspace.yaml": "packages:\n  - packages/*\n",
  "packages/app/package.json": JSON.stringify({ name: "app", dependencies: { "yaml-lib": "workspace:*" } }),
  "packages/yaml-lib/package.yaml": "name: yaml-lib\n",
  "packages/json5-lib/package.json5": "{name: 'json5-lib'}\n",
  "packages/both/package.json": JSON.stringify({ name: "both" }),
  "packages/both/package.yaml": "name: both\n",
  "other/package.yaml": "name: other\n",
};

test("a pnpm workspace reports the packages whose manifest is not read", async (context) => {
  const { issues } = await discoverRepository(context, REPOSITORY);
  assert.deepEqual(issues, [{
    code: "web.package_manifest_unsupported",
    path: "pnpm-workspace.yaml",
    reason: "only package.json is read, so these packages are missing and their files count to the package around them: packages/json5-lib/package.json5, packages/yaml-lib/package.yaml",
  }]);
});

test("the list of packages whose manifest is not read is bounded", async (context) => {
  const more = Object.fromEntries(Array.from({ length: 10 }, (_, index) => [`packages/z${index}/package.yaml`, "name: z\n"]));
  const { issues } = await discoverRepository(context, { ...REPOSITORY, ...more });
  assert.equal(issues.length, 1);
  assert.match(issues[0]!.reason, /packages\/z7\/package\.yaml, and 2 more$/u);
});

test("other package managers do not read these manifests", async (context) => {
  const { "pnpm-workspace.yaml": _, ...files } = REPOSITORY;
  const { issues } = await discoverRepository(context, {
    ...files,
    "package.json": JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }),
  });
  assert.deepEqual(issues, []);
});
