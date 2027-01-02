import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { npmReadsShrinkwrap } from "../src/npm-shrinkwrap";
import { discoverWorkspace } from "../src/workspace";

const PNPM_LOCK = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      ms:
        specifier: ^2.0.0
        version: 2.1.1

packages:

  ms@2.1.1:
    resolution: {integrity: sha512-a}

snapshots:

  ms@2.1.1: {}
`;
const NPM_LOCK = JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/ms": { version: "2.1.2" } } });
const BUN_LOCK = JSON.stringify({ lockfileVersion: 1, workspaces: { "": {} }, packages: { ms: ["ms@2.1.3", "", {}, "sha512-x"] } });

const PNPM_LOCK_V13 = `{
	"lockfileVersion": "13.0",

	"projects": {
		".": {
			"dependencies": {
				"ms": {
					"specifier": "^2.0.0",
					"version": "2.1.1",
				},
			},
		},
	},

	"packages": {
		"ms@2.1.1": {
			"integrity": "sha512-a",
		},
	},
}
`;

const pnpm = { "pnpm-lock.yaml": PNPM_LOCK };
const npm = { "package-lock.json": NPM_LOCK };
const bun = { "bun.lock": BUN_LOCK };

/** What the scan takes from a root with these manifest fields and lockfiles. */
async function detect(context: TestContext, fields: Record<string, unknown>, lockfiles: Record<string, string>, directory = ".") {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-package-manager-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const contents = {
    "package.json": JSON.stringify({ name: "app", dependencies: { ms: "^2.0.0" }, ...fields }),
    ...lockfiles,
  };
  await mkdir(path.join(root, directory), { recursive: true });
  const files = await Promise.all(Object.entries(contents).map(async ([name, content]) => {
    const file = path.join(root, directory, name);
    await writeFile(file, content);
    return file;
  }));
  const workspace = await discoverWorkspace(root, files);
  const scope = workspace.scopes.find((candidate) => candidate.root === directory)!;
  return {
    manager: scope.manager,
    versions: (scope.lockInstances.get("ms") ?? []).map((instance) => instance.version),
    issues: workspace.issues.map((issue) => [issue.code, issue.path]),
    reasons: workspace.issues.map((issue) => issue.reason),
  };
}

const engines = (...names: unknown[]) => ({
  devEngines: { packageManager: names.length === 1 ? { name: names[0] } : names.map((name) => ({ name })) },
});

test("devEngines.packageManager names the package manager when packageManager does not", async (context) => {
  for (const [name, version] of [["pnpm", "2.1.1"], ["npm", "2.1.2"], ["bun", "2.1.3"]]) {
    assert.deepEqual(
      await detect(context, engines(name), { ...pnpm, ...npm, ...bun }),
      { manager: name, versions: [version], issues: [], reasons: [] },
    );
  }
  assert.equal((await detect(context, engines("pnpm"), { ...pnpm, ...npm }, "apps/site")).manager, "pnpm");
});

test("alternatives in devEngines.packageManager count only when one of them has a lockfile", async (context) => {
  assert.equal((await detect(context, engines("yarn", "pnpm"), { ...pnpm, ...npm })).manager, "pnpm");
  assert.equal((await detect(context, engines("pnpm", "pnpm"), { ...pnpm, ...npm })).manager, "pnpm");
  const open = await detect(context, engines("npm", "pnpm"), { ...pnpm, ...npm });
  assert.equal(open.manager, "ambiguous");
  assert.deepEqual(open.issues, [
    ["web.package_manager_ambiguous", "package-lock.json"],
    ["web.package_manager_ambiguous", "pnpm-lock.yaml"],
  ]);
});

test("packageManager decides among the alternatives of devEngines", async (context) => {
  const fields = { packageManager: "npm@11.0.0", ...engines("pnpm", "npm") };
  assert.deepEqual((await detect(context, fields, { ...pnpm, ...npm })).versions, ["2.1.2"]);
});

test("fields that name different package managers are reported unless one lockfile decides", async (context) => {
  const fields = { packageManager: "npm@11.0.0", ...engines("pnpm") };
  const reason = "packageManager names npm, but devEngines.packageManager names pnpm; no lockfile was selected";
  const open = await detect(context, fields, { ...pnpm, ...npm });
  assert.deepEqual(open, {
    manager: "ambiguous",
    versions: [],
    issues: [["web.package_manager_ambiguous", "package-lock.json"], ["web.package_manager_ambiguous", "pnpm-lock.yaml"]],
    reasons: [reason, reason],
  });
  assert.deepEqual(
    await detect(context, fields, pnpm),
    { manager: "pnpm", versions: ["2.1.1"], issues: [], reasons: [] },
  );
  const unlocked = { manager: "npm", versions: [], issues: [], reasons: [] };
  assert.deepEqual(await detect(context, fields, {}), unlocked);
  assert.deepEqual(await detect(context, fields, bun), unlocked);
});

test("a devEngines.packageManager without a lockfile does not hide another lockfile", async (context) => {
  assert.equal((await detect(context, engines("pnpm"), {})).manager, "pnpm");
  assert.deepEqual((await detect(context, engines("pnpm"), npm)).versions, ["2.1.2"]);
  assert.equal((await detect(context, engines("pnpm"), { ...npm, ...bun })).issues.length, 2);
});

test("a devEngines.packageManager without a known name declares nothing", async (context) => {
  for (const devEngines of [null, "pnpm", {}, { packageManager: null }, { packageManager: [null, {}] }, { packageManager: { name: "other" } }]) {
    const result = await detect(context, { devEngines }, pnpm);
    assert.deepEqual(result, { manager: "pnpm", versions: ["2.1.1"], issues: [], reasons: [] }, JSON.stringify(devEngines));
    assert.equal((await detect(context, { packageManager: "npm@11.0.0", devEngines }, { ...pnpm, ...npm })).manager, "npm");
  }
});

const shrinkwrap = { "npm-shrinkwrap.json": NPM_LOCK.replace("2.1.2", "2.0.0") };

test("npm 12 takes package-lock.json, and earlier versions npm-shrinkwrap.json", async (context) => {
  const declared = (version: string) => ({ devEngines: { packageManager: { name: "npm", version } } });
  for (const [fields, version] of [
    [{ packageManager: "npm@11.21.3" }, "2.0.0"],
    [{ packageManager: "npm@12.2.3+sha512.abc" }, "2.1.2"],
    [declared("^11.0.0"), "2.0.0"],
    [declared(">=12.0.0"), "2.1.2"],
  ] as const) {
    assert.deepEqual(
      await detect(context, fields, { ...shrinkwrap, ...npm }),
      { manager: "npm", versions: [version], issues: [], reasons: [] },
      JSON.stringify(fields),
    );
  }
  const nested = await detect(context, { packageManager: "npm@12.0.0" }, { ...shrinkwrap, ...npm }, "apps/site");
  assert.deepEqual(nested.versions, ["2.1.2"]);
});

test("npm lockfiles that differ give no version when the npm version is not known", async (context) => {
  for (const fields of [{}, { packageManager: "npm@11.0.0", devEngines: { packageManager: { name: "npm", version: "12" } } }]) {
    const open = await detect(context, fields, { ...shrinkwrap, ...npm });
    assert.equal(open.manager, "npm");
    assert.deepEqual(open.versions, []);
    assert.deepEqual(open.issues, [
      ["web.package_manager_ambiguous", "npm-shrinkwrap.json"],
      ["web.package_manager_ambiguous", "package-lock.json"],
    ]);
  }
  const reformatted = { "npm-shrinkwrap.json": JSON.stringify({ ...JSON.parse(NPM_LOCK), lockfileVersion: 2, dependencies: {} }, null, 2) };
  assert.deepEqual(await detect(context, {}, { ...reformatted, ...npm }), { manager: "npm", versions: ["2.1.2"], issues: [], reasons: [] });
  const marked = { "npm-shrinkwrap.json": `\uFEFF${NPM_LOCK}` };
  assert.deepEqual((await detect(context, {}, { ...marked, ...npm })).versions, ["2.1.2"]);
  assert.deepEqual((await detect(context, {}, shrinkwrap)).versions, ["2.0.0"]);
  const broken = await detect(context, {}, { ...shrinkwrap, "package-lock.json": "<<<<<<< HEAD" });
  assert.deepEqual(broken.versions, ["2.0.0"]);
  assert.deepEqual(broken.issues, [["web.lockfile_invalid", "package-lock.json"]]);
});

test("an npm-shrinkwrap.json that npm 12 does not read is reported", async (context) => {
  const engine = { devEngines: { packageManager: { name: "npm", version: "^12.0.0" } } };
  for (const result of [
    await detect(context, { packageManager: "npm@12.2.3" }, shrinkwrap),
    await detect(context, engine, { ...shrinkwrap, ...pnpm }),
  ]) {
    assert.equal(result.manager, "npm");
    assert.deepEqual(result.versions, []);
    assert.deepEqual(result.issues, [["web.lockfile_unsupported", "npm-shrinkwrap.json"]]);
  }
});

test("a range tells whether npm reads npm-shrinkwrap.json only when all its versions agree", () => {
  const verdicts = {
    true: ["11.21.3", "^11.0.0", "~10.2", "=9", "v8.0.0", "<12", "< 12.0.0", "<=11.9", ">=10 <12", "10.x || ^11", "11.*", "10 - 11", "<12.0.0-0", "<12.x"],
    false: ["12.2.3", "^12.0.0", ">=12", "> 12.1", "12.x || ^13", ">=12.0.0 <14", "12.0.0-pre.1", ">11", ">11.x", "12 - 13"],
    null: ["*", "", "latest", ">=10", ">11.0.0", "<13", "<12.5.0", "<=12", "^11 || ^12", "10 - 12"],
  };
  for (const [verdict, ranges] of Object.entries(verdicts)) {
    for (const range of ranges) assert.equal(String(npmReadsShrinkwrap([[range]])), verdict, range);
  }
  assert.equal(npmReadsShrinkwrap([]), null);
  assert.equal(npmReadsShrinkwrap([[undefined], []]), null);
  assert.equal(npmReadsShrinkwrap([["11.6.0"], [">=10"]]), true);
  assert.equal(npmReadsShrinkwrap([["11.6.0"], ["^12.0.0"]]), null);
  assert.equal(npmReadsShrinkwrap([[], ["^11.0.0", ">=10"]]), null);
});

test("a pnpm lockfile in the form of v13 is reported with its version", async (context) => {
  const fields = { packageManager: "pnpm@12.30.1" };
  const reason = "pnpm lockfile version 13.0 is not supported; the versions read from it can be incomplete";
  assert.deepEqual(await detect(context, fields, { "pnpm-lock.yaml": PNPM_LOCK_V13 }), {
    manager: "pnpm",
    versions: ["2.1.1"],
    issues: [["web.lockfile_unsupported", "pnpm-lock.yaml"]],
    reasons: [reason],
  });
  const nested = await detect(context, fields, { "pnpm-lock.yaml": PNPM_LOCK_V13 }, "apps/site");
  assert.deepEqual(nested.reasons, [reason]);
  const broken = await detect(context, fields, { "pnpm-lock.yaml": "{\n" });
  assert.deepEqual(broken.issues, [["web.lockfile_invalid", "pnpm-lock.yaml"]]);
});

test("a yarn.lock in JSON without the structure of a lockfile is reported", async (context) => {
  for (const lock of ["{", "{}", '{"__metadata": 13}']) {
    const result = await detect(context, { packageManager: "yarn@6.0.0" }, { "yarn.lock": lock });
    assert.deepEqual(result.issues, [["web.lockfile_invalid", "yarn.lock"]], lock);
  }
});
