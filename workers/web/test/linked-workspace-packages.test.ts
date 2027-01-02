import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { discoverWorkspace, selectPackageInstallCandidates } from "../src/workspace";
import { yarnInstallDescriptors, yarnInstallsOf, yarnWorkspaceName, withParentDirectories } from "../src/yarn-installs";

type Manifest = Record<string, unknown>;

interface WorkspaceFixture {
  /** The lockfile name and its content. */
  lock?: readonly [string, string];
  app?: Manifest;
  lib?: Manifest;
  /** Directory of the workspace root in the repository. */
  directory?: string;
  root?: Manifest;
  /** The settings file of the package manager and its content. */
  settings?: readonly [string, string];
  /** A file that is there, but that the inventory left out. */
  unlisted?: string | undefined;
}

/** The manifest of `@fx/app` when neither a test nor a lockfile says otherwise. */
const APP: Manifest = { dependencies: { "@fx/lib": "^1.0.0" } };

const LINKED = {
  workspacePackages: ["packages/lib"],
  externalInstances: [],
  declaredLocal: false,
  precision: "exact",
  reason: null,
};

async function discoverFixture(context: TestContext, { lock, app, lib, root: rootManifest, settings, unlisted, directory = "." }: WorkspaceFixture) {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-linked-workspace-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const contents = new Map([
    ["package.json", JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"], ...rootManifest })],
    ["packages/app/package.json", JSON.stringify({ name: "@fx/app", version: "1.0.0", ...(app ?? APP) })],
    ["packages/lib/package.json", JSON.stringify({ name: "@fx/lib", version: "1.0.0", ...lib })],
    ...(lock === undefined ? [] : [lock]),
  ]);
  if (settings !== undefined) contents.set(...settings);
  const files = [...contents.keys()].map((relative) => path.join(root, directory, relative));
  for (const [index, content] of [...contents.values()].entries()) {
    await mkdir(path.dirname(files[index]!), { recursive: true });
    await writeFile(files[index]!, content);
  }
  return discoverWorkspace(root, files.filter((file) => path.basename(file) !== unlisted));
}

async function selectLib(context: TestContext, fixture: WorkspaceFixture) {
  const workspace = await discoverFixture(context, fixture);
  const owner = workspace.packages.find((record) => record.name === "@fx/app")!;
  const selection = selectPackageInstallCandidates(workspace, owner, "@fx/lib");
  return {
    ...selection,
    workspacePackages: selection.workspacePackages.map((record) => record.relativePath),
    externalInstances: selection.externalInstances.map((instance) => instance.locator),
  };
}

/** `app` is the manifest that `@fx/app` had when the lockfile was written. */
function npmLock(installs: Manifest, rest: Manifest = {}, app = APP, libVersion = "1.0.0"): readonly [string, string] {
  return ["package-lock.json", JSON.stringify({
    name: "root",
    lockfileVersion: 3,
    packages: {
      "": { name: "root", workspaces: ["packages/*"] },
      "node_modules/@fx/app": { resolved: "packages/app", link: true },
      "node_modules/@fx/lib": { resolved: "packages/lib", link: true },
      "packages/app": { name: "@fx/app", version: "1.0.0", ...app },
      "packages/lib": { name: "@fx/lib", version: libVersion },
      ...installs,
    },
    ...rest,
  })];
}

function bunLock(entries: string, app = APP, libVersion = "1.0.0"): readonly [string, string] {
  return ["bun.lock", `{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "root", },
    "packages/app": ${JSON.stringify({ name: "@fx/app", version: "1.0.0", ...app })},
    "packages/lib": { "name": "@fx/lib", "version": "${libVersion}", },
  },
  "packages": {
    "@fx/app": ["@fx/app@workspace:packages/app"],

    "@fx/lib": ["@fx/lib@workspace:packages/lib"],
${entries}  }
}
`];
}

function yarnLock(ranges: string, entries = ""): readonly [string, string] {
  return ["yarn.lock", `__metadata:
  version: 10
  cacheKey: 10c0

"${ranges}":
  version: 0.0.0-use.local
  resolution: "@fx/lib@workspace:packages/lib"
  languageName: unknown
  linkType: soft
${entries}`];
}

const YARN_RANGES = "@fx/lib@npm:*, @fx/lib@npm:^1.0.0, @fx/lib@workspace:packages/lib";
const YARN_EXTERNAL = `
"@fx/lib@npm:^1.5.0":
  version: 1.5.0
  resolution: "@fx/lib@npm:1.5.0"
  languageName: node
  linkType: hard
`;

test("a lockfile that links a range to a workspace package leaves one exact target", async (context) => {
  const locks = [
    npmLock({}),
    // lockfileVersion 2 repeats the link in `dependencies`.
    npmLock({}, { lockfileVersion: 2, dependencies: { "@fx/lib": { version: "file:packages/lib" } } }),
    bunLock(""),
    yarnLock(YARN_RANGES),
  ];
  for (const lock of locks) {
    assert.deepEqual(await selectLib(context, { lock }), LINKED, lock[1]);
    const nested = await selectLib(context, { lock, directory: "apps/frontend" });
    assert.deepEqual(nested, { ...LINKED, workspacePackages: ["apps/frontend/packages/lib"] }, lock[1]);
  }
});

test("a link settles a workspace version that semver cannot compare", async (context) => {
  const app = { dependencies: { "@fx/lib": "^1.0.0-beta.1" } };
  const fixture = { app, lib: { version: "1.0.0-beta.2" } };
  assert.deepEqual(await selectLib(context, { ...fixture, lock: npmLock({}, {}, app, "1.0.0-beta.2") }), LINKED);
  assert.deepEqual(await selectLib(context, { ...fixture, lock: bunLock("", app, "1.0.0-beta.2") }), LINKED);
});

test("an external install for another package does not blur the link", async (context) => {
  const locks = [
    npmLock({ "packages/other/node_modules/@fx/lib": { version: "1.5.0" } }),
    bunLock('    "other/@fx/lib": ["@fx/lib@1.5.0", "", {}, "sha512-fixture"],\n'),
    yarnLock(YARN_RANGES, YARN_EXTERNAL),
  ];
  for (const lock of locks) assert.deepEqual(await selectLib(context, { lock }), LINKED, lock[1]);
});

test("a nearer external install, or a range the link does not cover, keeps both candidates", async (context) => {
  const cases = [
    [npmLock({ "packages/app/node_modules/@fx/lib": { version: "1.5.0" } }), "npm:@fx/lib@1.5.0#packages/app/node_modules/@fx/lib"],
    [bunLock('    "@fx/app/@fx/lib": ["@fx/lib@1.5.0", "", {}, "sha512-fixture"],\n'), "bun:@fx/lib@1.5.0"],
    [yarnLock("@fx/lib@npm:^1.0.1, @fx/lib@workspace:packages/lib"), "yarn:@fx/lib@^1.0.0"],
  ] as const;
  for (const [lock, external] of cases) {
    const selection = await selectLib(context, { lock });
    assert.deepEqual(selection.workspacePackages, ["packages/lib"], lock[1]);
    assert.deepEqual(selection.externalInstances, [external], lock[1]);
    assert.equal(selection.reason, "workspace_and_external_package_candidates", lock[1]);
  }
});

test("a nearer alias of another package hides the link", async (context) => {
  const app = { dependencies: { "@fx/lib": "npm:@other/lib@^1.0.0" } };
  const locks = [
    npmLock({ "packages/app/node_modules/@fx/lib": { name: "@other/lib", version: "1.2.0" } }, {}, app),
    bunLock('    "@fx/app/@fx/lib": ["@other/lib@1.2.0", "", {}, "sha512-fixture"],\n', app),
  ];
  for (const lock of locks) {
    const selection = await selectLib(context, { lock, app });
    assert.equal(selection.externalInstances.length, 1, lock[1]);
    assert.notEqual(selection.precision, "exact", lock[1]);
  }
});

/** The one instance that npm's layout gives, chosen by the lockfile alone or because of an override. */
function placed(locator: string, reason = "package_instance_from_lockfile_importer") {
  return { workspacePackages: [], externalInstances: [locator], declaredLocal: false, precision: "exact", reason };
}

/** Selects `@fx/lib` where no workspace package has that name. */
function selectPublished(context: TestContext, fixture: WorkspaceFixture) {
  return selectLib(context, { lib: { name: "@fx/other" }, ...fixture });
}

const OVERRIDDEN = "package_instance_from_lockfile_override";
const NEAREST = "packages/app/node_modules/@fx/lib";

test("npm takes the nearest install of an importer, not every one that fits the range", async (context) => {
  const duplicates = {
    "node_modules/other/node_modules/@fx/lib": { version: "1.5.0" },
    [NEAREST]: { version: "1.5.0" },
  };
  const expected = placed(`npm:@fx/lib@1.5.0#${NEAREST}`);
  assert.deepEqual(await selectPublished(context, { lock: npmLock(duplicates) }), expected);
  assert.deepEqual(await selectPublished(context, { lock: npmLock(duplicates), directory: "apps/frontend" }), expected);
  // Without an install of its own, the importer finds the one at the root.
  const hoisted = npmLock({ "node_modules/@fx/lib": { version: "1.5.0" }, "node_modules/other/node_modules/@fx/lib": { version: "1.5.0" } });
  assert.deepEqual(await selectPublished(context, { lock: hoisted }), placed("npm:@fx/lib@1.5.0#node_modules/@fx/lib"));
});

test("npm does not take the root project for a dependency that is not installed", async (context) => {
  const app = { peerDependencies: { "@fx/lib": ">=1" } };
  const lock = npmLock({
    "": { name: "root", version: "2.0.0" }, "node_modules/@fx/lib": undefined,
    "node_modules/other/node_modules/@fx/lib": { version: "1.4.0" },
  }, {}, app);
  assert.deepEqual((await selectPublished(context, { lock, app })).externalInstances, ["npm:@fx/lib@1.4.0#node_modules/other/node_modules/@fx/lib"]);
});

test("npm takes the nearest alias of another package", async (context) => {
  const app = { dependencies: { "@fx/lib": "npm:@other/lib@^1.0.0" } };
  const lock = npmLock({ [NEAREST]: { name: "@other/lib", version: "1.2.0" } }, {}, app);
  assert.deepEqual(await selectPublished(context, { lock, app }), placed(`npm:@fx/lib@1.2.0#${NEAREST}`));
  const stale = npmLock({ [NEAREST]: { name: "@other/lib", version: "2.0.0" } }, {}, app);
  assert.doesNotMatch((await selectPublished(context, { lock: stale, app })).reason ?? "", /from_lockfile/u);
});

test("npm takes a version outside the range only when an override explains it", async (context) => {
  const lock = npmLock({ "node_modules/@fx/lib": { version: "2.0.0" } });
  const overridden = placed("npm:@fx/lib@2.0.0#node_modules/@fx/lib", OVERRIDDEN);
  const dependencies = { "@fx/lib": "2.0.0" };
  const explained: Manifest[] = [
    { overrides: { "@fx/lib": "2.0.0" } }, { overrides: { "@fx/lib": "^2" } }, { overrides: { "@fx/lib": { ".": "2.0.0" } } },
    { overrides: { "@fx/lib": "$@fx/lib" }, dependencies },
    { overrides: { "@fx/lib": "npm:@other/lib@2.0.0" } }, { overrides: { "@fx/lib": "^2.0.0-rc.1" } },
    { overrides: { "@fx/lib@^1.0.0": "2.0.0" } }, { overrides: { "@fx/app": { "@fx/lib": "2.0.0" } } },
  ];
  for (const root of explained) assert.deepEqual(await selectPublished(context, { lock, root }), overridden, JSON.stringify(root));
  // The lockfile is older than these manifests.
  const unexplained: Manifest[] = [
    {}, { overrides: { other: "2.0.0" } }, { overrides: { "@fx/lib": "3.0.0" } }, { overrides: { "@fx/lib": { ".": "3.0.0" } } },
    { overrides: { "@fx/lib": "$@fx/lib" }, dependencies: { "@fx/lib": "3.0.0" } }, { overrides: { "@fx/lib": "npm:@other/lib@3.0.0" } },
    // npm rejects a reference to a dependency that the root does not declare.
    { overrides: { "@fx/lib": "$@fx/lib" } },
    // These are for ranges that the importer does not declare.
    { overrides: { "@fx/lib@^2.0.0": "2.0.0" } }, { overrides: { "@fx/lib@<1": "2.0.0" } },
    // These are for a dependency of the package, and of another one.
    { overrides: { other: { "@fx/lib": "2.0.0" } } },
    { overrides: { "@fx/lib": { other: "2.0.0" } } },
  ];
  for (const root of unexplained) {
    const selection = await selectPublished(context, { lock, root });
    assert.notEqual(selection.precision, "exact", JSON.stringify(root));
  }
});

test("an npm override for another range does not hide the nearest install", async (context) => {
  const lock = npmLock({ [NEAREST]: { version: "1.5.0" }, "node_modules/other/node_modules/@fx/lib": { version: "1.4.0" } });
  for (const selector of ["^2.0.0", "2", "<1.0.0", "~2.1", ">=2.0.0 <3.0.0", "0.x || ^3.0.0"]) {
    const root = { overrides: { [`@fx/lib@${selector}`]: "2.0.0" } };
    assert.deepEqual(await selectPublished(context, { lock, root }), placed(`npm:@fx/lib@1.5.0#${NEAREST}`), selector);
  }
  // These share a version with the declared range, or cannot be read.
  for (const selector of ["^1.2.0", "<2.0.0", ">1.9.0", "1.x", "*", "0.x || 1.8.0", "^2.0.0-rc.1", "latest", "^2.0.0 ||", Array.from({ length: 5_000 }, (_, major) => `^${major + 2}.0.0`).join(" || ")]) {
    const root = { overrides: { [`@fx/lib@${selector}`]: "2.0.0" } };
    assert.notEqual((await selectPublished(context, { lock, root })).precision, "exact", selector);
  }
});

test("an absolute directory in package-lock.json does not stop the discovery", async (context) => {
  const app = { dependencies: { "@fx/lib": "^1.0.0" } };
  const lock = npmLock({ [NEAREST]: { version: "1.5.0" }, "/packages/app": app });
  for (const directory of [".", "apps/frontend"]) {
    assert.deepEqual(await selectPublished(context, { lock, directory }), placed(`npm:@fx/lib@1.5.0#${NEAREST}`));
  }
});

test("a deep directory in package-lock.json that the repository does not have costs nothing", async (context) => {
  const deep = `${"a/".repeat(20_000)}a`;
  const app = { dependencies: { "@fx/lib": "^1.0.0" } };
  // This one leads to a package of the repository.
  const winding = `${"a/../".repeat(20_000)}packages/app`;
  const lock = npmLock({ [NEAREST]: { version: "1.5.0" }, [deep]: app, [winding]: app });
  const start = performance.now();
  for (const directory of [".", "apps/frontend"]) {
    assert.deepEqual(await selectPublished(context, { lock, directory }), placed(`npm:@fx/lib@1.5.0#${NEAREST}`));
  }
  // Looking for an install in each of its parents takes seconds.
  assert.ok(performance.now() - start < 1_000);
});

test("npm takes a prerelease that the range does not admit only when an override explains it", async (context) => {
  for (const version of ["2.0.0-rc.1", "1.5.0-rc.1"]) {
    const lock = npmLock({ "node_modules/@fx/lib": { version } });
    const root = { overrides: { "@fx/lib": version } };
    assert.deepEqual(await selectPublished(context, { lock, root }), placed(`npm:@fx/lib@${version}#node_modules/@fx/lib`, OVERRIDDEN));
    assert.notEqual((await selectPublished(context, { lock })).precision, "exact", version);
    const stable = await selectPublished(context, { lock, root: { overrides: { "@fx/lib": "^2" } } });
    assert.notEqual(stable.precision, "exact", version);
  }
  const selectPrerelease = (range: string) => {
    const app = { dependencies: { "@fx/lib": range } };
    return selectPublished(context, { app, lock: npmLock({ "node_modules/@fx/lib": { version: "2.0.0-rc.2" } }, {}, app) });
  };
  for (const range of ["^2.0.0-rc.1", "^2.0.0 || ^2.0.0-rc.1", "*"]) {
    assert.deepEqual(await selectPrerelease(range), placed("npm:@fx/lib@2.0.0-rc.2#node_modules/@fx/lib"), range);
  }
  for (const range of ["^2", "2.x"]) assert.doesNotMatch((await selectPrerelease(range)).reason ?? "", /from_lockfile/u, range);
});

test("npm takes the nearest install beside overrides for other dependencies", async (context) => {
  const lock = npmLock({ [NEAREST]: { version: "1.5.0" }, "node_modules/other/node_modules/@fx/lib": { version: "1.5.0" } });
  for (const overrides of [{ other: { "@fx/lib": "3.0.0" } }, { "@fx/lib@^3.0.0": "3.0.0" }, { "@fx/app": { "@fx/lib": "1.5.0" }, "@fx/lib": "3.0.0" }]) {
    assert.deepEqual(await selectPublished(context, { lock, root: { overrides } }), placed(`npm:@fx/lib@1.5.0#${NEAREST}`), JSON.stringify(overrides));
  }
});

test("npm does not take an install that an override for the importer rules out", async (context) => {
  const lock = npmLock({ [NEAREST]: { version: "1.5.0" }, "node_modules/other/node_modules/@fx/lib": { version: "1.5.0" } });
  for (const overrides of [{ "@fx/lib": "3.0.0" }, { "@fx/app": { "@fx/lib": "3.0.0" } }, { "@fx/app@1": { "@fx/lib": "3.0.0" } }, { "@fx/lib": "$@fx/lib" },
    { "@fx/app@^1": { "@fx/lib": "3.0.0" } }, { "@fx/app@latest": { "@fx/lib": "3.0.0" } },
    // The value for another package explains nothing.
    { "@fx/app": { "@fx/lib": "3.0.0" }, other: { "@fx/lib": "1.5.0" } },
  ]) {
    assert.notEqual((await selectPublished(context, { lock, root: { overrides } })).precision, "exact", JSON.stringify(overrides));
  }
});

test("an npm override below the name of the root is not for what the root declares", async (context) => {
  const root = { name: "root", dependencies: { "@fx/ext": "^1.0.0" }, overrides: { root: { "@fx/ext": "3.0.0" } } };
  const lock = npmLock({ "": root, "node_modules/@fx/ext": { version: "1.5.0" }, "node_modules/other/node_modules/@fx/ext": { version: "1.4.0" } });
  const workspace = await discoverFixture(context, { lock, root });
  const owner = workspace.packages.find((record) => record.name === "root")!;
  const { externalInstances } = selectPackageInstallCandidates(workspace, owner, "@fx/ext");
  assert.deepEqual(externalInstances, [{ version: "1.5.0", locator: "npm:@fx/ext@1.5.0#node_modules/@fx/ext" }]);
});

test("many overrides for one package cost little", async (context) => {
  const count = 4_000;
  const lock = npmLock({ [NEAREST]: { version: "1.5.0" }, "node_modules/other/node_modules/@fx/lib": { version: "1.5.0" } });
  const range = `^1.0.0${Array.from({ length: count }, (_, patch) => ` || 1.0.${patch}`).join("")}`;
  const app = { dependencies: { "@fx/lib": range } };
  const overrides = Object.fromEntries(Array.from({ length: count }, (_, patch) => [`@fx/lib@2.0.${patch}`, "2.0.0"]));
  const start = performance.now();
  const selection = await selectPublished(context, { lock: npmLock({ [NEAREST]: { version: "1.5.0" } }, {}, app), app, root: { overrides } });
  assert.doesNotMatch(selection.reason ?? "", /from_lockfile/u);
  // Comparing the range with each of them takes many seconds.
  assert.ok(performance.now() - start < 2_000);
  const others = Object.fromEntries(Array.from({ length: count }, (_, index) => [`other-${index}`, { "@fx/lib": "2.0.0" }]));
  assert.deepEqual(await selectPublished(context, { lock, root: { overrides: others } }), placed(`npm:@fx/lib@1.5.0#${NEAREST}`));
});

test("npm does not take an install from before a change of the range", async (context) => {
  const lock = npmLock({ [NEAREST]: { version: "1.5.0" }, "node_modules/other/node_modules/@fx/lib": { version: "1.5.0" } });
  const selection = await selectPublished(context, { lock, app: { dependencies: { "@fx/lib": "^1.4.0" } } });
  assert.notEqual(selection.precision, "exact");
});

/** In the form that Bun writes for the manifests of `BUN_PACKAGES`, with shorter integrity hashes. */
const BUN_LOCK = `{"lockfileVersion":3,"configVersion":1,"workspaces":{"":{"name":"root"},
 "packages/app":{"name":"@fx/app","version":"1.0.0","dependencies":{"is-number":"catalog:","is-odd":"^3.0.1","ms":"^2.1.0","num6":"npm:is-number@^6.0.0"}},
 "packages/lib":{"name":"@fx/lib","version":"1.0.0","dependencies":{"is-number":"catalog:old"}}},
 "overrides":{"is-odd@^3":{"is-number":"6.0.0"},"ms":"2.0.0"},
 "catalog":{"is-number":"^7.0.0"},
 "catalogs":{"old":{"is-number":"^6.0.0"}},
 "packages":{
 "@fx/app":["@fx/app@workspace:packages/app"],"@fx/lib":["@fx/lib@workspace:packages/lib"],
 "is-number":["is-number@7.0.0","",{},"sha512-x"],
 "is-odd":["is-odd@3.0.1","",{"dependencies":{"is-number":"^6.0.0"}},"sha512-x"],
 "ms":["ms@2.0.0","",{},"sha512-x"],
 "num6":["is-number@6.0.0","",{},"sha512-x"],
 "@fx/lib/is-number":["is-number@6.0.0","",{},"sha512-x"],
 "is-odd/is-number":["is-number@6.0.0","",{},"sha512-x"],}}`;
const BUN_ROOT = {
  workspaces: { packages: ["packages/*"], catalog: { "is-number": "^7.0.0" }, catalogs: { old: { "is-number": "^6.0.0" } } },
  overrides: { ms: "2.0.0", "is-odd@^3": { "is-number": "6.0.0" } },
};
const BUN_PACKAGES: WorkspaceFixture = {
  lock: ["bun.lock", BUN_LOCK],
  app: { dependencies: { "is-number": "catalog:", "is-odd": "^3.0.1", num6: "npm:is-number@^6.0.0", ms: "^2.1.0" } },
  lib: { dependencies: { "is-number": "catalog:old" } },
};

async function selectBun(context: TestContext, root: Manifest, importer: string, name: string, fixture: WorkspaceFixture = {}) {
  const workspace = await discoverFixture(context, { ...BUN_PACKAGES, ...fixture, root });
  const owner = workspace.packages.find((record) => record.name === importer)!;
  const { externalInstances, ...selection } = selectPackageInstallCandidates(workspace, owner, name);
  return { ...selection, externalInstances: externalInstances.map(({ locator }) => locator) };
}

test("Bun takes the install that bun.lock records for a catalog, an alias, and an override", async (context) => {
  const expected = [
    ["@fx/app", "is-number", placed("bun:is-number@7.0.0")],
    ["@fx/app", "is-odd", placed("bun:is-odd@3.0.1")],
    ["@fx/app", "num6", placed("bun:num6@npm:is-number@6.0.0")],
    ["@fx/app", "ms", placed("bun:ms@2.0.0", OVERRIDDEN)],
    ["@fx/lib", "is-number", placed("bun:is-number@6.0.0")],
  ] as const;
  for (const [importer, name, selection] of expected) {
    assert.deepEqual(await selectBun(context, BUN_ROOT, importer, name), selection, `${importer} ${name}`);
  }
  // Bun also reads the catalogs at the top of the manifest.
  const { workspaces: { packages, ...catalogs }, overrides } = BUN_ROOT;
  const root = { workspaces: packages, ...catalogs, overrides };
  assert.deepEqual(await selectBun(context, root, "@fx/lib", "is-number"), placed("bun:is-number@6.0.0"));
});

test("a published package with the name of the Bun root does not decide for the root", async (context) => {
  const manifest = { name: "is-odd", dependencies: { "is-number": "*" } };
  const lock = BUN_LOCK.replace('"":{"name":"root"}', `"":${JSON.stringify(manifest)}`);
  const workspace = await discoverFixture(context, { lock: ["bun.lock", lock], root: manifest });
  const owner = workspace.packages.find((record) => record.name === "is-odd")!;
  assert.deepEqual(selectPackageInstallCandidates(workspace, owner, "is-number").externalInstances, [{ version: "7.0.0", locator: "bun:is-number@7.0.0" }]);
});

test("Bun reads the default catalog from either field", async (context) => {
  const { workspaces: { packages, catalog }, overrides } = BUN_ROOT;
  const root = { overrides, workspaces: { packages, catalogs: { default: catalog } } };
  assert.deepEqual(await selectBun(context, root, "@fx/app", "is-number"), placed("bun:is-number@7.0.0"));
  const both = { overrides, workspaces: { packages, catalog, catalogs: { default: { other: "1.0.0" } } } };
  assert.deepEqual(await selectBun(context, both, "@fx/app", "is-number"), placed("bun:is-number@7.0.0"));
});

test("an override stands in for an entry that the Bun catalog lacks", async (context) => {
  const app = { dependencies: { ms: "catalog:" } };
  const lock = ["bun.lock", BUN_LOCK.replace('"ms":"^2.1.0"', '"ms":"catalog:"')] as const;
  const select = (overrides: Manifest) => selectBun(context, { workspaces: BUN_ROOT.workspaces, overrides }, "@fx/app", "ms", { lock, app });
  assert.deepEqual(await select({ ms: "2.0.0" }), placed("bun:ms@2.0.0", OVERRIDDEN));
  for (const overrides of [{}, { "ms@^2": "2.0.0" }, { ms: "catalog:" }]) {
    assert.notEqual((await select(overrides)).precision, "exact", JSON.stringify(overrides));
  }
});

test("Bun does not take an install from before a change of the root manifest", async (context) => {
  const { workspaces, overrides } = BUN_ROOT;
  const changes = [
    ["is-number", { overrides, workspaces: { ...workspaces, catalog: { "is-number": "^6.0.0" } } }],
    ["is-number", { overrides, workspaces: ["packages/*"] }],
    ["ms", { workspaces }],
    ["ms", { workspaces, overrides: { ms: "2.0.1" } }],
    ["ms", { workspaces: { ...workspaces, catalog: { ...workspaces.catalog, ms: "2.0.1" } }, overrides: { ms: "catalog:" } }],
    // The catalog lacks the package.
    ["ms", { workspaces, overrides: { ms: "catalog:" } }],
    ["ms", { workspaces, overrides: { ms: "catalog:old" } }],
    ["is-number", { overrides, workspaces: { ...workspaces, catalog: undefined, catalogs: { default: { "is-number": "^6.0.0" } } } }],
    // Bun does not read `resolutions` beside `overrides`.
    ["ms", { workspaces, overrides: {}, resolutions: { ms: "2.0.0" } }],
  ] as const;
  for (const [name, root] of changes) {
    assert.notEqual((await selectBun(context, root, "@fx/app", name)).precision, "exact", `${name} ${JSON.stringify(root)}`);
  }
});

test("Bun keeps an install inside the range unless an override for the importer rules it out", async (context) => {
  const { workspaces } = BUN_ROOT;
  for (const root of [
    { overrides: { "is-odd": "3.0.0" } }, { overrides: { "is-odd@^3": "3.0.0" } }, { overrides: { "@fx/app": { "is-odd": "3.0.0" } } },
    { overrides: { "@fx/app@1>is-odd": "3.0.0" } }, { resolutions: { "@fx/app/is-odd": "3.0.0" } }, { resolutions: { "**/is-odd": "3.0.0" } },
  ]) {
    assert.doesNotMatch((await selectBun(context, { workspaces, ...root }, "@fx/app", "is-odd")).reason ?? "", /from_lockfile/u, JSON.stringify(root));
  }
  for (const root of [
    { overrides: { "is-odd@^2": "2.0.0" } }, { overrides: { "@fx/lib": { "is-odd": "3.0.0" } } }, { overrides: { "@fx/lib>is-odd": "3.0.0" } },
    { resolutions: { "@fx/lib/is-odd": "3.0.0" } }, { overrides: { "@fx/app@2": { "is-odd": "3.0.0" } } },
    { overrides: { "@fx/lib": { "@fx/app": { "is-odd": "3.0.0" } } } }, { resolutions: { "@fx/lib/@fx/app/is-odd": "3.0.0" } },
    // Bun warns about a reference to a dependency that the root does not declare, and ignores it.
    { overrides: { "is-odd": "$is-odd" } },
  ]) {
    assert.deepEqual(await selectBun(context, { workspaces, ...root }, "@fx/app", "is-odd"), placed("bun:is-odd@3.0.1"), JSON.stringify(root));
  }
});

test("Bun reads the forms of an override that npm, pnpm, and Yarn write", async (context) => {
  const { workspaces } = BUN_ROOT;
  for (const root of [
    { overrides: { "ms@^2": "2.0.0" } }, { overrides: { "@fx/app>ms": "2.0.0" } }, { overrides: { "@fx/app@1>ms@>=2": "2.0.0" } },
    { overrides: { "@fx/app": { ms: "2.0.0" } } },
    { resolutions: { ms: "2.0.0" } }, { resolutions: { "**/ms": "2.0.0" } }, { resolutions: { "@fx/app/ms": "2.0.0" } },
  ]) {
    assert.deepEqual(await selectBun(context, { workspaces, ...root }, "@fx/app", "ms"), placed("bun:ms@2.0.0", OVERRIDDEN), JSON.stringify(root));
  }
});

/** Entries in the form that Yarn 4.19.0 writes, without the checksums and the entries of the workspace packages. */
const YARN_4_LOCK = `__metadata:
  version: 10

${[
  ["is-number@npm:^6.0.0, num6@npm:is-number@^6.0.0", "6.0.0", "is-number@npm:6.0.0"],
  ["is-number@npm:^7.0.0", "7.0.0", "is-number@npm:7.0.0"],
  ["is-odd@npm:3.0.0", "3.0.0", "is-odd@npm:3.0.0"],
  ["ms@npm:2.1.3", "2.1.3", "ms@npm:2.1.3"],
  ["ms@patch:ms@npm%3A2.1.3#~/.yarn/patches/ms.patch", "2.1.3", "ms@patch:ms@npm%3A2.1.3#~/.yarn/patches/ms.patch::version=2.1.3&hash=23e5e7"],
  ["resolve@npm:^1.22.0", "1.22.14", "resolve@npm:1.22.14"],
  ["resolve@patch:resolve@npm%3A^1.22.0#optional!builtin<compat/resolve>", "1.22.14", "resolve@patch:resolve@npm%3A1.22.14#optional!builtin<compat/resolve>::version=1.22.14&hash=9bd1a5"],
  ["@luca/flag@jsr:^1.0.0", "1.0.1", "@luca/flag@jsr:1.0.1"],
  ["@luca/flag@npm:@jsr/luca__flag@1.0.1", "1.0.1", "@jsr/luca__flag@npm:1.0.1"],
].map(([key, version, resolution]) => `"${key}":\n  version: ${version}\n  resolution: "${resolution}"\n  languageName: node\n  linkType: hard\n`).join("\n")}`;
const YARNRC = "nodeLinker: node-modules\ncatalog:\n  # The current one.\n  is-number: ^7.0.0 # stable\n\ncatalogs:\n  old:\n    \"is-number\": '^6.0.0'\n";
const YARN_ROOT = { resolutions: { "ms@npm:^2.1.0": "patch:ms@npm%3A2.1.3#~/.yarn/patches/ms.patch", "is-odd": "3.0.0" } };
const YARN_APP = {
  dependencies: {
    "is-number": "catalog:", "is-odd": "^3.0.1", ms: "^2.1.0", num6: "npm:is-number@^6.0.0", resolve: "^1.22.0", "@luca/flag": "jsr:^1.0.0",
  },
};

interface YarnCase {
  settings?: string;
  root?: Manifest;
  app?: Manifest;
  lock?: string;
  unlisted?: string | undefined;
}

async function selectYarn(context: TestContext, name: string, { settings = YARNRC, root = YARN_ROOT, app = YARN_APP, lock = YARN_4_LOCK, unlisted }: YarnCase = {}) {
  const settingsFile = [".yarnrc.yml", settings] as const;
  const workspace = await discoverFixture(context, { lock: ["yarn.lock", lock], root, app, settings: settingsFile, unlisted });
  const owner = workspace.packages.find((record) => record.relativePath === "packages/app")!;
  const { externalInstances, ...selection } = selectPackageInstallCandidates(workspace, owner, name);
  return { ...selection, externalInstances: externalInstances.map(({ locator }) => locator) };
}

test("Yarn takes the entry of yarn.lock that the range leads to", async (context) => {
  const expected = [
    ["is-number", placed("yarn:is-number@7.0.0#resolution:is-number@npm:7.0.0")],
    ["is-odd", placed("yarn:is-odd@3.0.0#resolution:is-odd@npm:3.0.0", OVERRIDDEN)],
    ["ms", placed("yarn:ms@2.1.3#resolution:ms@patch:ms@npm%3A2.1.3#~/.yarn/patches/ms.patch::version=2.1.3&hash=23e5e7")],
    ["num6", placed("yarn:num6@6.0.0#resolution:is-number@npm:6.0.0")],
    ["resolve", placed("yarn:resolve@1.22.14#resolution:resolve@patch:resolve@npm%3A1.22.14#optional!builtin<compat/resolve>::version=1.22.14&hash=9bd1a5")],
    ["@luca/flag", placed("yarn:@luca/flag@1.0.1#resolution:@luca/flag@jsr:1.0.1")],
  ] as const;
  for (const [name, selection] of expected) assert.deepEqual(await selectYarn(context, name), selection, name);
  const settings = "catalog:\n  is-number: ^7.0.0\ncatalogs:\n  default:\n    is-number: ^6.0.0\n";
  for (const [range, version] of [["catalog:", "7.0.0"], ["catalog:default", "6.0.0"]]) {
    const selection = await selectYarn(context, "is-number", { settings, app: { dependencies: { "is-number": range } } });
    assert.deepEqual(selection, placed(`yarn:is-number@${version}#resolution:is-number@npm:${version}`), range);
  }
  const spelled = await selectYarn(context, "is-odd", { app: { dependencies: { "is-odd": "npm:^3.0.1" } } });
  assert.deepEqual(spelled, placed("yarn:is-odd@3.0.0#resolution:is-odd@npm:3.0.0", OVERRIDDEN));
  const old = await selectYarn(context, "is-number", { app: { dependencies: { "is-number": "catalog:old" } } });
  assert.deepEqual(old, placed("yarn:is-number@6.0.0#resolution:is-number@npm:6.0.0"));
  // Yarn 4.19.0 installs what `devDependencies` say.
  const both = { dependencies: { "is-number": "^6.0.0" }, devDependencies: { "is-number": "^7.0.0" } };
  assert.deepEqual(await selectYarn(context, "is-number", { app: both }), placed("yarn:is-number@7.0.0#resolution:is-number@npm:7.0.0"));
});

/** In the form of Yarn 6.0.0, which leaves the workspace packages out. */
const YARN_6_LOCK = JSON.stringify({
  __metadata: { version: 13 },
  entries: Object.fromEntries([
    ["ms@npm:^2.0.0, ms@npm:^2.1.0", "ms@npm:2.1.3", "2.1.3"],
    ["ms@npm:^1.0.0", "ms@npm:1.0.0", "1.0.0"],
    ["num6@npm:is-number@^6.0.0", "is-number@npm:6.0.0", "6.0.0"],
    ["resolve@npm:^1.20.0", "resolve@npm:1.22.11", "1.22.11"],
    ["resolve@patch:resolve%40npm%3A%5E1.20.0#<builtin>", "resolve@patch:resolve%40npm%3A1.22.11#<builtin>&checksum=85ea", "1.22.11"],
    ["odd@patch:odd%40npm%3A1.0.0#./odd.patch::parent=@fx/app@workspace:@fx/app", "odd@patch:odd%40npm%3A1.0.0#./odd.patch&checksum=1234::parent=@fx/app@workspace:@fx/app", "1.0.0"],
    ["odd@patch:odd%40npm%3A1.0.0#./odd.patch::parent=other@workspace:other", "odd@patch:odd%40npm%3A1.0.0#./odd.patch&checksum=5678::parent=other@workspace:other", "1.0.0"],
    ["archive@file:archive.tgz::parent=root@workspace:root", "archive@file:archive.tgz#5ac1::parent=root@workspace:root", "0.0.0"],
  ].map(([key, resolution, version]) => [key, { checksum: null, resolution: { resolution, version } }])),
}, null, 2);

test("Yarn takes the entry of a yarn.lock in JSON that the range leads to", async (context) => {
  const dependencies = { ms: "^2.1.0", num6: "npm:is-number@^6.0.0", resolve: "^1.20.0", odd: "patch:odd@npm%3A1.0.0#./odd.patch" };
  const fixture = { lock: YARN_6_LOCK, root: {}, app: { name: "@fx/app", dependencies } };
  for (const [name, locator] of [
    ["ms", "yarn:ms@2.1.3#resolution:ms@npm:2.1.3"],
    ["num6", "yarn:num6@6.0.0#resolution:is-number@npm:6.0.0"],
    ["resolve", "yarn:resolve@1.22.11#resolution:resolve@patch:resolve%40npm%3A1.22.11#<builtin>&checksum=85ea"],
    ["odd", "yarn:odd@1.0.0#resolution:odd@patch:odd%40npm%3A1.0.0#./odd.patch&checksum=1234::parent=@fx/app@workspace:@fx/app"],
  ] as const) assert.deepEqual(await selectYarn(context, name, fixture), placed(locator), name);
  const workspace = await discoverFixture(context, { lock: ["yarn.lock", YARN_6_LOCK] });
  assert.deepEqual(workspace.issues, []);
  assert.equal(workspace.scopes[0]!.lockInstances.has("archive"), false);
  const islands = JSON.stringify({ ...JSON.parse(YARN_6_LOCK), islands: { web: { entries: {} } } });
  const partial = await discoverFixture(context, { lock: ["yarn.lock", islands] });
  assert.deepEqual(partial.issues.map(({ code, path: file }) => [code, file]), [["web.lockfile_unsupported", "yarn.lock"]]);
});

test("Yarn takes no entry when the catalog, the resolutions, or the lockfile lack the range", async (context) => {
  const cases: [string, YarnCase][] = [
    ["is-number", { settings: "" }],
    ["is-number", { unlisted: ".yarnrc.yml" }],
    ["is-number", { settings: "catalog:\n  is-number: ^8.0.0\n" }],
    ["is-number", { settings: "catalog: { is-number: ^7.0.0 }\n" }],
    ["is-odd", { root: {} }],
    ["is-odd", { root: { resolutions: { "is-odd": "3.1.0" } } }],
    // Yarn matches the pattern before it reads the catalog, and that range has no entry here.
    ["is-odd", { app: { dependencies: { "is-odd": "catalog:" } }, settings: "catalog:\n  is-odd: ^3.0.1\n", root: { resolutions: { "is-odd@npm:^3.0.1": "3.0.0" } } }],
    // Before Yarn 4, only the same text matches.
    ["is-odd", { root: { resolutions: { "is-odd@npm:^3.0.1": "3.0.0" } }, lock: YARN_4_LOCK.replace("version: 10", "version: 6") }],
    // Yarn names a package without a name after its directory and a hash.
    ["is-odd", { root: { resolutions: { "app/is-odd": "3.0.0" } }, app: { name: undefined, dependencies: { "is-odd": "^3.0.1" } } }],
    // Only for the dependency of another package, or for another range.
    ["is-odd", { root: { resolutions: { "other/is-odd": "3.0.0" } } }],
    ["is-odd", { root: { resolutions: { "is-odd@npm:^2.0.0": "3.0.0" } } }],
    // Yarn 4.19.0 warns about the glob and ignores it.
    ["is-odd", { root: { resolutions: { "**/is-odd": "3.0.0" } } }],
  ];
  for (const [name, change] of cases) {
    assert.notEqual((await selectYarn(context, name, change)).precision, "exact", `${name} ${JSON.stringify(change)}`);
  }
});

test("Yarn applies a resolution for the importer, and the first one that matches", async (context) => {
  for (const resolutions of [
    { "@fx/app/is-odd": "3.0.0" }, { "@fx/app/is-odd@npm:^3.0.1": "3.0.0" }, { "is-odd@^3.0.1": "npm:3.0.0" }, { "is-odd": "3.0.0", "@fx/app/is-odd": "3.1.0" },
  ]) {
    const selection = await selectYarn(context, "is-odd", { root: { resolutions } });
    assert.deepEqual(selection, placed("yarn:is-odd@3.0.0#resolution:is-odd@npm:3.0.0", OVERRIDDEN), JSON.stringify(resolutions));
  }
});

test("Yarn ignores a resolution that it cannot parse", async (context) => {
  // Yarn 4.19.0 and 3.8.7 warn about these, or take them for another package.
  const ignored: Manifest[] = [
    { "@fx/app@workspace:packages/app/is-odd": "2.0.0" }, { "@fx/app/is-odd@patch:is-odd@npm%3A3.0.1#./b.patch": "2.0.0" },
    { "is-odd@patch:is-odd@npm%3A3.0.1#./b.patch": "2.0.0" }, { "x@patch:x@npm%3A1.0.0#./is-odd@3.0.1/x.patch": "2.0.0" },
    { "@fx/is-odd": "2.0.0" }, { "is-odd-x": "2.0.0" }, { "*/is-odd": "2.0.0" }, { "**/is-odd": "2.0.0" }, { "@fx/app/is-odd": 2 },
  ];
  for (const resolutions of ignored) {
    const selection = await selectYarn(context, "is-odd", { root: { resolutions: { ...resolutions, "is-odd": "3.0.0" } } });
    assert.deepEqual(selection, placed("yarn:is-odd@3.0.0#resolution:is-odd@npm:3.0.0", OVERRIDDEN), JSON.stringify(resolutions));
  }
});

test("Yarn applies a resolution for the directory of the importer", async (context) => {
  const select = async (pattern: string, name: string | null | undefined = "@fx/app") => {
    const root = { workspaces: ["app"], resolutions: { [pattern]: "3.0.0" } };
    const settings = ["app/package.json", JSON.stringify({ name, version: "1.0.0", dependencies: { "is-odd": "^3.0.1" } })] as const;
    const workspace = await discoverFixture(context, { lock: ["yarn.lock", YARN_4_LOCK], root, settings });
    return selectPackageInstallCandidates(workspace, workspace.packages.find((record) => record.relativePath === "app")!, "is-odd").reason;
  };
  for (const pattern of ["@fx/app@workspace:app/is-odd", "@fx/app@workspace:app/is-odd@^3.0.1"]) assert.equal(await select(pattern), OVERRIDDEN, pattern);
  // Yarn names a package without a name after its directory and a hash.
  for (const pattern of ["app-f43f79@workspace:app/is-odd", "app-f43f79/is-odd"]) {
    for (const name of ["", null]) assert.equal(await select(pattern, name), OVERRIDDEN, `${pattern} ${name}`);
  }
  for (const pattern of ["app@workspace:app/is-odd", "@fx/app@workspace:app/is-odd", "app/is-odd"]) assert.notEqual(await select(pattern, null), OVERRIDDEN, pattern);
  for (const pattern of ["app-f43f79@workspace:app/is-odd", "@fx/app@workspace:other/is-odd", "@fx/app@1.0.0/is-odd", "@fx/app@workspace:^/is-odd"]) {
    assert.notEqual(await select(pattern), OVERRIDDEN, pattern);
  }
});

test("Yarn takes no entry with a version that the range rejects", async (context) => {
  const lock = YARN_4_LOCK.replace("version: 3.0.0\n", "version: 4.0.0\n");
  const cases: YarnCase[] = [
    { app: { dependencies: { "is-odd": "3.0.0" } }, root: {} }, { root: YARN_ROOT },
    { app: { dependencies: { "is-odd": "catalog:" } }, root: {}, settings: "catalog:\n  is-odd: 3.0.0\n" },
  ];
  for (const change of cases) {
    assert.match((await selectYarn(context, "is-odd", change)).reason ?? "", /from_lockfile/u);
    assert.notEqual((await selectYarn(context, "is-odd", { ...change, lock })).precision, "exact", JSON.stringify(change));
  }
});

test("Yarn starts the path of a patch from the package that declares it", async (context) => {
  const patch = "patch:ms@npm%3A2.1.3#./ms.patch";
  const locked = (origin: string) => (
    `${YARN_4_LOCK}\n"ms@${patch}::locator=${origin}":\n  version: 2.1.3\n  resolution: "ms@${patch}::version=2.1.3&hash=fcccb7&locator=${origin}"\n`
  );
  const [app, other, root] = ["%40fx%2Fapp%40workspace%3Apackages%2Fapp", "other%40workspace%3Apackages%2Fother", "root-workspace-0b6124%40workspace%3A."];
  const declaring = { root: {}, app: { dependencies: { ms: patch } } };
  const resolving = { root: { resolutions: { ms: patch } } };
  const cataloged = { root: {}, app: { dependencies: { ms: "catalog:" } }, settings: `catalog:\n  ms: "${patch}"\n` };
  for (const [change, origin, isInstalled] of [
    [declaring, app, true], [declaring, other, false], [declaring, root, false], [resolving, root, true], [resolving, app, false],
    [cataloged, root, true], [cataloged, app, false],
  ] as const) {
    const { reason } = await selectYarn(context, "ms", { ...change, lock: locked(origin!) });
    assert.equal(/from_lockfile/u.test(reason ?? ""), isInstalled, `${JSON.stringify(change)} ${origin}`);
  }
});

test("Yarn 1 takes the entry of the declared range", async (context) => {
  const lock = '# yarn lockfile v1\n\n\n"@fx/ext@^1.0.0", "@fx/ext@~1.2.0":\n  version "1.2.0"\n  resolved "https://registry.example/ext-1.2.0.tgz"\n\n"@fx/ext@^1.1.0":\n  version "1.3.0"\n  resolved "https://registry.example/ext-1.3.0.tgz"\n';
  const selection = await selectYarn(context, "@fx/ext", { lock, app: { dependencies: { "@fx/ext": "^1.0.0" } } });
  assert.deepEqual(selection, placed("yarn:@fx/ext@1.2.0#resolved:https://registry.example/ext-1.2.0.tgz"));
  // Yarn 1 does not match this pattern, and lists the range beside the version where one does match.
  const app = { dependencies: { "@fx/ext": "^1.0.0" } };
  for (const pattern of ["@fx/app/@fx/ext", "@fx/app/**/@fx/ext", "**/other/@fx/ext", "**/other/**/@fx/ext", "**/other*/@fx/ext"]) {
    assert.deepEqual(await selectYarn(context, "@fx/ext", { lock, app, root: { resolutions: { [pattern]: "1.3.0" } } }), selection, pattern);
  }
  // Yarn 1 does not read a reference.
  assert.deepEqual(await selectYarn(context, "@fx/ext", { lock, app, root: { resolutions: { "@fx/ext": "$@fx/ext" } } }), selection);
  // The lockfile is older than these.
  for (const pattern of ["@fx/ext", "**/@fx/ext", "**/@fx/app/@fx/ext", "**/@fx/a*/@fx/ext"]) {
    const { reason } = await selectYarn(context, "@fx/ext", { lock, app, root: { resolutions: { [pattern]: "1.3.0" } } });
    assert.doesNotMatch(reason ?? "", /from_lockfile/u, pattern);
  }
  // A resolution leads out of the declared range only while the manifest has it.
  const pinned = lock.replace('"@fx/ext@^1.1.0":', '"@fx/ext@^1.1.0", "@fx/ext@^2.0.0":');
  const outside = { lock: pinned, app: { dependencies: { "@fx/ext": "^2.0.0" } } };
  const override = placed("yarn:@fx/ext@1.3.0#resolved:https://registry.example/ext-1.3.0.tgz", OVERRIDDEN);
  assert.deepEqual(await selectYarn(context, "@fx/ext", { ...outside, root: { resolutions: { "**/@fx/ext": "1.3.0" } } }), override);
  assert.notEqual((await selectYarn(context, "@fx/ext", { ...outside, root: {} })).precision, "exact");
});

test("Yarn takes no entry of a directory", async (context) => {
  // `resolved` and `resolution` name no path, because the worker cannot read one below a directory with a hyphen yet.
  const classic = '# yarn lockfile v1\n\n\n"is-odd@^3.0.1", "is-odd@file:./vendor/is-odd":\n  version "3.0.1"\n  resolved "https://registry.example/is-odd-3.0.1.tgz"\n';
  const portal = `${YARN_4_LOCK}\n"is-odd@portal:./vendor/is-odd::locator=root%40workspace%3A.":\n  version: 0.0.0-use.local\n  resolution: "is-odd@npm:0.0.0"\n`;
  const cases: YarnCase[] = [
    { lock: classic, root: { resolutions: { "is-odd": "file:./vendor/is-odd" } } },
    { lock: portal, root: { resolutions: { "is-odd": "portal:./vendor/is-odd" } } },
    { lock: portal, root: {}, app: { dependencies: { "is-odd": "catalog:" } }, settings: "catalog:\n  is-odd: portal:./vendor/is-odd\n" },
  ];
  for (const fixture of cases) {
    const { precision, externalInstances } = await selectYarn(context, "is-odd", fixture);
    assert.notEqual(precision, "exact", JSON.stringify(fixture));
    assert.doesNotMatch(externalInstances.join(), /3\.0\.1#|use\.local/u, JSON.stringify(fixture));
  }
});

test("a package without a name has the one that Yarn makes up", () => {
  // From Yarn 4.19.0.
  assert.deepEqual([".", "app", "packages/b \u00E9"].map(yarnWorkspaceName), ["root-workspace-0b6124", "app-f43f79", "b \u00E9-2bb8c6"]);
});

test("the keys of yarn.lock lead to the patch that Yarn installs", () => {
  const entries = [
    // Yarn 3.8.7
    ["resolve@npm:^1.22.0", "resolve"],
    ["resolve@patch:resolve@^1.22.0#~builtin<compat/resolve>", "patched resolve"],
    // Yarn 4.19.0, with a patch of the package under its own one
    ["typescript@npm:5.4.5", "typescript"],
    ["typescript@patch:typescript@npm%3A5.4.5#./p.patch::locator=root%40workspace%3A.", "p.patch"],
    ["typescript@patch:typescript@patch%3Atypescript@npm%253A5.4.5%23./p.patch#optional!builtin<compat/typescript>", "patched p.patch"],
    // Yarn 3.8.7, with one entry for both spellings
    ["fsevents@patch:fsevents@^2.3.0#~builtin<compat/fsevents>", "patched fsevents"],
    ["fsevents@patch:fsevents@npm%3A^2.3.0#~builtin<compat/fsevents>", "patched fsevents"],
    // Yarn 4.19.0, with the patch in `resolutions`
    ["resolve@patch:resolve@npm%3A1.22.14#./r.patch::locator=root%40workspace%3A.", "r.patch"],
    ["resolve@patch:resolve@patch%3Aresolve@npm%253A1.22.14%23./r.patch%3A%3Alocator=root%2540workspace%253A.#optional!builtin<compat/resolve>", "patched r.patch"],
    // Yarn 4.19.0, with a file of the same name in two packages
    ["ms@patch:ms@npm%3A2.1.3#./ms.patch::locator=a%40workspace%3Aa", "a"],
    ["ms@patch:ms@npm%3A2.1.3#./ms.patch::locator=b%20%C3%A9-2bb8c6%40workspace%3Ab%20%C3%A9", "b"],
    // The form of Yarn 6, with a patch of the package under its own one
    ["acorn@patch:acorn%40npm%3A8.0.0#~/a.patch", "a.patch"],
    ["resolve@patch:resolve%40patch%3Aresolve%2540npm%253A2.0.0%23.%2Fr.patch%3A%3Aparent%3Dapp%40workspace%3Aapp#<builtin>::parent=app@workspace:app", "patched relative"],
    ["acorn@patch:acorn%40patch%3Aacorn%2540npm%253A8.0.0%23~%2Fa.patch#<builtin>", "patched a.patch"],
  ] as const;
  const installs = yarnInstallsOf(entries.map(([descriptor, locator]) => [descriptor, { locator }]));
  const found = (name: string, range: string, origin: string) => (
    yarnInstallDescriptors(name, { range, origin }).map((descriptor) => installs.get(descriptor)?.locator).find((locator) => locator !== undefined)
  );
  assert.equal(found("resolve", "^1.22.0", "."), "patched resolve");
  assert.equal(found("fsevents", "^2.3.0", "."), "patched fsevents");
  assert.equal(found("typescript", "5.4.5", "."), "typescript");
  // For every package, Yarn starts the path of a patch below its own one from the root.
  for (const origin of [".", "a"]) assert.equal(found("typescript", "patch:typescript@npm%3A5.4.5#./p.patch", origin), "patched p.patch");
  assert.equal(found("resolve", "patch:resolve@npm%3A1.22.14#./r.patch", "."), "patched r.patch");
  const placed = withParentDirectories(installs, new Map([["app", "packages/app"]]));
  const relative = { range: "patch:resolve@npm%3A2.0.0#./r.patch", origin: "packages/app" };
  assert.equal(yarnInstallDescriptors("resolve", relative).flatMap((key) => placed.get(key)?.locator ?? [])[0], "patched relative");
  // A lone surrogate cannot be encoded.
  assert.equal(found("acorn", "patch:acorn@npm%3A8.0.0\uD800#./a.patch", "."), undefined);
  for (const quoted of ["acorn%40npm%3A8.0.0", "acorn@npm%3A8.0.0"]) assert.equal(found("acorn", `patch:${quoted}#~/a.patch`, "."), "patched a.patch");
  // Yarn 4.19.0 names a package without a name after its directory.
  for (const [origin, locator] of [["a", "a"], ["b \u00E9", "b"], ["c", undefined], [".", undefined]] as const) {
    assert.equal(found("ms", "patch:ms@npm%3A2.1.3#./ms.patch", origin), locator, origin);
  }
});

test("an override for one importer follows its manifest, not the lockfile", async (context) => {
  const { workspaces } = BUN_ROOT;
  const select = (app: Manifest, overrides: Manifest) => (
    selectBun(context, { workspaces, overrides }, "@fx/app", "ms", { app: { ...BUN_PACKAGES.app, ...app } })
  );
  const overridden = placed("bun:ms@2.0.0", OVERRIDDEN);
  assert.deepEqual(await select({}, { "@fx/app@1>ms": "2.0.0" }), overridden);
  assert.deepEqual(await select({ version: undefined }, { "@fx/app>ms": "2.0.0" }), overridden);
  // `undefined` leaves the version out.
  for (const version of ["2.0.0", undefined]) {
    assert.notEqual((await select({ version }, { "@fx/app@1>ms": "2.0.0" })).precision, "exact", version);
  }
  const lock = npmLock({ "node_modules/@fx/lib": { version: "2.0.0" } });
  const root = { overrides: { "@fx/app": { "@fx/lib": "2.0.0" } } };
  const renamed = await discoverFixture(context, { lock, root, app: { ...APP, name: "@fx/renamed" } });
  const owner = renamed.packages.find(({ name }) => name === "@fx/renamed")!;
  assert.notEqual(selectPackageInstallCandidates(renamed, owner, "@fx/lib").precision, "exact");
});

test("a link from before a change of the declaration does not stand for the new one", async (context) => {
  const ranges = [
    "npm:@other/lib@^1.0.0", "github:other/lib", "https://example.test/lib.tgz", "latest",
    ">= 2.0.0", "2.0.0 - 3.0.0", ">1", "^2", "~2.1", "npm:^2.0.0",
  ];
  for (const lock of [npmLock({}), bunLock("")]) {
    for (const range of ranges) {
      for (const app of [
        { dependencies: { "@fx/lib": range } },
        // npm installs the development range, not the peer range.
        { peerDependencies: { "@fx/lib": "^1.0.0" }, devDependencies: { "@fx/lib": range } },
      ]) {
        const selection = await selectLib(context, { lock, app });
        assert.equal(selection.externalInstances.length, 1, `${JSON.stringify(app)}\n${lock[1]}`);
        assert.notEqual(selection.precision, "exact", `${JSON.stringify(app)}\n${lock[1]}`);
      }
    }
  }
});

test("a link settles any range that the lockfile was written for", async (context) => {
  for (const app of [
    { dependencies: { "@fx/lib": "latest" } },
    { dependencies: { "@fx/lib": ">= 1.0.0" } },
    { devDependencies: { "@fx/lib": "^1" }, peerDependencies: { "@fx/lib": "*" } },
  ]) {
    for (const lock of [npmLock({}, {}, app), bunLock("", app)]) assert.deepEqual(await selectLib(context, { lock, app }), LINKED, lock[1]);
  }
});

test("a Yarn range that another package declares does not settle a peer", async (context) => {
  const selection = await selectLib(context, { lock: yarnLock(YARN_RANGES), app: { peerDependencies: { "@fx/lib": "^1.0.0" } } });
  assert.deepEqual(selection.workspacePackages, ["packages/lib"]);
  assert.equal(selection.externalInstances.length, 1);
  assert.equal(selection.reason, "workspace_and_external_package_candidates");
});

test("a long key in yarn.lock starts its own entry", async (context) => {
  const others = Array.from({ length: 60 }, (_, index) => `@fx/lib@npm:~1.0.${index}`).join(", ");
  const entry = (ranges: string) => yarnLock("placeholder", "")[1].replace('"placeholder":', `? "${ranges}"\n:`).replace(/^__metadata:[\s\S]*?\n\n/u, "\n");
  const [name, header] = yarnLock("@fx/other@workspace:packages/other");
  assert.deepEqual(await selectLib(context, { lock: [name, header + entry(`@fx/lib@npm:^1.0.0, ${others}, @fx/lib@workspace:packages/lib`)] }), LINKED);
  // The entry before it installs another version for the range.
  const external = YARN_EXTERNAL.replaceAll("^1.5.0", "^1.0.0");
  const selection = await selectLib(context, { lock: [name, `__metadata:\n  version: 10\n${external}${entry(`${others}, @fx/lib@workspace:packages/lib`)}`] });
  assert.equal(selection.externalInstances.length, 1);
  assert.notEqual(selection.precision, "exact");
});

test("Yarn installs the development range of a package that is also a peer", async (context) => {
  const app = { peerDependencies: { "@fx/lib": "*" }, devDependencies: { "@fx/lib": "^1.0.0" } };
  assert.deepEqual(await selectLib(context, { lock: yarnLock(YARN_RANGES), app }), LINKED);
});

test("a root override or a catalog can change what the lockfile was written for", async (context) => {
  const catalog = { dependencies: { "@fx/lib": "catalog:" } };
  const cases: WorkspaceFixture[] = [
    { lock: npmLock({}), root: { overrides: { "@fx/lib": "1.5.0" } } },
    { lock: npmLock({}), root: { overrides: { "@fx/app": { "@fx/lib@^1.0.0": "1.5.0" } } } },
    { lock: bunLock(""), root: { overrides: { "@fx/lib": "1.5.0" } } },
    { lock: bunLock(""), root: { resolutions: { "@fx/lib": "1.5.0" } } },
    { lock: bunLock(""), root: { overrides: { "@fx/app>@fx/lib": "1.5.0" } } },
    { lock: bunLock(""), root: { overrides: { "@fx/app@1>@fx/lib@^1": "1.5.0" } }, directory: "nested" },
    { lock: bunLock("", catalog), app: catalog, root: { catalog: { "@fx/lib": "^2.0.0" } } },
  ];
  for (const fixture of cases) {
    const selection = await selectLib(context, fixture);
    assert.equal(selection.externalInstances.length, 1, JSON.stringify(fixture));
    assert.notEqual(selection.precision, "exact", JSON.stringify(fixture));
  }
  assert.deepEqual(await selectLib(context, { lock: npmLock({}), root: { overrides: { "@fx/library": "1.0.0" } } }), LINKED);
});

test("deep overrides do not stop the discovery", async (context) => {
  const depth = 50_000;
  const overrides = `${'{"a":'.repeat(depth)}{}${"}".repeat(depth)}`;
  // Replaces the root manifest, because `JSON.stringify` cannot write this depth.
  const workspace = await discoverFixture(context, { lock: ["package.json", `{"name":"root","workspaces":["packages/*"],"overrides":${overrides}}`] });
  assert.deepEqual(workspace.packages.map(({ name }) => name).sort(), ["@fx/app", "@fx/lib", "root"]);
});

test("an entry of bun.lock without a name does not hide the links of the others", async (context) => {
  for (const entry of ['[{"toString":null}]', '[["@fx/lib@workspace:packages/other"]]', "[]", "null"]) {
    const selection = await selectLib(context, { lock: bunLock(`"@fx/lib": ["@fx/lib@workspace:packages/lib"], "bad": ${entry}`) });
    assert.deepEqual(selection, LINKED, entry);
  }
});

test("Yarn resolutions of the package keep both candidates", async (context) => {
  const lock = yarnLock(YARN_RANGES, YARN_EXTERNAL);
  for (const pattern of ["@fx/lib", "@fx/app/@fx/lib", "**/@fx/lib", "@fx/lib@npm:^1.0.0"]) {
    const selection = await selectLib(context, { lock, root: { resolutions: { [pattern]: "npm:1.5.0" } } });
    assert.deepEqual(selection.workspacePackages, ["packages/lib"], pattern);
    assert.equal(selection.externalInstances.length, 1, pattern);
    assert.equal(selection.reason, "workspace_and_external_package_candidates", pattern);
  }
  assert.deepEqual(await selectLib(context, { lock, root: { resolutions: { "@fx/library": "1.0.0" } } }), LINKED);
});

test("a workspace range without a lockfile keeps both candidates", async (context) => {
  const selection = await selectLib(context, {});
  assert.deepEqual(selection.workspacePackages, ["packages/lib"]);
  assert.deepEqual(selection.externalInstances, ["npm:@fx/lib@^1.0.0"]);
  assert.equal(selection.precision, "overapprox");
});

test("a stale link does not select a package that the declared range rejects", async (context) => {
  for (const lock of [npmLock({}), bunLock(""), yarnLock("@fx/lib@npm:^2.0.0, @fx/lib@workspace:packages/lib")]) {
    const selection = await selectLib(context, { lock, app: { dependencies: { "@fx/lib": "^2.0.0" } } });
    assert.deepEqual(selection.workspacePackages, [], lock[1]);
    assert.equal(selection.externalInstances.length, 1, lock[1]);
  }
});

test("a link does not select a package whose version changed after the lockfile was written", async (context) => {
  // The worker cannot tell the last ones from versions that fit.
  for (const [range, version] of [["^1.0.0", "2.0.0"], ["^1", "2.0.0"], ["^1.0.0", "2.0.0-beta.1"], ["1.0.0 - 1.9.0", "2.0.0"], [">1", "1.5.0"], ["^1", "1.1.0-beta.1"], ["1.x", "1.1.0-beta.1"]] as const) {
    const app = { dependencies: { "@fx/lib": range } };
    for (const lock of [npmLock({}, {}, app), bunLock("", app)]) {
      const selection = await selectLib(context, { lock, app, lib: { version } });
      assert.equal(selection.externalInstances.length, 1, `${range}\n${lock[1]}`);
      assert.notEqual(selection.precision, "exact", `${range}\n${lock[1]}`);
    }
  }
});

test("a change of the link changes the lockfile facts that the selection read", async (context) => {
  const projectionOf = async (lock: readonly [string, string]) => {
    const workspace = await discoverFixture(context, { lock });
    const owner = workspace.packages.find((record) => record.name === "@fx/app")!;
    selectPackageInstallCandidates(workspace, owner, "@fx/lib");
    return workspace.lockfileReads.projection(workspace.lockfileReads.reads());
  };
  const linked = await projectionOf(npmLock({}));
  const unrelated = await projectionOf(npmLock({ "node_modules/ms": { version: "2.1.3" } }));
  const nearer = await projectionOf(npmLock({ "packages/app/node_modules/@fx/lib": { version: "1.5.0" } }));
  assert.equal(unrelated, linked);
  assert.notEqual(nearer, linked);
});
