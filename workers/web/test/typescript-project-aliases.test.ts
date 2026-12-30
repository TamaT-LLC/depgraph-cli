import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { ModuleResolver, type RawDependency } from "../src/imports";
import { discoverWorkspace, owningPackage } from "../src/workspace";

type Contents = Record<string, string | Record<string, unknown>>;

const PACKAGE = { name: "app", version: "1.0.0" };

function importOf(specifier: string): RawDependency {
  return {
    kind: "import",
    edgeKind: "imports",
    specifier,
    literal: true,
    typeOnly: false,
    evidence: { kind: "source", extractor: "test", extractor_version: "1", path: "main.ts", start_line: 1, start_column: 1, end_line: 1, end_column: 1 },
  };
}

function aliasTo(directory: string): Record<string, unknown> {
  return { paths: { "@/*": [`${directory}/*`] } };
}

async function resolverFor(context: TestContext, contents: Contents) {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-project-aliases-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files = Object.keys(contents).map((relative) => path.join(root, relative));
  for (const [index, content] of Object.values(contents).entries()) {
    await mkdir(path.dirname(files[index]!), { recursive: true });
    await writeFile(files[index]!, typeof content === "string" ? content : JSON.stringify(content));
  }
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  /** The status and the repository-relative files that an import in the source leads to. */
  const resolve = async (source: string, specifier: string): Promise<string[]> => {
    const file = path.join(root, source);
    const { status, targets } = await resolver.resolve(importOf(specifier), file, owningPackage(workspace, file));
    return [status, ...targets.flatMap((target) => target.kind === "file" ? [path.relative(root, target.absolutePath)] : [])];
  };
  return { root, workspace, resolver, resolve };
}

test("a file uses the path aliases of the referenced project that contains it", async (context) => {
  const { resolver, resolve, root } = await resolverFor(context, {
    "package.json": PACKAGE,
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.app.json" }, { path: "./tsconfig.node.json" }, { path: "./e2e" }] },
    "tsconfig.app.json": { compilerOptions: { composite: true, ...aliasTo("./src") }, include: ["src/**/*"], exclude: ["src/**/*.spec.ts"] },
    "tsconfig.node.json": { compilerOptions: { composite: true }, include: ["vite.config.*"] },
    "e2e/tsconfig.json": { compilerOptions: aliasTo("./support") },
    "src/x.ts": "export {};",
    "src/main.ts": "export {};",
    "src/main.spec.ts": "export {};",
    "e2e/support/x.ts": "export {};",
    "e2e/main.ts": "export {};",
    "vite.config.ts": "export {};",
  });
  assert.deepEqual(await resolve("src/main.ts", "@/x"), ["resolved", "src/x.ts"]);
  assert.deepEqual(await resolve("e2e/main.ts", "@/x"), ["resolved", "e2e/support/x.ts"]);
  // No project with the alias contains these files. The spec is in the same directory as a file that has it.
  for (const source of ["src/main.spec.ts", "vite.config.ts"]) {
    const [status, ...targets] = await resolve(source, "@/x");
    assert.notEqual(status, "resolved", source);
    assert.deepEqual(targets, [], source);
  }
  assert.deepEqual([...resolver.configIssues()], []);
  // The compiler gets an exact path only for a specifier that means one file everywhere.
  const pathsFor = (...sources: string[]) => resolver.typeScriptStaticConfig(sources.map((source) => (
    { sourceFile: path.join(root, source), specifier: "@/x" }
  ))).paths;
  assert.deepEqual(pathsFor("src/main.ts"), { "@/x": ["src/x.ts"] });
  assert.deepEqual(pathsFor("src/main.ts", "e2e/main.ts"), {});
});

test("a config below the package root applies to the files around it", async (context) => {
  const { resolve } = await resolverFor(context, {
    "package.json": PACKAGE,
    "tsconfig.json": { compilerOptions: aliasTo("./shared") },
    "app/tsconfig.json": { compilerOptions: aliasTo("./src") },
    "app/jsconfig.json": { compilerOptions: aliasTo("./ignored") },
    "tools/package.json": { name: "tools", version: "1.0.0" },
    "tools/main.ts": "export {};",
    "shared/x.ts": "export {};",
    "app/src/x.ts": "export {};",
    "app/src/deep/main.ts": "export {};",
    "main.ts": "export {};",
  });
  assert.deepEqual(await resolve("app/src/deep/main.ts", "@/x"), ["resolved", "app/src/x.ts"]);
  assert.deepEqual(await resolve("main.ts", "@/x"), ["resolved", "shared/x.ts"]);
  // A package without a config uses the one around it, as TypeScript does.
  assert.deepEqual(await resolve("tools/main.ts", "@/x"), ["resolved", "shared/x.ts"]);
});

test("a parent in a workspace package sets the aliases of the config that inherits it", async (context) => {
  const cases: Array<[Record<string, unknown>, string, string]> = [
    [{}, "app.json", "@repo/config/app.json"],
    [{}, "tsconfig.app.json", "@repo/config/tsconfig.app"],
    [{}, "tsconfig.json", "@repo/config"],
    [{ tsconfig: "./app.json" }, "app.json", "@repo/config"],
    [{ exports: { "./app": "./configs/app.json" } }, "configs/app.json", "@repo/config/app"],
    [{ exports: { "./decoy.json": "./configs/app.json" } }, "configs/app.json", "@repo/config/decoy.json"],
    [{ exports: "./app.json" }, "app.json", "@repo/config"],
    [{}, "app.json", "@repo\\config\\app.json"],
  ];
  for (const [manifest, file, parent] of cases) {
    const { resolver, resolve } = await resolverFor(context, {
      "package.json": { name: "root", private: true, workspaces: ["apps/*", "packages/*"] },
      "packages/config/package.json": { name: "@repo/config", version: "1.0.0", ...manifest },
      "packages/config/decoy.json": {},
      [`packages/config/${file}`]: { compilerOptions: aliasTo("${configDir}/src") },
      ...Object.fromEntries(["one", "two"].flatMap((app) => [
        [`apps/${app}/package.json`, { name: app, version: "1.0.0" }],
        [`apps/${app}/tsconfig.json`, { extends: parent }],
        [`apps/${app}/src/x.ts`, "export {};"],
        [`apps/${app}/main.ts`, "export {};"],
      ])),
    });
    for (const app of ["one", "two"]) assert.deepEqual(await resolve(`apps/${app}/main.ts`, "@/x"), ["resolved", `apps/${app}/src/x.ts`], parent);
    assert.deepEqual([...resolver.configIssues()], [], parent);
  }
});

test("an alias target is normalized after the star is replaced", async (context) => {
  const { resolve } = await resolverFor(context, {
    "package.json": PACKAGE,
    "tsconfig.json": { compilerOptions: { paths: { "~*": ["./*"], "up/*": ["./*/../x"] } } },
    "x.ts": "export {};",
    "a/x.ts": "export {};",
    "src/main.ts": "export {};",
  });
  assert.deepEqual(await resolve("src/main.ts", "~/x"), ["resolved", "x.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "up/a/b"), ["resolved", "a/x.ts"]);
});

test("rootDirs and moduleSuffixes decide which file an import leads to", async (context) => {
  const { resolver, workspace, root, resolve } = await resolverFor(context, {
    "package.json": PACKAGE,
    "base.json": { compilerOptions: { rootDirs: ["${configDir}/src", "${configDir}/generated"], moduleSuffixes: [".ios", ".native"] } },
    "tsconfig.json": { extends: "./base.json", compilerOptions: { paths: { "@/*": ["./src/*"] } } },
    "plain/tsconfig.json": {},
    "plain/main.ts": "export {};",
    "plain/button.ts": "export {};",
    "plain/button.ios.ts": "export {};",
    "src/main.ts": "export {};",
    "src/views/view.ts": "export {};",
    "src/both.ts": "export {};",
    "src/button.ts": "export {};",
    "src/button.ios.ts": "export {};",
    "src/only.native.ts": "export {};",
    "src/icon/index.ios.tsx": "export {};",
    "src/types.native.d.ts": "export {};",
    "src/logo.ios.svg": "<svg/>",
    "src/shadow.ios.ts": "export {};",
    "src/shadow/index.ts": "export {};",
    "src/lib/package.json": { main: "./main.ts" },
    "src/lib/main.ts": "export {};",
    "src/lib/main.ios.ts": "export {};",
    "src/lib/index.ios.ts": "export {};",
    "src/panel.ts": "export {};",
    "src/panel/index.ios.ts": "export {};",
    "partial/tsconfig.json": { extends: ["../base.json", "@example/unread"] },
    "partial/src/main.ts": "export {};",
    "partial/src/button.ts": "export {};",
    "partial/src/button.ios.ts": "export {};",
    "generated/both.ts": "export {};",
    "generated/views/template.ts": "export {};",
  });
  assert.deepEqual(await resolve("src/main.ts", "./button"), ["candidates", "src/button.ios.ts", "src/button.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "@/button"), ["candidates", "src/button.ios.ts", "src/button.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "./button.js"), ["candidates", "src/button.ios.ts", "src/button.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "./only"), ["resolved", "src/only.native.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "@/only"), ["resolved", "src/only.native.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "./icon"), ["resolved", "src/icon/index.ios.tsx"]);
  assert.deepEqual(await resolve("src/main.ts", "./types"), ["resolved", "src/types.native.d.ts"]);
  assert.deepEqual(await resolve("src/views/view.ts", "./template"), ["resolved", "generated/views/template.ts"]);
  assert.deepEqual(await resolve("generated/views/template.ts", "../main"), ["resolved", "src/main.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "./both"), ["resolved", "src/both.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "./missing"), ["unresolved"]);
  assert.deepEqual(await resolve("plain/main.ts", "./button"), ["resolved", "plain/button.ts"]);
  const main = path.join(root, "src/main.ts");
  const { reason } = await resolver.resolve(importOf("./button"), main, owningPackage(workspace, main));
  assert.equal(reason, "tsconfig_file_lookup_not_unique");
  const logo = await resolver.resolve({ ...importOf("./logo.svg"), useTypesCondition: true }, main, owningPackage(workspace, main));
  assert.equal(logo.reason, "asset_type_declaration_unavailable");
  // A file comes before a directory, whatever the suffix.
  assert.deepEqual(await resolve("src/main.ts", "./panel"), ["resolved", "src/panel.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "./shadow"), ["candidates", "src/shadow.ios.ts", "src/shadow/index.ts"]);
  // TypeScript also adds the suffixes to the `main` of a directory.
  assert.deepEqual(await resolve("src/main.ts", "./lib"), ["candidates", "src/lib/main.ios.ts", "src/lib/main.ts"]);
  // The package that was not read may replace the options.
  assert.deepEqual(await resolve("partial/src/main.ts", "./button"), ["resolved", "partial/src/button.ts"]);
});

test("a package stays a candidate when only a module suffix leads its alias to a file", async (context) => {
  const { resolver, workspace, root, resolve } = await resolverFor(context, {
    "package.json": { name: "root", private: true, workspaces: ["apps/*", "packages/*"] },
    "packages/typed/package.json": { name: "typed", version: "1.0.0", exports: { source: "./src/index.ts", default: "./dist/index.js" } },
    "packages/typed/src/index.ts": "export {};",
    "packages/unbuilt/package.json": { name: "unbuilt", version: "1.0.0", main: "./dist/index.js" },
    "packages/ui/package.json": { name: "ui", version: "1.0.0", main: "./index.ts" },
    "packages/ui/index.ts": "export {};",
    "packages/ios/package.json": { name: "ios", version: "1.0.0", main: "./index.ts" },
    "packages/ios/index.ios.ts": "export {};",
    "packages/same/package.json": { name: "same", version: "1.0.0", main: "./index.ios.ts" },
    "packages/same/index.ios.ts": "export {};",
    "apps/web/package.json": { name: "web", version: "1.0.0", dependencies: { ui: "workspace:*", ios: "workspace:*", same: "workspace:*", typed: "workspace:*", unbuilt: "workspace:*", published: "1.0.0" }, imports: { "#ui": "ui", "#unbuilt": "unbuilt", "#published": "published", "#guessed": "guessed" } },
    "apps/web/tsconfig.json": { compilerOptions: {
      moduleSuffixes: [".ios", ""],
      customConditions: ["source"],
      paths: { ui: ["./src/ui"], typed: ["./src/ui"], unbuilt: ["./src/ui"], "#*": ["./src/ui"], both: ["./src/both"], unlisted: ["./src/ui"], published: ["./src/ui"], ios: ["../../packages/ios/index"], same: ["../../packages/same/index"] },
    } },
    "apps/web/src/ui.ios.ts": "export {};",
    "apps/web/src/both.ios.ts": "export {};",
    "apps/web/src/both.ts": "export {};",
    "apps/web/src/main.ts": "export {};",
  });
  assert.deepEqual(await resolve("apps/web/src/main.ts", "ui"), ["candidates", "apps/web/src/ui.ios.ts", "packages/ui/index.ts"]);
  // The other candidate is the published package, which is no file.
  for (const specifier of ["published", "#published"]) assert.deepEqual(await resolve("apps/web/src/main.ts", specifier), ["candidates", "apps/web/src/ui.ios.ts"], specifier);
  assert.deepEqual(await resolve("apps/web/src/main.ts", "#ui"), ["candidates", "apps/web/src/ui.ios.ts", "packages/ui/index.ts"]);
  assert.deepEqual(await resolve("apps/web/src/main.ts", "both"), ["candidates", "apps/web/src/both.ios.ts", "apps/web/src/both.ts"]);
  // The package has an entry that only another platform or a build would provide.
  for (const [specifier, file] of [["ios", "packages/ios/index.ios.ts"], ["unbuilt", "apps/web/src/ui.ios.ts"], ["#unbuilt", "apps/web/src/ui.ios.ts"]] as const) {
    assert.deepEqual(await resolve("apps/web/src/main.ts", specifier), ["candidates", file], specifier);
  }
  // Without the alias, these imports lead nowhere or to the same file.
  for (const specifier of ["unlisted", "#guessed", "#unlisted"]) assert.deepEqual(await resolve("apps/web/src/main.ts", specifier), ["resolved", "apps/web/src/ui.ios.ts"], specifier);
  assert.deepEqual(await resolve("apps/web/src/main.ts", "same"), ["resolved", "packages/same/index.ios.ts"]);
  const main = path.join(root, "apps/web/src/main.ts");
  const web = owningPackage(workspace, main);
  for (const specifier of ["unbuilt", "#unbuilt"]) {
    const unbuilt = await resolver.resolve(importOf(specifier), main, web);
    assert.deepEqual(unbuilt.unlocated?.packages.map((entry) => entry.package.name), ["unbuilt"], specifier);
  }
  // The package is read with the conditions of the project.
  const typed = await resolver.resolve({ ...importOf("typed"), useTypesCondition: true }, main, web);
  assert.deepEqual(typed.targets.map((target) => target.kind === "file" && path.relative(root, target.absolutePath)), ["apps/web/src/ui.ios.ts", "packages/typed/src/index.ts"]);
});

test("a missing entry keeps an import open whichever project has the conditions that avoid it", async (context) => {
  const options = { moduleSuffixes: [".ios", ""], paths: { lib: ["../../packages/lib/index"] } };
  const withCondition = { include: ["src"], compilerOptions: { ...options, customConditions: ["source"] } };
  const withoutCondition = { include: ["src"], compilerOptions: options };
  for (const [first, second] of [[withCondition, withoutCondition], [withoutCondition, withCondition]]) {
    const { resolver, workspace, root } = await resolverFor(context, {
      "package.json": { name: "root", private: true, workspaces: ["apps/*", "packages/*"] },
      "packages/lib/package.json": { name: "lib", version: "1.0.0", exports: { source: "./index.ios.ts", default: "./dist/index.js" } },
      "packages/lib/index.ios.ts": "export {};",
      "apps/web/package.json": { name: "web", version: "1.0.0", dependencies: { lib: "workspace:*" } },
      "apps/web/tsconfig.json": { files: [], references: [{ path: "./tsconfig.first.json" }, { path: "./tsconfig.second.json" }] },
      "apps/web/tsconfig.first.json": first!,
      "apps/web/tsconfig.second.json": second!,
      "apps/web/src/main.ts": "export {};",
    });
    const main = path.join(root, "apps/web/src/main.ts");
    const { status, mayHaveOtherTargets, targets } = await resolver.resolve({ ...importOf("lib"), useTypesCondition: true }, main, owningPackage(workspace, main));
    assert.deepEqual([status, mayHaveOtherTargets, targets.length], ["candidates", true, 1]);
  }
});

test("a relative import stays open when only one project of the file has rootDirs", async (context) => {
  const { resolve } = await resolverFor(context, {
    "package.json": PACKAGE,
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.app.json" }, { path: "./tsconfig.test.json" }] },
    "tsconfig.app.json": { include: ["src"], compilerOptions: { rootDirs: ["src", "generated"] } },
    "tsconfig.test.json": { include: ["src"] },
    "src/main.ts": "export {};",
    "generated/x.ts": "export {};",
  });
  assert.deepEqual(await resolve("src/main.ts", "./x"), ["candidates", "generated/x.ts"]);
});

test("an import that needs baseUrl is unresolved, not a published package", async (context) => {
  const { resolver, workspace, resolve, root } = await resolverFor(context, {
    "package.json": { ...PACKAGE, dependencies: { listed: "1.0.0" } },
    "tsconfig.base.json": { compilerOptions: { baseUrl: "./src" } },
    "tsconfig.json": { extends: "./tsconfig.base.json", compilerOptions: { paths: { "app/*": ["*"], "near/*": ["./src/lib/*"], "listed/*": ["none/*"], "taken/*": ["none/*"] } } },
    "plain/tsconfig.json": {},
    "src/lib/x.ts": "export {};",
    "src/listed/x.ts": "export {};",
    "src/data/x.json": "{}",
    "src/taken/x.ts": "export {};",
    "src/broken/x.ts": "export {};",
    "node_modules/broken/package.json": "{",
    "src/_broken/x.ts": "export {};",
    "node_modules/_broken/package.json": "{",
    "partial/tsconfig.json": { extends: ["../tsconfig.base.json", "./missing.json"] },
    "partial/main.ts": "export {};",
    "named/tsconfig.json": { extends: "./shared.json" },
    "named/shared.json": { compilerOptions: { baseUrl: "." } },
    "named/main.ts": "export {};",
    "src/main.ts": "export {};",
    "plain/main.ts": "export {};",
  });
  const outcomeOf = async (source: string, specifier: string) => {
    const file = path.join(root, source);
    const { status, reason, unlocated } = await resolver.resolve(importOf(specifier), file, owningPackage(workspace, file));
    return { status, reason, files: unlocated?.files, complete: unlocated?.complete };
  };
  assert.deepEqual(await outcomeOf("src/main.ts", "lib/x"), { status: "unresolved", reason: "tsconfig_base_url_not_applied", files: ["src/lib/x.ts"], complete: true });
  assert.deepEqual(await outcomeOf("src/main.ts", "app/lib/x"), { status: "unresolved", reason: "path_alias_target_not_found,tsconfig_base_url_not_applied", files: ["src/lib/x.ts"], complete: true });
  // `baseUrl` would not help here.
  assert.deepEqual(await resolve("src/main.ts", "app/missing"), ["external"]);
  assert.deepEqual(await resolve("src/main.ts", "taken/x"), ["external"]);
  // A repair of the installation would help as well.
  for (const name of ["broken", "_broken"]) {
    assert.deepEqual(await outcomeOf("src/main.ts", `${name}/x`), { status: "unresolved", reason: "external_package_manifest_invalid,tsconfig_base_url_not_applied", files: [`src/${name}/x.ts`], complete: true });
  }
  // The parent that was not read may set `baseUrl` or `paths` too.
  assert.deepEqual(await outcomeOf("partial/main.ts", "lib/x"), { status: "unresolved", reason: "tsconfig_base_url_not_applied", files: ["src/lib/x.ts"], complete: false });
  const main = path.join(root, "src/main.ts");
  const forTypes = await resolver.resolve({ ...importOf("data/x.json"), useTypesCondition: true }, main, owningPackage(workspace, main));
  assert.deepEqual([forTypes.status, forTypes.reason], ["unresolved", "tsconfig_base_url_not_applied"]);
  // `paths` starts from the config, as in TypeScript 7.
  assert.deepEqual(await resolve("src/main.ts", "near/x"), ["resolved", "src/lib/x.ts"]);
  assert.deepEqual(await resolve("src/main.ts", "unlisted/x"), ["external"]);
  assert.deepEqual(await resolve("src/main.ts", "listed/x"), ["external"]);
  assert.deepEqual(await resolve("plain/main.ts", "lib/x"), ["external"]);
  assert.deepEqual([...resolver.baseUrlIssues()].map((issue) => [issue.path, issue.reason.split(" ")[0]]), [
    ["tsconfig.base.json", "compilerOptions.baseUrl"],
    ["named/tsconfig.json", "named/shared.json:"],
  ]);
  assert.deepEqual([...resolver.configIssues()].map((issue) => issue.path), ["partial/tsconfig.json"]);
});

test("a parent that no workspace package has is reported", async (context) => {
  const reasonFor = async (parent: string): Promise<string[]> => {
    const { resolver } = await resolverFor(context, {
      "package.json": { name: "root", private: true, workspaces: ["packages/*"] },
      "tsconfig.json": { extends: parent },
      "packages/config/package.json": { name: "@repo/config", version: "1.0.0", exports: { "./out": "../../../outside.json", "./sibling": "../other/app.json", "./inside": "./x/../tsconfig.json", "./bare": "tsconfig.json", "./none.json": "./none.json", "./by-condition.json": { default: "./tsconfig.json" } } },
      "packages/other/app.json": {},
      "packages/config/tsconfig.json": {},
      "packages/config/by-condition.json": {},
      "main.ts": "export {};",
    });
    return [...resolver.configIssues()].map(({ path: file, reason }) => `${file}: ${reason}`);
  };
  assert.deepEqual(await reasonFor("@repo/config/none.json"), ["tsconfig.json: extended config is missing or a symlink: @repo/config/none.json"]);
  for (const parent of ["@repo/config", "@repo/config/out", "@repo/config/sibling", "@repo/config/inside", "@repo/config/bare", "@repo/config/by-condition.json"]) {
    assert.deepEqual(await reasonFor(parent), [`tsconfig.json: extended config is not a static path in the package exports: ${parent}`]);
  }
  assert.deepEqual(await reasonFor("root/tsconfig.json"), ["tsconfig.json: package-based config extends was not loaded in safe mode: root/tsconfig.json"]);
  assert.deepEqual(await reasonFor("@tsconfig/node24/tsconfig.json"), ["tsconfig.json: package-based config extends was not loaded in safe mode: @tsconfig/node24/tsconfig.json"]);
});

for (const range of ["1.0.0", "npm:@acme/config@2.0.0"]) test(`a published version of a workspace package is not read: ${range}`, async (context) => {
  const { resolver } = await resolverFor(context, {
    "package.json": { name: "root", private: true, workspaces: ["apps/*", "packages/*"] },
    "packages/config/package.json": { name: "@repo/config", version: "2.0.0" },
    "packages/config/app.json": { compilerOptions: aliasTo("${configDir}/src") },
    "apps/legacy/package.json": { name: "legacy", version: "1.0.0", devDependencies: { "@repo/config": range } },
    "apps/legacy/tsconfig.json": { extends: "@repo/config/app.json" },
    "apps/legacy/main.ts": "export {};",
  });
  assert.deepEqual([...resolver.configIssues()].map(({ reason }) => reason), ["package-based config extends was not loaded in safe mode: @repo/config/app.json"]);
});

test("a shared config takes ${configDir} from the config that inherits it", async (context) => {
  const { resolve } = await resolverFor(context, {
    "package.json": PACKAGE,
    "config/tsconfig.shared.json": { compilerOptions: { paths: { "@/*": ["${configDir}/src/*"], "~/*": ["${configDir}src/*"], "#shared/*": ["./shared/*"] } } },
    "app/tsconfig.json": { extends: "../config/tsconfig.shared" },
    "tool/tsconfig.json": { extends: "../config/tsconfig.shared.json" },
    "app/src/x.ts": "export {};",
    "tool/src/x.ts": "export {};",
    "config/shared/x.ts": "export {};",
    "app/main.ts": "export {};",
    "tool/main.ts": "export {};",
  });
  for (const directory of ["app", "tool"]) {
    assert.deepEqual(await resolve(`${directory}/main.ts`, "@/x"), ["resolved", `${directory}/src/x.ts`]);
    assert.deepEqual(await resolve(`${directory}/main.ts`, "~/x"), ["resolved", `${directory}/src/x.ts`]);
    assert.deepEqual(await resolve(`${directory}/main.ts`, "#shared/x"), ["resolved", "config/shared/x.ts"]);
  }
});

test("projects that disagree about an alias leave candidates", async (context) => {
  const { resolver, resolve, root } = await resolverFor(context, {
    "package.json": PACKAGE,
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.web.json" }, { path: "./tsconfig.server.json" }] },
    "tsconfig.web.json": { compilerOptions: aliasTo("./web"), include: ["common", "web"] },
    "tsconfig.server.json": { compilerOptions: aliasTo("./server"), include: ["common", "server"] },
    "web/x.ts": "export {};",
    "web/only.ts": "export {};",
    "server/x.ts": "export {};",
    "common/main.ts": "export {};",
  });
  assert.deepEqual(await resolve("common/main.ts", "@/x"), ["candidates", "server/x.ts", "web/x.ts"]);
  assert.deepEqual(await resolve("web/x.ts", "@/x"), ["resolved", "web/x.ts"]);
  assert.deepEqual(await resolve("common/main.ts", "@/only"), ["candidates", "web/only.ts"]);
  assert.deepEqual(resolver.typeScriptStaticConfig([{ sourceFile: path.join(root, "common/main.ts"), specifier: "@/x" }]).paths, {});
});

test("an alias is exact only when every project that contains the file has it", async (context) => {
  const contents = (server: Record<string, unknown>): Contents => ({
    "package.json": PACKAGE,
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.client.json" }, { path: "./tsconfig.server.json" }] },
    "tsconfig.client.json": { compilerOptions: aliasTo("./src"), include: ["src"] },
    "tsconfig.server.json": { include: ["src"], ...server },
    "src/x.ts": "export {};",
    "src/main.ts": "export {};",
  });
  for (const [server, status, reason] of [
    [{}, "candidates", "path_alias_differs_between_projects"],
    // The package may set `paths`, unless the config sets its own.
    [{ extends: "@example/tsconfig/server.json" }, "candidates", "path_alias_config_unresolved"],
    [{ extends: "@example/tsconfig/server.json", compilerOptions: aliasTo("./src") }, "resolved", null],
  ] as const) {
    const { resolver, resolve, root, workspace } = await resolverFor(context, contents(server));
    assert.deepEqual(await resolve("src/main.ts", "@/x"), [status, "src/x.ts"]);
    const main = path.join(root, "src/main.ts");
    assert.equal((await resolver.resolve(importOf("@/x"), main, workspace.packages[0]!)).reason, reason);
  }
});

test("a project without the alias adds its own target for the import", async (context) => {
  const contents = (entry: string): Contents => ({
    "package.json": { ...PACKAGE, workspaces: ["packages/*"], dependencies: { "@app/lib": "workspace:*" }, imports: { "#lib": "@app/lib" } },
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.client.json" }, { path: "./tsconfig.server.json" }] },
    "tsconfig.client.json": { compilerOptions: { paths: { "@app/lib": ["./packages/lib/index.ts"] } }, include: ["src"] },
    "tsconfig.server.json": { include: ["src"] },
    "packages/lib/package.json": { name: "@app/lib", version: "1.0.0", exports: entry },
    "packages/lib/index.ts": "export {};",
    "packages/lib/server.ts": "export {};",
    "src/main.ts": "export {};",
  });
  const different = await resolverFor(context, contents("./server.ts"));
  const same = await resolverFor(context, contents("./index.ts"));
  // The outcome is the same through the `imports` of the package.
  for (const specifier of ["@app/lib", "#lib"]) {
    assert.deepEqual(await different.resolve("src/main.ts", specifier), ["candidates", "packages/lib/index.ts", "packages/lib/server.ts"]);
    assert.deepEqual(await same.resolve("src/main.ts", specifier), ["resolved", "packages/lib/index.ts"]);
  }
});

test("a project without the alias keeps a declared package that is not installed", async (context) => {
  const { resolver, root, workspace } = await resolverFor(context, {
    "package.json": { ...PACKAGE, workspaces: ["packages/*"], dependencies: { react: "^19.0.0", "@app/lib": "workspace:*" } },
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.client.json" }, { path: "./tsconfig.server.json" }] },
    "tsconfig.client.json": { compilerOptions: { paths: { react: ["./shim.ts"], "@app/lib": ["./shim.ts"] } }, include: ["."] },
    "tsconfig.server.json": {},
    "packages/lib/package.json": { name: "@app/lib", version: "1.0.0", exports: "./dist/index.js" },
    "shim.ts": "export {};",
    "main.ts": "export {};",
  });
  const resolve = (specifier: string) => resolver.resolve(importOf(specifier), path.join(root, "main.ts"), workspace.packages[0]!);
  const react = await resolve("react");
  assert.deepEqual([react.status, react.targets.map(({ kind }) => kind)], ["candidates", ["external_package", "file"]]);
  // The package is there without its built file, so the lookup that found nothing is recorded.
  const library = await resolve("@app/lib");
  assert.deepEqual([library.status, library.targets.map(({ kind }) => kind)], ["candidates", ["file"]]);
  assert.deepEqual(library.unlocated?.packages.map((entry) => entry.missingPaths.includes("packages/lib/dist/index.js")), [true]);
});

test("a project whose alias finds no file leaves the missing path of the other package", async (context) => {
  const { resolver, root, workspace } = await resolverFor(context, {
    "package.json": { ...PACKAGE, workspaces: ["packages/*"] },
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.client.json" }, { path: "./tsconfig.server.json" }] },
    "tsconfig.client.json": { compilerOptions: aliasTo("./packages/a"), include: ["src"] },
    "tsconfig.server.json": { compilerOptions: aliasTo("./packages/b/dist"), include: ["src"] },
    "packages/a/package.json": { name: "a", version: "1.0.0" },
    "packages/a/x.ts": "export {};",
    "packages/b/package.json": { name: "b", version: "1.0.0" },
    "src/main.ts": "export {};",
  });
  const { status, unlocated } = await resolver.resolve(importOf("@/x"), path.join(root, "src/main.ts"), workspace.packages.find(({ name }) => name === "app")!);
  assert.equal(status, "candidates");
  assert.deepEqual(unlocated?.packages.map((entry) => [entry.package.name, entry.missingPaths.includes("packages/b/dist/x.ts")]), [["b", true]]);
});

test("the search for an alias ends only when every project names the target", async (context) => {
  const unread = { extends: "@example/tsconfig/server.json", include: ["src"] };
  for (const [server, specifier, complete] of [
    [{ include: ["src"], compilerOptions: aliasTo("./lib") }, "@/missing", true],
    [{ include: ["src"] }, "@/x", false],
    [{ include: ["src"] }, "@/missing", false],
    [{ include: ["src"], compilerOptions: { paths: { "*": ["./generated/*"] } } }, "@/x", false],
    [unread, "@/x", false],
    [unread, "@/missing", false],
  ] as const) {
    const { root, workspace, resolver } = await resolverFor(context, {
      "package.json": PACKAGE,
      "tsconfig.json": { files: [], references: [{ path: "./tsconfig.app.json" }, { path: "./tsconfig.server.json" }] },
      "tsconfig.app.json": { compilerOptions: aliasTo("./src"), include: ["src"] },
      "tsconfig.server.json": server,
      "src/main.ts": "export {};",
      "src/x.ts": "export {};",
    });
    const file = path.join(root, "src/main.ts");
    const { unlocated } = await resolver.resolve(importOf(specifier), file, owningPackage(workspace, file));
    assert.equal(unlocated?.complete, complete, `${specifier} ${JSON.stringify(server)}`);
  }
});

test("one target that some project may replace is not treated as the only one", async (context) => {
  const { resolver, root, workspace } = await resolverFor(context, {
    "package.json": { ...PACKAGE, workspaces: ["packages/*"], dependencies: { "@app/lib": "workspace:*" } },
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.client.json" }, { path: "./tsconfig.server.json" }] },
    "tsconfig.client.json": { compilerOptions: { paths: { "@app/lib": ["./packages/lib/index.ts"] } }, include: ["src"] },
    // The package that this one extends may set `paths`.
    "tsconfig.server.json": { extends: "@example/tsconfig/server.json", include: ["src"] },
    "packages/lib/package.json": { name: "@app/lib", version: "1.0.0", exports: "./index.ts" },
    "packages/lib/index.ts": "export {};",
    "src/main.ts": "export {};",
  });
  const { status, targets, mayHaveOtherTargets, unlocated } = await resolver.resolve(importOf("@app/lib"), path.join(root, "src/main.ts"), workspace.packages.find(({ name }) => name === "app")!);
  assert.deepEqual([status, targets.length, mayHaveOtherTargets, unlocated?.complete], ["candidates", 1, true, false]);
});

test("a package import through an uncertain alias stays uncertain", async (context) => {
  const { resolve } = await resolverFor(context, {
    "package.json": { ...PACKAGE, imports: { "#x": "@/x" } },
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.client.json" }, { path: "./tsconfig.server.json" }] },
    "tsconfig.client.json": { compilerOptions: aliasTo("./src"), include: ["src"] },
    "tsconfig.server.json": { include: ["src"] },
    "src/x.ts": "export {};",
    "src/main.ts": "export {};",
  });
  assert.deepEqual(await resolve("src/main.ts", "#x"), ["candidates", "src/x.ts"]);
});

test("only a parent after the one with the aliases can replace them", async (context) => {
  const outcome = async (parents: readonly string[]) => {
    const { resolver, resolve } = await resolverFor(context, {
      "package.json": PACKAGE,
      "tsconfig.json": { extends: parents },
      "tsconfig.paths.json": { compilerOptions: aliasTo("./src") },
      "src/x.ts": "export {};",
      "main.ts": "export {};",
    });
    return [await resolve("main.ts", "@/x"), Object.keys(resolver.typeScriptStaticConfig().paths).includes("@/*")];
  };
  assert.deepEqual(await outcome(["@example/base.json", "./tsconfig.paths.json"]), [["resolved", "src/x.ts"], true]);
  assert.deepEqual(await outcome(["./tsconfig.paths.json", "@example/base.json"]), [["candidates", "src/x.ts"], false]);
});

test("a config keeps its own aliases for files that no project contains", async (context) => {
  const { resolve } = await resolverFor(context, {
    "package.json": PACKAGE,
    "tsconfig.json": { compilerOptions: aliasTo("./src"), include: ["src"], references: [{ path: "./lib" }] },
    "lib/tsconfig.json": { compilerOptions: { composite: true } },
    "src/x.ts": "export {};",
    "test/main.ts": "export {};",
  });
  assert.deepEqual(await resolve("test/main.ts", "@/x"), ["resolved", "src/x.ts"]);
});

test("a problem in a referenced config is reported and leaves its readers incomplete", async (context) => {
  const { resolver, workspace } = await resolverFor(context, {
    "package.json": PACKAGE,
    "tsconfig.json": { files: [], references: [{ path: "./missing" }, { path: "../outside" }, { path: "./configs/broken.json" }] },
    "configs/broken.json": "{",
    "main.ts": "export {};",
    "other/package.json": { name: "other", version: "1.0.0" },
    "other/tsconfig.json": {},
    "other/main.ts": "export {};",
  });
  assert.deepEqual([...resolver.configIssues()].sort((left, right) => left.reason < right.reason ? -1 : 1), [
    { path: "tsconfig.json", reason: "configs/broken.json: config is not valid static JSONC" },
    { path: "tsconfig.json", reason: "referenced config is missing, a symlink, or outside the repository: ../outside" },
    { path: "tsconfig.json", reason: "referenced config is missing, a symlink, or outside the repository: ./missing" },
  ]);
  const unresolved = workspace.packages.map((record) => [record.name, resolver.hasUnresolvedConfig(record)]);
  assert.deepEqual(unresolved, [["app", true], ["other", false]]);
});

test("a problem in a referenced project leaves only the packages with files in it incomplete", async (context) => {
  const { resolver, workspace } = await resolverFor(context, {
    "package.json": { name: "root", workspaces: ["app", "lib"] },
    "app/package.json": PACKAGE,
    "app/tsconfig.json": { include: ["."], references: [{ path: "../lib" }] },
    "app/main.ts": "export {};",
    "lib/package.json": { name: "lib", version: "1.0.0" },
    "lib/tsconfig.json": { extends: "@tsconfig/node24/tsconfig.json", include: ["src"] },
    "lib/src/main.ts": "export {};",
  });
  const unresolved = workspace.packages.map((record) => [record.name, resolver.hasUnresolvedConfig(record)]);
  assert.deepEqual(unresolved, [["root", false], ["app", false], ["lib", true]]);
});
