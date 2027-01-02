import { transform as transformAstro } from "@astrojs/compiler";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import {
  extractDependencies,
  extractPotentialTypeScriptModuleSpecifiers,
  ModuleResolver,
  scanTypeScriptFileOnce,
  scanTypeScriptSyntaxTokens,
  scanTypeScriptSyntaxTokensWithTrivia,
  type RawDependency,
} from "../src/imports";
import { parseStaticJsonc } from "../src/static-jsonc";
import { MAX_GLOB_MATCHES } from "../src/glob-imports";
import { analyzeTypeScriptProject } from "../src/typescript-compiler";
import { canonicalizeCondition, WEB_CONDITION } from "../src/types";
import { discoverWorkspace, selectPackageInstallCandidates } from "../src/workspace";

function rawDependency(
  specifier: string,
  options: { typeOnly?: boolean; useTypesCondition?: boolean; kind?: string; resolutionMode?: "import" | "require" } = {},
): RawDependency {
  return {
    kind: options.kind ?? "import",
    edgeKind: "imports",
    specifier,
    literal: true,
    typeOnly: options.typeOnly ?? false,
    ...(options.useTypesCondition === undefined ? {} : { useTypesCondition: options.useTypesCondition }),
    ...(options.resolutionMode === undefined ? {} : { resolutionMode: options.resolutionMode }),
    evidence: {
      kind: "source",
      extractor: "test",
      extractor_version: "1",
      path: "index.ts",
      start_line: 1,
      start_column: 1,
      end_line: 1,
      end_column: 1,
    },
  };
}

test("static JSONC parsing preserves string content and rejects unterminated comments", () => {
  assert.deepEqual(
    parseStaticJsonc('\uFEFF{/* leading */"compilerOptions":{"paths":{"literal":[",}",],},},}'),
    { compilerOptions: { paths: { literal: [",}"] } } },
  );
  assert.deepEqual(parseStaticJsonc('{"quote\\",]":"\\\\",}'), { 'quote",]': "\\" });
  assert.equal(parseStaticJsonc('{"compilerOptions": {}} /* unterminated'), null);
  assert.equal(parseStaticJsonc('["top-level arrays are not configs"]'), null);
});

test("static JSONC trailing-comma normalization stays bounded for large configs", { timeout: 3_000 }, () => {
  const values = Array.from({ length: 100_000 }, (_, index) => index).join(",");
  const parsed = parseStaticJsonc(`{"values":[${values},],}`);
  const result = parsed?.values;
  assert.ok(Array.isArray(result));
  assert.equal(result.length, 100_000);
  assert.equal(result.at(-1), 99_999);
});

test("neutral path request inventory includes code strings and quoted JSDoc modules", () => {
  const source = [
    'import value from "code-module";',
    "/** @type {import('jsdoc-module').Value} */",
    "/** @import { Other } from \"tag-module\" */",
    "const ordinary = 'conservative-string';",
    "",
  ].join("\n");
  assert.deepEqual(extractPotentialTypeScriptModuleSpecifiers("index.ts", source), [
    "code-module",
    "conservative-string",
    "jsdoc-module",
    "tag-module",
  ]);
});

test("neutral path request inventory stays bounded across regular expressions", { timeout: 1_000 }, () => {
  const source = [
    "const heading = /^#\\s+/m;",
    "const link = /(?=^##\\s+)['\\\"]/m;",
    'import value from "after-regex";',
    "",
  ].join("\n");

  assert.deepEqual(
    extractPotentialTypeScriptModuleSpecifiers("index.ts", source),
    ["after-regex"],
  );
});

test("repository-root scans discover nested pnpm workspaces and resolve local packages", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-nested-pnpm-workspace-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "frontend", "packages", "shared"), { recursive: true });
  await mkdir(path.join(root, "frontend", "apps", "web"), { recursive: true });
  const relatives = [
    "go.mod",
    "frontend/package.json",
    "frontend/pnpm-workspace.yaml",
    "frontend/packages/shared/package.json",
    "frontend/packages/shared/index.ts",
    "frontend/apps/web/package.json",
    "frontend/apps/web/index.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, "module example.com/root\n\ngo 1.24\n"),
    writeFile(files[1]!, JSON.stringify({ name: "frontend", private: true, packageManager: "pnpm@10.33.0" })),
    writeFile(files[2]!, "packages:\n  - \"packages/*\"\n  - \"apps/*\"\n"),
    writeFile(files[3]!, JSON.stringify({ name: "@example/shared", version: "1.0.0", exports: "./index.ts" })),
    writeFile(files[4]!, "export const answer = 42;\n"),
    writeFile(files[5]!, JSON.stringify({ name: "web", private: true, dependencies: { "@example/shared": "workspace:*" } })),
    writeFile(files[6]!, "import { answer } from \"@example/shared\";\nexport const result = answer;\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  assert.deepEqual(workspace.packages.map((record) => record.relativePath), [
    "frontend",
    "frontend/apps/web",
    "frontend/packages/shared",
  ]);
  assert.deepEqual(workspace.ignoredManifestPaths, []);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "web")!;
  const resolution = await resolver.resolve(rawDependency("@example/shared"), files[6]!, owner);
  assert.equal(resolution.status, "resolved");
  assert.deepEqual(
    resolution.targets.map((target) => target.kind === "file"
      ? path.relative(root, target.absolutePath).replaceAll("\\", "/")
      : null),
    ["frontend/packages/shared/index.ts"],
  );
});

test("inline pnpm workspace lists preserve nested package ownership and imports", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-inline-pnpm-workspace-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const relatives = [
    "frontend/package.json",
    "frontend/pnpm-workspace.yaml",
    "frontend/apps/web/package.json",
    "frontend/apps/web/index.ts",
    "frontend/packages/shared/package.json",
    "frontend/packages/shared/index.ts",
    "frontend/packages/excluded/package.json",
  ];
  const contents = [
    JSON.stringify({ name: "frontend", private: true, packageManager: "pnpm@10.33.0" }),
    "packages: [\"packages/*\", 'apps/*', \"!packages/excluded\"] # static inline list\n",
    JSON.stringify({ name: "@example/web", dependencies: { "@example/shared": "workspace:*" } }),
    'import { answer } from "@example/shared"; export const result = answer;\n',
    JSON.stringify({ name: "@example/shared", version: "1.0.0", exports: "./index.ts" }),
    "export const answer = 42;\n",
    JSON.stringify({ name: "@example/excluded", version: "1.0.0" }),
  ];
  const files = await Promise.all(relatives.map(async (relative, index) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, contents[index]!);
    return file;
  }));
  const workspace = await discoverWorkspace(root, files);
  assert.deepEqual(workspace.packages.map((record) => record.relativePath), [
    "frontend",
    "frontend/apps/web",
    "frontend/packages/excluded",
    "frontend/packages/shared",
  ]);
  assert.equal(workspace.packages.find((record) => record.relativePath === "frontend/apps/web")?.workspaceRoot, "frontend");
  assert.equal(workspace.packages.find((record) => record.relativePath === "frontend/packages/shared")?.workspaceRoot, "frontend");
  assert.equal(workspace.packages.find((record) => record.relativePath === "frontend/packages/excluded")?.workspaceRoot, "frontend/packages/excluded");

  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.relativePath === "frontend/apps/web")!;
  const resolution = await resolver.resolve(rawDependency("@example/shared"), files[3]!, owner);
  assert.equal(resolution.status, "resolved");
  assert.deepEqual(
    resolution.targets.map((target) => target.kind === "file"
      ? path.relative(root, target.absolutePath).replaceAll("\\", "/")
      : null),
    ["frontend/packages/shared/index.ts"],
  );

  await writeFile(files[1]!, "packages:\n- 'packages/*'\n- \"apps/*\" # don't include generated\n- '!packages/excluded'\n");
  const indentless = await discoverWorkspace(root, files);
  assert.equal(
    indentless.packages.find((record) => record.relativePath === "frontend/apps/web")?.workspaceRoot,
    "frontend",
  );
  assert.equal(
    indentless.packages.find((record) => record.relativePath === "frontend/packages/excluded")?.workspaceRoot,
    "frontend/packages/excluded",
  );
});

test("independent nested workspaces keep same-name packages and lock scopes separate", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-workspace-scopes-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files = [
    "frontend/package.json",
    "frontend/pnpm-workspace.yml",
    "frontend/apps/shared/package.json",
    "frontend/apps/shared/index.ts",
    "frontend/apps/web/package.json",
    "frontend/apps/web/index.ts",
    "backend/package.json",
    "backend/pnpm-workspace.yaml",
    "backend/apps/shared/package.json",
    "backend/apps/shared/index.ts",
    "backend/apps/web/package.json",
    "backend/apps/web/index.ts",
    "backend/apps/only/package.json",
  ].map((relative) => path.join(root, relative));
  const contents = [
    JSON.stringify({ name: "frontend", packageManager: "pnpm@10.33.0" }),
    "packages:\n  - \"apps/*\"\n",
    JSON.stringify({ name: "@example/shared", version: "1.0.0", exports: "./index.ts" }),
    "export const origin = \"frontend\";\n",
    JSON.stringify({ name: "web", dependencies: { "@example/shared": "workspace:*", "@backend/only": "workspace:*" } }),
    "import { origin } from \"@example/shared\"; export const value = origin;\n",
    JSON.stringify({ name: "backend", packageManager: "pnpm@10.33.0" }),
    "packages:\n  - \"apps/*\"\n",
    JSON.stringify({ name: "@example/shared", version: "2.0.0", exports: "./index.ts" }),
    "export const origin = \"backend\";\n",
    JSON.stringify({ name: "web", dependencies: { "@example/shared": "workspace:*", "@backend/only": "workspace:*" } }),
    "import { origin } from \"@example/shared\"; export const value = origin;\n",
    JSON.stringify({ name: "@backend/only", version: "1.0.0", exports: "./index.ts" }),
  ];
  await Promise.all(files.map(async (file, index) => {
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, contents[index]!);
  }));
  const workspace = await discoverWorkspace(root, files);
  assert.deepEqual(workspace.packages.map((record) => [record.relativePath, record.workspaceRoot]), [
    ["backend", "backend"],
    ["backend/apps/only", "backend"],
    ["backend/apps/shared", "backend"],
    ["backend/apps/web", "backend"],
    ["frontend", "frontend"],
    ["frontend/apps/shared", "frontend"],
    ["frontend/apps/web", "frontend"],
  ]);
  assert.equal(workspace.scopes.find((scope) => scope.root === "frontend")?.manager, "pnpm");
  assert.equal(workspace.scopes.find((scope) => scope.root === "backend")?.manager, "pnpm");
  const resolver = await ModuleResolver.create(workspace, files);
  const frontendOwner = workspace.packages.find((record) => record.relativePath === "frontend/apps/web")!;
  const backendOwner = workspace.packages.find((record) => record.relativePath === "backend/apps/web")!;
  const shared = rawDependency("@example/shared");
  const frontendResolution = await resolver.resolve(shared, files[5]!, frontendOwner);
  const backendResolution = await resolver.resolve(shared, files[11]!, backendOwner);
  const resolvedPaths = (resolution: Awaited<ReturnType<ModuleResolver["resolve"]>>) => resolution.targets
    .filter((target): target is Extract<(typeof resolution.targets)[number], { kind: "file" }> => target.kind === "file")
    .map((target) => path.relative(root, target.absolutePath).replaceAll("\\", "/"));
  assert.equal(frontendResolution.status, "resolved");
  assert.deepEqual(resolvedPaths(frontendResolution), ["frontend/apps/shared/index.ts"]);
  assert.equal(backendResolution.status, "resolved");
  assert.deepEqual(resolvedPaths(backendResolution), ["backend/apps/shared/index.ts"]);
  const missing = await resolver.resolve(rawDependency("@backend/only"), files[11]!, frontendOwner);
  assert.equal(missing.status, "unresolved");
});

test("pnpm workspace declarations own their scope and keep exclusions absolute", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-pnpm-scope-precedence-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const relatives = [
    "package.json",
    "pnpm-workspace.yml",
    "packages/from-package-json/package.json",
    "apps/included/package.json",
    "apps/excluded/package.json",
  ];
  const contents = [
    JSON.stringify({ name: "scope-root", workspaces: ["packages/*"] }),
    "packages:\n  - \"apps/*\"\n  - \"!apps/excluded\"\n",
    JSON.stringify({ name: "from-package-json" }),
    JSON.stringify({ name: "included" }),
    JSON.stringify({ name: "excluded" }),
  ];
  const files = await Promise.all(relatives.map(async (relative, index) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, contents[index]!);
    return file;
  }));
  const workspace = await discoverWorkspace(root, files);
  assert.deepEqual(workspace.packages.map((record) => record.relativePath), [
    ".",
    "apps/excluded",
    "apps/included",
    "packages/from-package-json",
  ]);
  assert.deepEqual(workspace.packages
    .filter((record) => record.relativePath === "apps/excluded" || record.relativePath === "packages/from-package-json")
    .map((record) => [record.relativePath, record.workspaceRoot]), [
    ["apps/excluded", "apps/excluded"],
    ["packages/from-package-json", "packages/from-package-json"],
  ]);
  assert.deepEqual(workspace.standaloneManifestPaths, [
    "apps/excluded/package.json",
    "packages/from-package-json/package.json",
  ]);
  assert.deepEqual(workspace.ignoredManifestPaths, []);
});

test("TypeScript path mappings preserve declaration order without locale-dependent sorting", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-path-ordering-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src"), { recursive: true });
  const files = ["package.json", "tsconfig.json", "src/broad.ts", "src/specific.ts"]
    .map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({ name: "path-ordering", version: "1.0.0" })),
    writeFile(files[1]!, JSON.stringify({
      compilerOptions: {
        baseUrl: ".",
        paths: {
          "@/*ä": ["src/broad.ts"],
          "@/*yä": ["src/specific.ts"],
        },
      },
    })),
    writeFile(files[2]!, "export const broad = true;\n"),
    writeFile(files[3]!, "export const specific = true;\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const originalLocaleCompare = String.prototype.localeCompare;
  String.prototype.localeCompare = (): number => {
    throw new Error("localeCompare must not order TypeScript path mappings");
  };
  try {
    const resolver = await ModuleResolver.create(workspace, files);
    assert.deepEqual(
      Object.keys(resolver.typeScriptStaticConfig().paths).filter((pattern) => pattern.startsWith("@/")),
      ["@/*ä", "@/*yä"],
    );
  } finally {
    String.prototype.localeCompare = originalLocaleCompare;
  }
});

test("owner-specific TypeScript paths never leak into the neutral compiler program", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-owner-path-isolation-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "a", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "b", "src"), { recursive: true }),
  ]);
  const relatives = [
    "package.json",
    "packages/a/package.json",
    "packages/a/tsconfig.json",
    "packages/a/src/index.ts",
    "packages/a/src/private.ts",
    "packages/b/package.json",
    "packages/b/src/index.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({ name: "owner-path-isolation", workspaces: ["packages/*"] })),
    writeFile(files[1]!, JSON.stringify({ name: "owner-path-a", version: "1.0.0" })),
    writeFile(files[2]!, JSON.stringify({ compilerOptions: { paths: { "@private/*": ["src/*"] } } })),
    writeFile(files[3]!, "export {}\n"),
    writeFile(files[4]!, "export interface PrivateType {}\n"),
    writeFile(files[5]!, JSON.stringify({ name: "owner-path-b", version: "1.0.0" })),
    writeFile(files[6]!, "export {}\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const ownerA = workspace.packages.find((record) => record.name === "owner-path-a")!;
  const ownerB = workspace.packages.find((record) => record.name === "owner-path-b")!;
  assert.ok(!Object.hasOwn(resolver.typeScriptStaticConfig().paths, "@private/*"));
  const ownerAUsagePaths = resolver.typeScriptStaticConfig([
    { sourceFile: files[3]!, specifier: "@private/private" },
  ]).paths;
  assert.ok(!Object.hasOwn(ownerAUsagePaths, "@private/*"));
  assert.deepEqual(ownerAUsagePaths["@private/private"], ["packages/a/src/private.ts"]);
  assert.ok(!Object.hasOwn(resolver.typeScriptStaticConfig([
    { sourceFile: files[3]!, specifier: "@private/private" },
    { sourceFile: files[6]!, specifier: "@private/private" },
  ]).paths, "@private/private"));
  assert.equal((await resolver.resolve(rawDependency("@private/private"), files[3]!, ownerA)).status, "resolved");
  const foreignResolution = await resolver.resolve(rawDependency("@private/private"), files[6]!, ownerB);
  assert.equal(foreignResolution.status, "external");
  assert.ok(foreignResolution.targets.every((target) => target.kind !== "file"));
});

test("TypeScript path mapping captures are inserted as literal text", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-path-literal-capture-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src"), { recursive: true });
  const files = ["package.json", "tsconfig.json", "index.ts", "src/$&.ts"]
    .map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({ name: "path-literal-capture", version: "1.0.0" })),
    writeFile(files[1]!, JSON.stringify({
      compilerOptions: { paths: { "@special/*": ["src/*"] } },
    })),
    writeFile(files[2]!, "export {};\n"),
    writeFile(files[3]!, "export const literalCapture = true;\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "path-literal-capture")!;
  const resolution = await resolver.resolve(rawDependency("@special/$&"), files[2]!, owner);
  assert.equal(
    resolution.targets[0]?.kind === "file" ? resolution.targets[0].absolutePath : null,
    files[3],
  );
});

test("neutral TypeScript paths require identical owner pattern order", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-owner-path-order-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "a", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "a", "shared"), { recursive: true }),
    mkdir(path.join(root, "packages", "b", "src"), { recursive: true }),
  ]);
  const relatives = [
    "package.json",
    "packages/a/package.json",
    "packages/a/tsconfig.json",
    "packages/a/src/index.ts",
    "packages/a/shared/value.ts",
    "packages/a/shared/valuesuffix.ts",
    "packages/b/package.json",
    "packages/b/tsconfig.json",
    "packages/b/src/index.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({ name: "owner-path-order", workspaces: ["packages/*"] })),
    writeFile(files[1]!, JSON.stringify({ name: "owner-path-order-a", version: "1.0.0" })),
    writeFile(files[2]!, JSON.stringify({ compilerOptions: { paths: {
      "@/*suffix": ["shared/*"],
      "@/*": ["shared/*"],
    } } })),
    writeFile(files[3]!, "export {};\n"),
    writeFile(files[4]!, "export interface Specific {}\n"),
    writeFile(files[5]!, "export interface Broad {}\n"),
    writeFile(files[6]!, JSON.stringify({ name: "owner-path-order-b", version: "1.0.0" })),
    writeFile(files[7]!, JSON.stringify({ compilerOptions: { paths: {
      "@/*": ["../a/shared/*"],
      "@/*suffix": ["../a/shared/*"],
    } } })),
    writeFile(files[8]!, "export {};\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const staticPaths = resolver.typeScriptStaticConfig().paths;
  assert.ok(!Object.hasOwn(staticPaths, "@/*suffix"));
  assert.ok(!Object.hasOwn(staticPaths, "@/*"));
  assert.ok(!Object.hasOwn(resolver.typeScriptStaticConfig([
    { sourceFile: files[3]!, specifier: "@/valuesuffix" },
    { sourceFile: files[8]!, specifier: "@/valuesuffix" },
  ]).paths, "@/valuesuffix"));
  const ownerA = workspace.packages.find((record) => record.name === "owner-path-order-a")!;
  const ownerB = workspace.packages.find((record) => record.name === "owner-path-order-b")!;
  const targetPath = (resolution: Awaited<ReturnType<ModuleResolver["resolve"]>>): string | null => (
    resolution.targets[0]?.kind === "file" ? resolution.targets[0].absolutePath : null
  );
  assert.equal(
    targetPath(await resolver.resolve(rawDependency("@/valuesuffix", { useTypesCondition: true }), files[3]!, ownerA)),
    files[4],
  );
  assert.equal(
    targetPath(await resolver.resolve(rawDependency("@/valuesuffix", { useTypesCondition: true }), files[8]!, ownerB)),
    files[5],
  );
});

test("workspace compiler hints cannot overlap any source-owner path alias", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-path-workspace-overlap-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "a", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "a", "local"), { recursive: true }),
    mkdir(path.join(root, "packages", "b", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "shared"), { recursive: true }),
  ]);
  const relatives = [
    "package.json",
    "packages/a/package.json",
    "packages/a/tsconfig.json",
    "packages/a/src/index.ts",
    "packages/a/local/shared.ts",
    "packages/b/package.json",
    "packages/b/src/index.ts",
    "packages/shared/package.json",
    "packages/shared/index.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({ name: "path-workspace-overlap", workspaces: ["packages/*"] })),
    writeFile(files[1]!, JSON.stringify({ name: "path-workspace-overlap-a", version: "1.0.0" })),
    writeFile(files[2]!, JSON.stringify({ compilerOptions: { paths: { "*": ["./local/*"] } } })),
    writeFile(files[3]!, "export {};\n"),
    writeFile(files[4]!, "export interface LocalShared {}\n"),
    writeFile(files[5]!, JSON.stringify({ name: "path-workspace-overlap-b", version: "1.0.0" })),
    writeFile(files[6]!, "export {};\n"),
    writeFile(files[7]!, JSON.stringify({
      name: "shared",
      version: "1.0.0",
      exports: "./index.ts",
    })),
    writeFile(files[8]!, "export interface WorkspaceShared {}\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const staticPaths = resolver.typeScriptStaticConfig().paths;
  assert.ok(!Object.hasOwn(staticPaths, "*"));
  assert.ok(!Object.hasOwn(staticPaths, "shared"));
  assert.ok(!Object.hasOwn(resolver.typeScriptStaticConfig([
    { sourceFile: files[3]!, specifier: "shared" },
    { sourceFile: files[6]!, specifier: "shared" },
  ]).paths, "shared"));
  const ownerA = workspace.packages.find((record) => record.name === "path-workspace-overlap-a")!;
  const ownerB = workspace.packages.find((record) => record.name === "path-workspace-overlap-b")!;
  const targetPath = (resolution: Awaited<ReturnType<ModuleResolver["resolve"]>>): string | null => (
    resolution.targets[0]?.kind === "file" ? resolution.targets[0].absolutePath : null
  );
  assert.equal(
    targetPath(await resolver.resolve(rawDependency("shared", { useTypesCondition: true }), files[3]!, ownerA)),
    files[4],
  );
  assert.equal(
    targetPath(await resolver.resolve(rawDependency("shared", { useTypesCondition: true }), files[6]!, ownerB)),
    files[8],
  );
});

test("workspace compiler hints require identical import and require type targets", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-workspace-phase-hint-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "consumer", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "phase-split"), { recursive: true }),
  ]);
  const relatives = [
    "package.json",
    "packages/consumer/package.json",
    "packages/consumer/src/index.ts",
    "packages/phase-split/package.json",
    "packages/phase-split/import.ts",
    "packages/phase-split/require.ts",
    "packages/phase-split/stable.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({ name: "workspace-phase-hint", workspaces: ["packages/*"] })),
    writeFile(files[1]!, JSON.stringify({ name: "workspace-phase-consumer", version: "1.0.0" })),
    writeFile(files[2]!, "export {};\n"),
    writeFile(files[3]!, JSON.stringify({
      name: "phase-split",
      version: "1.0.0",
      exports: {
        ".": {
          import: { types: "./import.ts", default: "./import.ts" },
          require: { types: "./require.ts", default: "./require.ts" },
        },
        "./stable": "./stable.ts",
      },
    })),
    writeFile(files[4]!, "export interface ImportType {}\n"),
    writeFile(files[5]!, "export interface RequireType {}\n"),
    writeFile(files[6]!, "export interface StableType {}\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const staticPaths = resolver.typeScriptStaticConfig().paths;
  assert.ok(!Object.hasOwn(staticPaths, "phase-split"));
  assert.deepEqual(staticPaths["phase-split/stable"], ["packages/phase-split/stable.ts"]);
  const owner = workspace.packages.find((record) => record.name === "workspace-phase-consumer")!;
  const targetPath = (resolution: Awaited<ReturnType<ModuleResolver["resolve"]>>): string | null => (
    resolution.targets[0]?.kind === "file" ? resolution.targets[0].absolutePath : null
  );
  assert.equal(
    targetPath(await resolver.resolve(rawDependency("phase-split", { useTypesCondition: true }), files[2]!, owner)),
    files[4],
  );
  assert.equal(
    targetPath(await resolver.resolve(rawDependency("phase-split", {
      kind: "import_equals",
      useTypesCondition: true,
    }), files[2]!, owner)),
    files[5],
  );
});

test("TypeScript paths use the nearest whole-option declaration and its config directory", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-path-extends-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "configs", "targets"), { recursive: true });
  await mkdir(path.join(root, "src"), { recursive: true });
  const relatives = [
    "package.json",
    "tsconfig.json",
    "configs/base.json",
    "configs/targets/parent.ts",
    "src/child.ts",
    "index.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({ name: "path-extends", version: "1.0.0" })),
    writeFile(files[1]!, JSON.stringify({
      extends: "./configs/base.json",
      compilerOptions: {
        baseUrl: "./ignored-by-ts7-paths",
        paths: { "@child": ["src/child"] },
      },
    })),
    writeFile(files[2]!, JSON.stringify({ compilerOptions: { paths: { "@parent": ["./targets/parent"] } } })),
    writeFile(files[3]!, "export const parent = true;\n"),
    writeFile(files[4]!, "export const child = true;\n"),
    writeFile(files[5]!, "export {};\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages[0]!;
  const child = await resolver.resolve(rawDependency("@child"), files[5]!, owner);
  const parent = await resolver.resolve(rawDependency("@parent"), files[5]!, owner);
  assert.equal(child.status, "resolved");
  assert.equal(child.targets[0]?.kind, "file");
  assert.equal(child.targets[0]?.kind === "file" ? child.targets[0].absolutePath : null, files[4]);
  assert.equal(parent.status, "unresolved");
  assert.equal(parent.reason, "package_name_invalid");
  assert.deepEqual(Object.keys(resolver.typeScriptStaticConfig().paths).filter((key) => key.startsWith("@")), ["@child"]);
});

test("TypeScript file substitutions and directory package entries select only the first valid file", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-file-substitution-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "dir"), { recursive: true });
  const relatives = [
    "package.json",
    "tsconfig.json",
    "index.ts",
    "target.d.ts",
    "target.js",
    "component.ts",
    "component.jsx",
    "only.mts",
    "dir/package.json",
    "dir/entry.d.ts",
    "dir/index.ts",
    "dir/typings.d.ts",
    "data.json",
    "asset.md",
    "View.astro",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({ name: "file-substitution", version: "1.0.0" })),
    writeFile(files[1]!, JSON.stringify({ compilerOptions: { paths: {
      "@dir": ["dir"],
      "@query/*": ["*"],
      "@asset": ["asset.md"],
      "@multi/*/*": ["component.ts"],
      "@multi-replacement/*": ["component**.ts"],
    } } })),
    writeFile(files[2]!, "export {};\n"),
    writeFile(files[3]!, "export interface Target {}\n"),
    writeFile(files[4]!, "export const target = true;\n"),
    writeFile(files[5]!, "export const component = 'ts';\n"),
    writeFile(files[6]!, "export const component = 'jsx';\n"),
    writeFile(files[7]!, "export const only = true;\n"),
    writeFile(files[8]!, JSON.stringify({ typings: "typings.d.ts", types: "entry.d.ts", main: "index.ts" })),
    writeFile(files[9]!, "export interface DirectoryEntry {}\n"),
    writeFile(files[10]!, "export const directoryIndex = true;\n"),
    writeFile(files[11]!, "export interface PreferredDirectoryEntry {}\n"),
    writeFile(files[12]!, "{}\n"),
    writeFile(files[13]!, "# asset\n"),
    writeFile(files[14]!, "<div />\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages[0]!;
  const targetPath = (resolution: Awaited<ReturnType<ModuleResolver["resolve"]>>): string | null => (
    resolution.targets[0]?.kind === "file" ? resolution.targets[0].absolutePath : null
  );
  assert.equal(targetPath(await resolver.resolve(rawDependency("./target"), files[2]!, owner)), files[3]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("./component.jsx"), files[2]!, owner)), files[5]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("./dir"), files[2]!, owner)), files[11]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("@dir"), files[2]!, owner)), files[11]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("./component?raw"), files[2]!, owner)), files[5]);
  assert.equal((await resolver.resolve(rawDependency("./component?raw", { useTypesCondition: true }), files[2]!, owner)).status, "unresolved");
  assert.equal(targetPath(await resolver.resolve(rawDependency("/component"), files[2]!, owner)), files[5]);
  assert.equal((await resolver.resolve(rawDependency("/component", { useTypesCondition: true }), files[2]!, owner)).status, "unresolved");
  assert.equal(targetPath(await resolver.resolve(rawDependency("@query/component?raw"), files[2]!, owner)), files[5]);
  assert.ok((await resolver.resolve(rawDependency("@query/component?raw", { useTypesCondition: true }), files[2]!, owner))
    .targets.every((target) => target.kind !== "file"));
  assert.equal(targetPath(await resolver.resolve(rawDependency("./data.json"), files[2]!, owner)), files[12]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("./data"), files[2]!, owner)), files[12]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("./asset.md"), files[2]!, owner)), files[13]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("./View.astro"), files[2]!, owner)), files[14]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("./data.json", { useTypesCondition: true }), files[2]!, owner)), files[12]);
  for (const specifier of ["./data", "./asset.md", "./View.astro", "@asset"]) {
    const semantic = await resolver.resolve(rawDependency(specifier, { useTypesCondition: true }), files[2]!, owner);
    assert.equal(semantic.reason, "asset_type_declaration_unavailable", specifier);
    assert.ok(semantic.targets.every((target) => target.kind !== "file"), specifier);
  }
  assert.ok((await resolver.resolve(rawDependency("@multi/a/b"), files[2]!, owner))
    .targets.every((target) => target.kind !== "file"));
  assert.ok(!Object.hasOwn(resolver.typeScriptStaticConfig().paths, "@multi-replacement/*"));
  assert.ok((await resolver.resolve(rawDependency("@multi-replacement/a"), files[2]!, owner))
    .targets.every((target) => target.kind !== "file"));
  assert.equal((await resolver.resolve(rawDependency("./only"), files[2]!, owner)).status, "unresolved");
});

test("legacy package fields follow runtime and effective-types precedence independently", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-legacy-entry-order-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "all-fields"), { recursive: true }),
    mkdir(path.join(root, "packages", "runtime-fields"), { recursive: true }),
    mkdir(path.join(root, "packages", "query-fields"), { recursive: true }),
  ]);
  const relatives = [
    "package.json",
    "index.ts",
    "packages/all-fields/package.json",
    "packages/all-fields/typings.d.ts",
    "packages/all-fields/types.d.ts",
    "packages/all-fields/module.ts",
    "packages/all-fields/main.ts",
    "packages/runtime-fields/package.json",
    "packages/runtime-fields/module.ts",
    "packages/runtime-fields/main.ts",
    "packages/query-fields/package.json",
    "packages/query-fields/types.d.ts",
    "packages/query-fields/main.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({
      name: "legacy-order-root",
      workspaces: ["packages/*"],
      dependencies: { "all-fields": "workspace:*", "runtime-fields": "workspace:*", "query-fields": "workspace:*" },
    })),
    writeFile(files[1]!, "export {};\n"),
    writeFile(files[2]!, JSON.stringify({
      name: "all-fields",
      version: "1.0.0",
      typings: "typings.d.ts",
      types: "types.d.ts",
      module: "module.ts",
      main: "main.ts",
    })),
    writeFile(files[3]!, "export interface TypingsEntry {}\n"),
    writeFile(files[4]!, "export interface TypesEntry {}\n"),
    writeFile(files[5]!, "export const moduleEntry = true;\n"),
    writeFile(files[6]!, "export const mainEntry = true;\n"),
    writeFile(files[7]!, JSON.stringify({
      name: "runtime-fields",
      version: "1.0.0",
      module: "module.ts",
      main: "main.ts",
    })),
    writeFile(files[8]!, "export const moduleEntry = true;\n"),
    writeFile(files[9]!, "export const mainEntry = true;\n"),
    writeFile(files[10]!, JSON.stringify({
      name: "query-fields",
      version: "1.0.0",
      types: "types.d.ts?raw",
      main: "main.ts",
    })),
    writeFile(files[11]!, "export interface QueryTypesEntry {}\n"),
    writeFile(files[12]!, "export const queryMainEntry = true;\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "legacy-order-root")!;
  const targetPath = (resolution: Awaited<ReturnType<ModuleResolver["resolve"]>>): string | null => (
    resolution.targets[0]?.kind === "file" ? resolution.targets[0].absolutePath : null
  );
  assert.equal(targetPath(await resolver.resolve(rawDependency("all-fields"), files[1]!, owner)), files[5]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("all-fields", { useTypesCondition: true }), files[1]!, owner)), files[3]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("runtime-fields", { useTypesCondition: true }), files[1]!, owner)), files[9]);
  assert.equal(targetPath(await resolver.resolve(rawDependency("query-fields", { useTypesCondition: true }), files[1]!, owner)), files[12]);
});

test("effective-types resolution treats top-level falsy exports as disabled", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-falsy-exports-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const packages = [
    { name: "null-exports", value: null },
    { name: "false-exports", value: false },
    { name: "zero-exports", value: 0 },
    { name: "empty-exports", value: "" },
  ] as const;
  await Promise.all(packages.map(({ name }) => mkdir(path.join(root, "packages", name), { recursive: true })));
  const relatives = [
    "package.json",
    "index.ts",
    ...packages.flatMap(({ name }) => [
      `packages/${name}/package.json`,
      `packages/${name}/types.d.ts`,
      `packages/${name}/main.js`,
    ]),
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({
      name: "falsy-exports-root",
      workspaces: ["packages/*"],
      dependencies: Object.fromEntries(packages.map(({ name }) => [name, "workspace:*"])),
    })),
    writeFile(files[1]!, "export {};\n"),
    ...packages.flatMap(({ name, value }, index) => {
      const offset = 2 + index * 3;
      return [
        writeFile(files[offset]!, JSON.stringify({
          name,
          version: "1.0.0",
          exports: value,
          types: "types.d.ts",
          main: "main.js",
        })),
        writeFile(files[offset + 1]!, "export interface TypesEntry {}\n"),
        writeFile(files[offset + 2]!, "export const mainEntry = true;\n"),
      ];
    }),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "falsy-exports-root")!;
  for (const { name, value } of packages) {
    const semantic = await resolver.resolve(rawDependency(name, { useTypesCondition: true }), files[1]!, owner);
    assert.equal(
      semantic.targets[0]?.kind === "file" ? path.basename(semantic.targets[0].absolutePath) : null,
      "types.d.ts",
      name,
    );
    const runtime = await resolver.resolve(rawDependency(name), files[1]!, owner);
    if (value === null) {
      assert.equal(runtime.targets[0]?.kind === "file" ? path.basename(runtime.targets[0].absolutePath) : null, "main.js");
    } else {
      assert.equal(runtime.status, "unresolved", name);
    }
  }
});

test("absent or falsy exports disable semantic package self-name resolution", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-falsy-self-reference-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const cases = [
    { label: "absent", present: false, value: null as unknown },
    { label: "null", present: true, value: null as unknown },
    { label: "false", present: true, value: false as unknown },
    { label: "zero", present: true, value: 0 as unknown },
    { label: "empty", present: true, value: "" as unknown },
  ];
  for (const { label, present, value } of cases) {
    const caseRoot = path.join(root, label);
    await mkdir(caseRoot, { recursive: true });
    const files = ["package.json", "index.ts", "types.d.ts", "main.js"]
      .map((relative) => path.join(caseRoot, relative));
    await Promise.all([
      writeFile(files[0]!, JSON.stringify({
        name: "falsy-self-reference",
        version: "1.0.0",
        ...(present ? { exports: value } : {}),
        types: "types.d.ts",
        main: "main.js",
      })),
      writeFile(files[1]!, "export {};\n"),
      writeFile(files[2]!, "export interface SelfType {}\n"),
      writeFile(files[3]!, "export const selfMain = true;\n"),
    ]);
    const workspace = await discoverWorkspace(caseRoot, files);
    const resolver = await ModuleResolver.create(workspace, files);
    const owner = workspace.packages[0]!;
    const semantic = await resolver.resolve(
      rawDependency("falsy-self-reference", { useTypesCondition: true }),
      files[1]!,
      owner,
    );
    assert.ok(semantic.targets.every((target) => target.kind !== "file"), label);
    assert.ok(!semantic.targets.some((target) => target.kind === "workspace_package"), label);
  }
});

test("the custom conditions of a tsconfig select the exports for types", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-custom-conditions-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const contents: Record<string, string> = {
    "package.json": JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }),
    "tsconfig.base.json": JSON.stringify({ compilerOptions: { customConditions: ["@w/source"] } }),
    "packages/lib/package.json": JSON.stringify({
      name: "@w/lib",
      version: "1.0.0",
      exports: {
        ".": { "@w/source": "./src/index.ts", types: "./dist/index.d.ts", default: "./dist/index.js" },
        "./source-only": { "@w/source": "./src/index.ts" },
        "./internal": { "@w/source": "./src/index.ts", default: null },
        "./*": { "@w/source": "./src/*.ts", types: "./dist/*.d.ts" },
        "./mode": { require: "./src/index.ts", types: "./dist/index.d.ts" },
        "./missing": { "@w/source": "./src/missing.ts", default: "./dist/missing.js" },
        "./invalid": { browser: "../invalid.js", node: { "@w/source": "./src/index.ts", default: "./dist/index.js" } },
        "./blocked": { browser: null, node: { "@w/source": "./src/index.ts", default: "./dist/index.js" } },
      },
    }),
    "packages/lib/src/index.ts": "export const v = 1;\n",
  };
  const configs = { inherits: { extends: "../../tsconfig.base.json" }, resets: { extends: "../../tsconfig.base.json", compilerOptions: { customConditions: [] } }, lacks: {}, partly: { files: ["main.ts"], references: [{ path: "./tsconfig.test.json" }] }, mode: { compilerOptions: { customConditions: ["require"] } }, unread: { extends: ["../../tsconfig.base.json", "@company/tsconfig"] } };
  contents["packages/partly/tsconfig.test.json"] = JSON.stringify({ extends: "../../tsconfig.base.json", files: ["main.ts"] });
  for (const [name, config] of Object.entries(configs)) {
    contents[`packages/${name}/package.json`] = JSON.stringify({ name, version: "1.0.0", dependencies: { "@w/lib": "workspace:*", published: "1.0.0" }, imports: { "#lib": { "@w/source": "@w/lib" }, "#published": { "@w/source": "./main.ts", default: "published" } } });
    contents[`packages/${name}/tsconfig.json`] = JSON.stringify(config);
    contents[`packages/${name}/main.ts`] = "export {};\n";
  }
  const write = async (relatives: string[]): Promise<void> => {
    for (const relative of relatives) {
      await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
      await writeFile(path.join(root, relative), contents[relative] ?? "export {};\n");
    }
  };
  const load = async (relatives: string[]) => {
    await write(relatives);
    const files = relatives.map((relative) => path.join(root, relative));
    const workspace = await discoverWorkspace(root, files);
    const resolver = await ModuleResolver.create(workspace, files);
    const main = (name: string): string => path.join(root, `packages/${name}/main.ts`);
    const resolve = (name: string, specifier: string, useTypesCondition: boolean) => (
      resolver.resolve(rawDependency(specifier, { useTypesCondition }), main(name), workspace.packages.find((record) => record.name === name)!)
    );
    const outcomeOf = async (name: string, specifier: string, useTypesCondition: boolean): Promise<string> => {
      const { status, precision, targets } = await resolve(name, specifier, useTypesCondition);
      const found = targets.map((target) => target.kind === "file" ? path.relative(root, target.absolutePath) : target.kind);
      return [status, precision, ...found].join(" ");
    };
    const mappingFor = async (specifier: string, ...names: string[]): Promise<readonly string[] | undefined> => (
      (await resolver.compilerConfigFor([], names.map((name) => ({ specifier, sourceFile: main(name) })))).paths[specifier]
    );
    const typesReasonOf = async (name: string, specifier: string) => (await resolve(name, specifier, true)).reason;
    return { outcomeOf, typesReasonOf, mappingFor };
  };

  const unbuilt = await load(Object.keys(contents));
  const source = "packages/lib/src/index.ts";
  assert.equal(await unbuilt.outcomeOf("inherits", "@w/lib", true), `resolved exact ${source}`);
  assert.equal(await unbuilt.outcomeOf("inherits", "#lib", true), `resolved exact ${source}`);
  for (const name of ["resets", "lacks"]) assert.equal(await unbuilt.outcomeOf(name, "@w/lib", true), "unresolved heuristic", name);
  for (const name of ["inherits", "lacks"]) {
    assert.equal(await unbuilt.outcomeOf(name, "@w/lib", false), `candidates heuristic ${source}`, name);
    assert.equal(await unbuilt.outcomeOf(name, "@w/lib/source-only", false), `candidates heuristic ${source}`, name);
    assert.equal(await unbuilt.outcomeOf(name, "@w/lib/internal", false), `candidates heuristic ${source}`, name);
    assert.equal(await unbuilt.outcomeOf(name, "@w/lib/missing", false), "unresolved heuristic", name);
  }
  assert.deepEqual(await unbuilt.mappingFor("@w/lib", "inherits"), [source]);
  assert.equal(await unbuilt.mappingFor("@w/lib", "inherits", "lacks"), undefined, "one table cannot serve both");

  const declaration = "packages/lib/dist/index.d.ts";
  const built = await load([...Object.keys(contents), declaration, "packages/lib/dist/generated.d.ts", "packages/lib/dist/index.js"]);
  assert.equal(await built.outcomeOf("inherits", "@w/lib", true), `resolved exact ${source}`);
  assert.equal(await built.outcomeOf("lacks", "@w/lib", true), `resolved exact ${declaration}`);
  assert.deepEqual(await built.mappingFor("@w/lib", "inherits"), [source]);
  for (const importers of [["lacks", "resets"], ["inherits", "lacks"]]) assert.deepEqual(await built.mappingFor("@w/lib", ...importers), [declaration]);
  assert.deepEqual(await built.mappingFor("@w/lib/generated", "inherits"), ["packages/lib/dist/generated.d.ts"], "without a source, the next branch applies");
  assert.equal(await built.outcomeOf("lacks", "@w/lib/mode", true), `resolved exact ${declaration}`);
  assert.equal(await built.outcomeOf("mode", "@w/lib/mode", true), `resolved exact ${source}`);
  for (const specifier of ["@w/lib/invalid", "@w/lib/blocked"]) assert.equal(await built.outcomeOf("lacks", specifier, false), "unresolved heuristic", specifier);
  for (const name of ["partly", "unread"]) {
    assert.equal(await built.outcomeOf(name, "@w/lib", true), `candidates overapprox ${declaration} ${source}`, name);
    assert.equal(await built.outcomeOf(name, "#lib", true), `candidates overapprox ${source}`, name);
    assert.deepEqual(await built.mappingFor("@w/lib", name), [declaration], name);
    assert.equal(await built.outcomeOf(name, "#published", true), `candidates overapprox external_package packages/${name}/main.ts`, name);
  }

  contents["packages/partly/tsconfig.test.json"] = JSON.stringify({ extends: "../../tsconfig.base.json", compilerOptions: { paths: { "@w/lib": ["./mock.ts"], "@app/*": ["./*"] } }, files: ["main.ts"] });
  const aliased = await load([...Object.keys(contents), declaration, "packages/partly/mock.ts", "packages/partly/logo.png"]);
  assert.equal(await aliased.outcomeOf("partly", "@w/lib", true), `candidates overapprox ${declaration} packages/partly/mock.ts`, "the project with the condition has the alias");
  assert.equal(await aliased.outcomeOf("partly", "@app/mock", true), "candidates overapprox packages/partly/mock.ts", "nothing lists the package that the other project means");
  assert.equal(await aliased.typesReasonOf("partly", "@app/mock"), "path_alias_differs_between_projects");
  assert.equal(await aliased.typesReasonOf("partly", "@app/logo.png"), "asset_type_declaration_unavailable");

  contents["packages/partly/tsconfig.json"] = JSON.stringify({ files: ["main.ts"], references: [{ path: "./tsconfig.test.json" }, { path: "./tsconfig.unread.json" }], compilerOptions: { customConditions: ["other"], paths: { "@app/*": ["./*"] } } });
  contents["packages/partly/tsconfig.base.json"] = JSON.stringify({ compilerOptions: { paths: { "@app/*": ["./*"] } } });
  contents["packages/partly/tsconfig.unread.json"] = JSON.stringify({ extends: ["./tsconfig.base.json", "@company/tsconfig"], files: ["main.ts"] });
  const uncertain = await load([...Object.keys(contents), "packages/partly/mock.ts"]);
  assert.equal(await uncertain.outcomeOf("partly", "@app/mock", true), "candidates overapprox packages/partly/mock.ts", "an unread config may replace the alias");

  contents["packages/partly/tsconfig.json"] = JSON.stringify({ files: ["main.ts"], references: [{ path: "./tsconfig.unread.json" }] });
  contents["packages/partly/tsconfig.base.json"] = JSON.stringify({ compilerOptions: { customConditions: ["@w/source"], paths: { "@w/lib": ["./mock.ts"] } } });
  const replaceable = await load([...Object.keys(contents), declaration, "packages/partly/mock.ts"]);
  assert.equal(await replaceable.outcomeOf("partly", "@w/lib", true), `candidates overapprox ${declaration} ${source} packages/partly/mock.ts`, "without the alias, the condition applies");
});

test("package exports use ordered first-match profiles, type fallbacks, and fail-closed partial branches", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-ordered-exports-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const packageRoot = path.join(root, "packages", "conditional");
  await mkdir(packageRoot, { recursive: true });
  const relatives = [
    "package.json",
    "index.ts",
    "packages/conditional/package.json",
    "packages/conditional/browser.ts",
    "packages/conditional/default.ts",
    "packages/conditional/node.ts",
    "packages/conditional/types.d.ts",
    "packages/conditional/runtime.ts",
    "packages/conditional/safe.ts",
    "packages/conditional/private.ts",
    "packages/conditional/alpha.ts",
    "packages/conditional/beta.ts",
    "packages/conditional/custom-default.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({
      name: "ordered-exports-root",
      workspaces: ["packages/*"],
      dependencies: { "conditional-package": "workspace:*" },
    })),
    writeFile(files[1]!, "export {};\n"),
    writeFile(files[2]!, JSON.stringify({
      name: "conditional-package",
      version: "1.0.0",
      exports: {
        ".": {
          browser: "./browser.ts",
          default: "./default.ts",
          node: "./node.ts",
        },
        "./partial": { browser: "./missing.ts", default: "./default.ts" },
        "./array": {
          types: ["./missing.d.ts", "./types.d.ts"],
          default: ["./missing.js", "./runtime.ts"],
        },
        "./supported": { "types@>=7 <8": "./types.d.ts", default: "./runtime.ts" },
        "./caret": { "types@^7.0": "./types.d.ts", default: "./runtime.ts" },
        "./tilde": { "types@~7.0": "./types.d.ts", default: "./runtime.ts" },
        "./wildcard": { "types@7.x": "./types.d.ts", default: "./runtime.ts" },
        "./hyphen": { "types@6 - 7.0.2": "./types.d.ts", default: "./runtime.ts" },
        "./prerelease": { "types@>=7.0.0-beta.1": "./types.d.ts", default: "./runtime.ts" },
        "./disjunction": { "types@^6 || ^7": "./types.d.ts", default: "./runtime.ts" },
        "./build": { "types@7.0.2+build.1": "./types.d.ts", default: "./runtime.ts" },
        "./empty-range": { "types@": "./types.d.ts", default: "./runtime.ts" },
        "./unsupported": { "types@not-a-range": "./types.d.ts", default: "./runtime.ts" },
        "./leading-v": { "types@v7": "./types.d.ts", default: "./runtime.ts" },
        "./partial-build": { "types@7+build": "./types.d.ts", default: "./runtime.ts" },
        "./invalid-build": { "types@7.0.2+???": "./types.d.ts", default: "./runtime.ts" },
        "./overflow": { "types@4294967296": "./types.d.ts", default: "./runtime.ts" },
        "./operator-space": { "types@>= 7": "./types.d.ts", default: "./runtime.ts" },
        "./form-feed-space": { "types@>=7.0.0\f<8.0.0": "./types.d.ts", default: "./runtime.ts" },
        "./next-line-boundary": { "types@\u0085>=7.0.0\u0085": "./types.d.ts", default: "./runtime.ts" },
        "./unicode-space": { "types@>=7.0.0\u00a0<8.0.0": "./types.d.ts", default: "./runtime.ts" },
        "./vertical-tab-space": { "types@>=7.0.0\v<8.0.0": "./types.d.ts", default: "./runtime.ts" },
        "./bom-boundary": { "types@\ufeff>=7.0.0\ufeff": "./types.d.ts", default: "./runtime.ts" },
        "./semantic": { browser: "./browser.ts", types: "./types.d.ts", default: "./runtime.ts" },
        "./semantic-runtime-only": { alpha: "./alpha.ts", production: "./default.ts", types: "./types.d.ts", default: "./runtime.ts" },
        "./empty-array-target": { import: [], default: "./safe.ts" },
        "./scalar-target": { import: 42, default: "./safe.ts" },
        "./type-object": { types: "./missing.d.ts", default: "./types.d.ts" },
        "./query-only": { types: "./types.d.ts?raw" },
        "./*/*": "./alpha.ts",
        "./capture/*": "./safe.ts",
        "./custom": { alpha: "./alpha.ts", beta: "./beta.ts", default: "./custom-default.ts" },
        "./numeric": { "0": "./node.ts", default: "./default.ts" },
        "./unsafe": { browser: "./a/../private.ts", default: "./safe.ts" },
        "./encoded": { browser: "./a/%2e%2e/private.ts", default: "./safe.ts" },
      },
    })),
    ...files.slice(3).map((file) => writeFile(file, `export const value = ${JSON.stringify(path.basename(file))};\n`)),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "ordered-exports-root")!;
  assert.ok(!Object.keys(resolver.typeScriptStaticConfig().paths).some((pattern) => pattern.includes("*/*")));
  const paths = (resolution: Awaited<ReturnType<ModuleResolver["resolve"]>>): string[] => resolution.targets
    .filter((target): target is Extract<(typeof resolution.targets)[number], { kind: "file" }> => target.kind === "file")
    .map((target) => path.relative(root, target.absolutePath).replaceAll("\\", "/"))
    .sort();
  assert.equal((await resolver.resolve(rawDependency("conditional-package/*/*"), files[1]!, owner)).status, "unresolved");
  for (const specifier of [
    "conditional-package/capture/node_modules/private",
    "conditional-package/capture/../private",
    "conditional-package/capture/%2e%2e/private",
  ]) {
    assert.equal((await resolver.resolve(rawDependency(specifier), files[1]!, owner)).status, "unresolved", specifier);
  }

  const rootExport = await resolver.resolve(rawDependency("conditional-package"), files[1]!, owner);
  assert.deepEqual(paths(rootExport), [
    "packages/conditional/browser.ts",
    "packages/conditional/default.ts",
  ]);
  assert.ok(!paths(rootExport).includes("packages/conditional/node.ts"));

  const partial = await resolver.resolve(rawDependency("conditional-package/partial"), files[1]!, owner);
  assert.equal(partial.status, "unresolved");
  assert.match(partial.reason ?? "", /partially_unavailable/u);

  const typeArray = await resolver.resolve(rawDependency("conditional-package/array", { typeOnly: true }), files[1]!, owner);
  assert.deepEqual(paths(typeArray), ["packages/conditional/types.d.ts"]);
  const runtimeArray = await resolver.resolve(rawDependency("conditional-package/array"), files[1]!, owner);
  assert.equal(runtimeArray.status, "unresolved");
  assert.match(runtimeArray.reason ?? "", /target_not_found/u);

  const supported = await resolver.resolve(rawDependency("conditional-package/supported", { typeOnly: true }), files[1]!, owner);
  assert.deepEqual(paths(supported), ["packages/conditional/types.d.ts"]);
  for (const subpath of [
    "caret", "tilde", "wildcard", "hyphen", "prerelease", "disjunction", "build", "empty-range",
    "form-feed-space", "next-line-boundary",
  ]) {
    const versioned = await resolver.resolve(rawDependency(`conditional-package/${subpath}`, { typeOnly: true }), files[1]!, owner);
    assert.deepEqual(paths(versioned), ["packages/conditional/types.d.ts"], subpath);
  }
  for (const subpath of [
    "unsupported", "leading-v", "partial-build", "invalid-build", "overflow", "operator-space",
    "unicode-space", "vertical-tab-space", "bom-boundary",
  ]) {
    const unsupported = await resolver.resolve(rawDependency(`conditional-package/${subpath}`, { typeOnly: true }), files[1]!, owner);
    assert.deepEqual(paths(unsupported), ["packages/conditional/runtime.ts"], subpath);
  }
  const typeObject = await resolver.resolve(rawDependency("conditional-package/type-object", { typeOnly: true }), files[1]!, owner);
  assert.deepEqual(paths(typeObject), ["packages/conditional/types.d.ts"]);
  assert.equal((await resolver.resolve(
    rawDependency("conditional-package/query-only", { useTypesCondition: true }),
    files[1]!,
    owner,
  )).status, "unresolved");
  assert.equal((await resolver.resolve(rawDependency("conditional-package/a/b"), files[1]!, owner)).status, "unresolved");
  const syntaxValue = await resolver.resolve(rawDependency("conditional-package/semantic"), files[1]!, owner);
  assert.deepEqual(paths(syntaxValue), ["packages/conditional/browser.ts", "packages/conditional/runtime.ts"]);
  const semanticValue = await resolver.resolve(rawDependency("conditional-package/semantic", { useTypesCondition: true }), files[1]!, owner);
  assert.deepEqual(paths(semanticValue), ["packages/conditional/types.d.ts"]);
  assert.deepEqual(semanticValue.targetConditions, [WEB_CONDITION]);
  const semanticRuntimeConditions = await resolver.resolve(
    rawDependency("conditional-package/semantic-runtime-only", { useTypesCondition: true }),
    files[1]!,
    owner,
  );
  assert.deepEqual(paths(semanticRuntimeConditions), ["packages/conditional/types.d.ts"]);
  for (const subpath of ["empty-array-target", "scalar-target"]) {
    const runtimeInvalid = await resolver.resolve(rawDependency(`conditional-package/${subpath}`), files[1]!, owner);
    assert.equal(runtimeInvalid.status, "unresolved", subpath);
    const semanticFallback = await resolver.resolve(
      rawDependency(`conditional-package/${subpath}`, { useTypesCondition: true }),
      files[1]!,
      owner,
    );
    assert.deepEqual(paths(semanticFallback), ["packages/conditional/safe.ts"], subpath);
  }

  const custom = await resolver.resolve(rawDependency("conditional-package/custom"), files[1]!, owner);
  assert.deepEqual(paths(custom), [
    "packages/conditional/alpha.ts",
    "packages/conditional/beta.ts",
    "packages/conditional/custom-default.ts",
  ]);
  const customCondition = JSON.stringify(custom.condition);
  assert.match(customCondition, /"op":"defined","key":"package\.exports\.condition:alpha"/u);
  assert.match(customCondition, /"op":"not"/u);
  assert.doesNotMatch(customCondition, /"key":"package\.exports\.condition","value":"alpha"/u);
  const numeric = await resolver.resolve(rawDependency("conditional-package/numeric"), files[1]!, owner);
  assert.equal(numeric.status, "unresolved");
  assert.match(numeric.reason ?? "", /target_invalid/u);

  const unsafe = await resolver.resolve(rawDependency("conditional-package/unsafe"), files[1]!, owner);
  assert.equal(unsafe.status, "unresolved");
  assert.ok(!paths(unsafe).includes("packages/conditional/private.ts"));
  const encoded = await resolver.resolve(rawDependency("conditional-package/encoded"), files[1]!, owner);
  assert.equal(encoded.status, "unresolved");
});

test("alias misses fall through and package self-reference wins before external selection", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-alias-package-fallback-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src"), { recursive: true });
  await mkdir(path.join(root, "node_modules", "external-package"), { recursive: true });
  await mkdir(path.join(root, "node_modules", "self-package"), { recursive: true });
  const relatives = [
    "package.json",
    "tsconfig.json",
    "index.ts",
    "src/self.ts",
    "node_modules/external-package/package.json",
    "node_modules/external-package/index.js",
    "node_modules/self-package/package.json",
    "node_modules/self-package/index.js",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({
      name: "self-package",
      version: "1.0.0",
      exports: "./src/self.ts",
      dependencies: { "external-package": "1.0.0" },
    })),
    writeFile(files[1]!, JSON.stringify({
      compilerOptions: {
        paths: {
          "self-package": ["missing-self.ts"],
          "external-package": ["missing-external.ts"],
        },
      },
    })),
    writeFile(files[2]!, "export {};\n"),
    writeFile(files[3]!, "export const self = true;\n"),
    writeFile(files[4]!, JSON.stringify({ name: "external-package", version: "1.0.0", main: "index.js" })),
    writeFile(files[5]!, "export const external = true;\n"),
    writeFile(files[6]!, JSON.stringify({ name: "self-package", version: "9.0.0", main: "index.js" })),
    writeFile(files[7]!, "export const wrongSelf = true;\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "self-package")!;
  const self = await resolver.resolve(rawDependency("self-package"), files[2]!, owner);
  assert.equal(self.status, "resolved");
  assert.equal(self.targets[0]?.kind === "file" ? self.targets[0].absolutePath : null, files[3]);
  const external = await resolver.resolve(rawDependency("external-package"), files[2]!, owner);
  assert.equal(external.status, "external");
  assert.doesNotMatch(external.reason ?? "", /path_alias_target_not_found/u);
});

test("only a specifier that can name an npm package, or that the repository lists, is external", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-package-names-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const contents = new Map([
    ["package.json", JSON.stringify({ name: "names", version: "1.0.0", dependencies: { "~declared": "1.0.0" } })],
    ["package-lock.json", JSON.stringify({
      lockfileVersion: 3,
      packages: { "": { name: "names" }, "node_modules/~locked": { version: "1.0.0" } },
    })],
    ["tsconfig.json", JSON.stringify({ compilerOptions: { paths: { "#/*": ["./src/*"], "~/*": ["./src/*"] } } })],
    ["node_modules/~installed/package.json", JSON.stringify({ name: "~installed", version: "1.0.0", main: "index.js" })],
    ["node_modules/~installed/index.js", "export {};\n"],
    ["node_modules/unversioned/package.json", JSON.stringify({ name: "unversioned", main: "index.js" })],
    ["node_modules/unversioned/index.js", "export {};\n"],
    ["src/main.ts", "export {};\n"],
  ]);
  for (const [relative, content] of contents) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), content);
  }
  const files = [...contents.keys()].map((relative) => path.join(root, relative));
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const resolved = async (specifier: string) => {
    const { status, reason } = await resolver.resolve(rawDependency(specifier), path.join(root, "src", "main.ts"), workspace.packages[0]!);
    return [status, reason];
  };
  for (const specifier of ["@/x", "@", "@scope", "$lib/x", "_components/x", "!!raw-loader!./x", "raw-loader?esModule=false!./x", "node_modules/x", "@/../package.json", "@installed", "@/x?raw", "$lib/x.svg?base=https://example.com/", "node_modules?raw"]) {
    assert.deepEqual([specifier, ...await resolved(specifier)], [specifier, "unresolved", "package_name_invalid"]);
  }
  // The scan read the alias, so the reason also names the missing target.
  assert.deepEqual(await resolved("~/missing"), ["unresolved", "package_name_invalid,path_alias_target_not_found"]);
  for (const specifier of ["not-declared", "@scope/not-declared", "JSONStream", "npm:not-declared", "not-declared?raw", "@scope/not-declared#hash"]) {
    assert.deepEqual(await resolved(specifier), ["external", "package_not_declared_or_locked,external_package_files_unavailable"], specifier);
  }
  // What `node_modules` has is not reported as missing from the manifests, also without a version or a file.
  assert.deepEqual(await resolved("unversioned"), ["external", "external_package_version_unproven"]);
  assert.doesNotMatch((await resolved("unversioned/missing"))[1] ?? "", /package_not_declared_or_locked/u);
  // A bundler query or a fragment does not change which package is meant.
  for (const suffix of ["", "?raw", "#fragment"]) {
    assert.deepEqual(await resolved(`~declared${suffix}`), ["external", "external_package_files_unavailable"], suffix);
    assert.deepEqual(await resolved(`~locked${suffix}`), ["external", "external_package_files_unavailable"], suffix);
    assert.deepEqual(await resolved(`~installed${suffix}`), ["external", "package_exports_conditions=main"], suffix);
    // TypeScript keeps the suffix, but the package stays the target.
    assert.equal((await resolver.resolve(rawDependency(`~installed${suffix}`, { useTypesCondition: true }), path.join(root, "src", "main.ts"), workspace.packages[0]!)).status, "external", suffix);
  }
});

test("an alias to a file that TypeScript does not load has the outcome of an asset", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-alias-asset-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files = ["package.json", "tsconfig.json", "src/logo.svg", "src/main.ts", "src/data.json", "src/locked.json", "package-lock.json"].map((relative) => path.join(root, relative));
  await mkdir(path.join(root, "src"));
  await writeFile(files[0]!, JSON.stringify({ name: "assets", dependencies: { data: "^1.0.0" } }));
  await writeFile(files[1]!, JSON.stringify({ compilerOptions: { paths: { "@/*": ["./src/*"], "*": ["./src/*"] } } }));
  await writeFile(files[2]!, "<svg/>");
  await writeFile(files[4]!, "{}");
  await writeFile(files[5]!, "{}");
  await writeFile(files[6]!, JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "assets" }, "node_modules/locked": { version: "1.0.0" } } }));
  await writeFile(files[3]!, "export {};\n");
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  for (const specifier of ["./logo.svg", "@/logo.svg", "@/logo.svg?raw", "logo.svg"]) {
    const outcomes = await Promise.all([false, true].map((useTypesCondition) => (
      resolver.resolve(rawDependency(specifier, { useTypesCondition }), files[3]!, workspace.packages[0]!)
    )));
    assert.deepEqual(outcomes.map(({ status, reason }) => [status, reason]), [["resolved", null], ["unresolved", "asset_type_declaration_unavailable"]], specifier);
  }
  const json = await resolver.resolve(rawDependency("@/data.json", { useTypesCondition: true }), files[3]!, workspace.packages[0]!);
  assert.deepEqual([json.status, json.targets.map((target) => target.kind === "file" && target.absolutePath)], ["resolved", [files[4]]]);
  for (const name of ["data", "locked"]) {
    assert.equal((await resolver.resolve(rawDependency(name, { useTypesCondition: true }), files[3]!, workspace.packages[0]!)).status, "external", name);
  }
});

test("a workspace directory whose name cannot be published gets no published candidate", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-unpublishable-name-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const contents = new Map([
    ["package.json", JSON.stringify({ name: "root", workspaces: ["packages/*"] })],
    ["packages/_components/package.json", JSON.stringify({ name: "_components", main: "index.js" })],
    ["packages/_components/index.js", "export {};\n"],
    ["packages/_unnamed/package.json", JSON.stringify({ type: "module", main: "index.js" })],
    ["packages/_unnamed/index.js", "export {};\n"],
    ["main.ts", "export {};\n"],
  ]);
  const files = [...contents.keys()].map((relative) => path.join(root, relative));
  for (const [index, content] of [...contents.values()].entries()) {
    await mkdir(path.dirname(files[index]!), { recursive: true });
    await writeFile(files[index]!, content);
  }
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const { status, precision, reason, targets } = await resolver.resolve(rawDependency("_components"), path.join(root, "main.ts"), workspace.packages.find(({ name }) => name === "root")!);
  assert.deepEqual(targets.map((target) => target.kind === "file" ? target.absolutePath : target.kind), [files[2]]);
  assert.deepEqual([status, precision, reason], ["resolved", "heuristic", "package_exports_conditions=main"]);
  const unnamed = await resolver.resolve(rawDependency("_unnamed"), path.join(root, "main.ts"), workspace.packages.find(({ name }) => name === "root")!);
  assert.deepEqual([unnamed.status, unnamed.reason], ["unresolved", "package_name_invalid"]);
});

test("a query on a package subpath leads to the file only outside TypeScript", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-package-query-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const contents = new Map([
    ["package.json", JSON.stringify({ name: "root", workspaces: ["packages/*"] })],
    ["packages/app/package.json", JSON.stringify({ name: "app", dependencies: { "@fx/ui": "workspace:*" } })],
    ["packages/app/main.ts", "export {};\n"],
    ["packages/ui/package.json", JSON.stringify({ name: "@fx/ui", version: "1.0.0" })],
    ["packages/ui/component.ts", "export {};\n"],
    ["packages/ui/types.ts", "export {};\n"],
  ]);
  for (const [relative, content] of contents) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), content);
  }
  const files = [...contents.keys()].map((relative) => path.join(root, relative));
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const app = workspace.packages.find((record) => record.name === "app")!;
  const targetsOf = async (useTypesCondition: boolean, specifier = "@fx/ui/component?raw") => {
    const dependency = rawDependency(specifier, { useTypesCondition });
    const { targets } = await resolver.resolve(dependency, path.join(root, "packages/app/main.ts"), app);
    return targets.map((target) => target.kind === "file" ? path.relative(root, target.absolutePath) : target.kind);
  };
  assert.deepEqual(await targetsOf(false), ["packages/ui/component.ts"]);
  assert.deepEqual(await targetsOf(true), []);
  // The query is not the path of a file in the package.
  assert.deepEqual(await targetsOf(true, "@fx/ui?types"), []);
});

test("a catch-all alias does not settle a name that no package can have", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-catch-all-alias-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const searchFor = async (pattern: string) => {
    await writeFile(path.join(root, "package.json"), JSON.stringify({ name: "catch-all" }));
    await writeFile(path.join(root, "tsconfig.json"), JSON.stringify({ compilerOptions: { paths: { [pattern]: ["./types/*"] } } }));
    await writeFile(path.join(root, "main.ts"), "export {};\n");
    const files = ["package.json", "tsconfig.json", "main.ts"].map((name) => path.join(root, name));
    const workspace = await discoverWorkspace(root, files);
    const resolver = await ModuleResolver.create(workspace, files);
    const { status, unlocated } = await resolver.resolve(rawDependency("@/x"), files[2]!, workspace.packages[0]!);
    return [status, unlocated?.complete];
  };
  assert.deepEqual(await searchFor("*"), ["unresolved", false]);
  assert.deepEqual(await searchFor("@/*"), ["unresolved", true]);
});

test("mixed package export-map and condition keys fail closed", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-mixed-exports-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const packageRoot = path.join(root, "packages", "mixed");
  await mkdir(packageRoot, { recursive: true });
  const relatives = [
    "package.json",
    "index.ts",
    "packages/mixed/package.json",
    "packages/mixed/x.ts",
    "packages/mixed/y.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({
      name: "mixed-root",
      workspaces: ["packages/*"],
      dependencies: { "mixed-package": "workspace:*" },
    })),
    writeFile(files[1]!, "export {};\n"),
    writeFile(files[2]!, JSON.stringify({
      name: "mixed-package",
      version: "1.0.0",
      exports: { ".": "./x.ts", default: "./y.ts" },
    })),
    writeFile(files[3]!, "export const x = true;\n"),
    writeFile(files[4]!, "export const y = true;\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "mixed-root")!;
  const resolution = await resolver.resolve(rawDependency("mixed-package"), files[1]!, owner);
  assert.equal(resolution.status, "unresolved");
  assert.match(resolution.reason ?? "", /exports_configuration_invalid/u);
});

test("external lookup never falls through a nearer package boundary to a root installation", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-nearest-package-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const app = path.join(root, "packages", "app");
  const nearest = path.join(app, "node_modules", "nearest-package");
  const upper = path.join(root, "node_modules", "nearest-package");
  const nearestManifestless = path.join(app, "node_modules", "manifestless-package");
  const upperManifestless = path.join(root, "node_modules", "manifestless-package");
  await Promise.all([
    mkdir(nearest, { recursive: true }),
    mkdir(upper, { recursive: true }),
    mkdir(nearestManifestless, { recursive: true }),
    mkdir(upperManifestless, { recursive: true }),
  ]);
  const relatives = [
    "package.json",
    "packages/app/package.json",
    "packages/app/index.ts",
    "packages/app/node_modules/nearest-package/package.json",
    "node_modules/nearest-package/package.json",
    "node_modules/nearest-package/private.js",
    "packages/app/node_modules/manifestless-package/index.js",
    "node_modules/manifestless-package/package.json",
    "node_modules/manifestless-package/index.js",
    "package-lock.json",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({ name: "nearest-root", packageManager: "npm@11.0.0", workspaces: ["packages/*"] })),
    writeFile(files[1]!, JSON.stringify({
      name: "nearest-app",
      version: "1.0.0",
      dependencies: { "nearest-package": "1.0.0", "manifestless-package": "^1 || ^2" },
    })),
    writeFile(files[2]!, "export {};\n"),
    writeFile(files[3]!, JSON.stringify({
      name: "nearest-package",
      version: "1.0.0",
      exports: { "./public": "./missing.js" },
    })),
    writeFile(files[4]!, JSON.stringify({
      name: "nearest-package",
      version: "1.0.0",
      exports: { "./private": "./private.js" },
    })),
    writeFile(files[5]!, "export const privateValue = true;\n"),
    writeFile(files[6]!, "export const nearestManifestless = true;\n"),
    writeFile(files[7]!, JSON.stringify({ name: "manifestless-package", version: "9.0.0", main: "index.js" })),
    writeFile(files[8]!, "export const upperManifestless = true;\n"),
    writeFile(files[9]!, JSON.stringify({
      name: "nearest-root",
      lockfileVersion: 3,
      packages: {
        "": { name: "nearest-root" },
        "node_modules/left/node_modules/manifestless-package": { version: "1.2.3" },
        "node_modules/right/node_modules/manifestless-package": { version: "2.3.4" },
      },
    })),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "nearest-app")!;
  const resolution = await resolver.resolve(rawDependency("nearest-package/private"), files[2]!, owner);
  assert.equal(resolution.status, "unresolved");
  assert.match(resolution.reason ?? "", /package_subpath_not_exported/u);
  const manifestless = await resolver.resolve(rawDependency("manifestless-package"), files[2]!, owner);
  assert.equal(manifestless.status, "candidates");
  assert.equal(manifestless.precision, "overapprox");
  assert.deepEqual(
    manifestless.targets.map((target) => target.kind === "external_package" ? target.version : null),
    ["1.2.3", "2.3.4"],
  );
  assert.match(manifestless.reason ?? "", /external_package_version_unproven/u);
});

test("external lookup stops at an out-of-root symlink package boundary", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-symlink-package-boundary-"));
  const outside = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-outside-package-"));
  context.after(async () => Promise.all([
    rm(root, { recursive: true, force: true }),
    rm(outside, { recursive: true, force: true }),
  ]));
  const app = path.join(root, "packages", "app");
  const upper = path.join(root, "node_modules", "symlink-package");
  const outsidePackage = path.join(outside, "symlink-package");
  await Promise.all([
    mkdir(path.join(app, "src"), { recursive: true }),
    mkdir(path.join(app, "node_modules"), { recursive: true }),
    mkdir(upper, { recursive: true }),
    mkdir(outsidePackage, { recursive: true }),
  ]);
  await symlink(outsidePackage, path.join(app, "node_modules", "symlink-package"), "dir");
  const relatives = [
    "package.json",
    "package-lock.json",
    "packages/app/package.json",
    "packages/app/src/index.ts",
    "node_modules/symlink-package/package.json",
    "node_modules/symlink-package/index.d.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({
      name: "symlink-boundary-root",
      packageManager: "npm@11.0.0",
      workspaces: ["packages/*"],
    })),
    writeFile(files[1]!, JSON.stringify({
      name: "symlink-boundary-root",
      lockfileVersion: 3,
      packages: { "node_modules/symlink-package": { version: "9.0.0" } },
    })),
    writeFile(files[2]!, JSON.stringify({
      name: "symlink-boundary-app",
      version: "1.0.0",
      dependencies: { "symlink-package": "9.0.0" },
    })),
    writeFile(files[3]!, "export {};\n"),
    writeFile(files[4]!, JSON.stringify({
      name: "symlink-package",
      version: "9.0.0",
      types: "index.d.ts",
    })),
    writeFile(files[5]!, "export interface UnsafeUpperFallback {}\n"),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "symlink-boundary-app")!;
  const resolution = await resolver.resolve(
    rawDependency("symlink-package", { useTypesCondition: true }),
    files[3]!,
    owner,
  );
  assert.equal(resolution.status, "unresolved");
  assert.match(resolution.reason ?? "", /external_package_manifest_invalid/u);
  assert.ok(resolution.targets.every((target) => target.kind !== "file"));
});

test("external lookup starts at each source directory while package imports start at package scope", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-source-nearest-package-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const app = path.join(root, "packages", "app");
  const installs = [
    { relative: "packages/app/node_modules/source-package", version: "1.0.0" },
    { relative: "packages/app/src/node_modules/source-package", version: "2.0.0" },
    { relative: "packages/app/other/node_modules/source-package", version: "3.0.0" },
  ];
  await Promise.all([
    mkdir(path.join(app, "src", "deep"), { recursive: true }),
    mkdir(path.join(app, "other", "deep"), { recursive: true }),
    ...installs.map(({ relative }) => mkdir(path.join(root, relative), { recursive: true })),
  ]);
  const relatives = [
    "package.json",
    "package-lock.json",
    "packages/app/package.json",
    "packages/app/src/deep/a.ts",
    "packages/app/other/deep/b.ts",
    ...installs.flatMap(({ relative }) => [`${relative}/package.json`, `${relative}/index.d.ts`]),
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({
      name: "source-nearest-root",
      packageManager: "npm@11.0.0",
      workspaces: ["packages/*"],
    })),
    writeFile(files[1]!, JSON.stringify({
      name: "source-nearest-root",
      lockfileVersion: 3,
      packages: Object.fromEntries(installs.map(({ relative, version }) => [relative, { version }])),
    })),
    writeFile(files[2]!, JSON.stringify({
      name: "source-nearest-app",
      version: "1.0.0",
      dependencies: { "source-package": "*" },
      imports: { "#source-package": "source-package" },
    })),
    writeFile(files[3]!, "export {};\n"),
    writeFile(files[4]!, "export {};\n"),
    ...installs.flatMap(({ version }, index) => {
      const offset = 5 + index * 2;
      return [
        writeFile(files[offset]!, JSON.stringify({
          name: "source-package",
          version,
          exports: {
            ".": { types: "./index.d.ts", default: "./index.d.ts" },
            "./query": { types: "./index.d.ts?raw" },
          },
        })),
        writeFile(files[offset + 1]!, `export interface SourcePackageV${version[0]} {}\n`),
      ];
    }),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "source-nearest-app")!;
  const version = (resolution: Awaited<ReturnType<ModuleResolver["resolve"]>>): string | null => (
    resolution.targets[0]?.kind === "external_package" ? resolution.targets[0].version : null
  );
  assert.equal(version(await resolver.resolve(rawDependency("source-package", { useTypesCondition: true }), files[3]!, owner)), "2.0.0");
  assert.equal(version(await resolver.resolve(rawDependency("source-package", { useTypesCondition: true }), files[4]!, owner)), "3.0.0");
  assert.equal(version(await resolver.resolve(rawDependency("#source-package", { useTypesCondition: true }), files[3]!, owner)), "1.0.0");
  assert.equal((await resolver.resolve(
    rawDependency("source-package/query", { useTypesCondition: true }),
    files[3]!,
    owner,
  )).status, "unresolved");
});

test("package imports apply patterns, ordered conditions, and compatible nested package profiles", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-package-imports-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const environmentPackage = path.join(root, "packages", "environment-package");
  await Promise.all([
    mkdir(path.join(root, "browser"), { recursive: true }),
    mkdir(path.join(root, "server"), { recursive: true }),
    mkdir(environmentPackage, { recursive: true }),
  ]);
  const relatives = [
    "package.json",
    "index.ts",
    "browser/item.ts",
    "server/item.ts",
    "server/nested.ts",
    "packages/environment-package/package.json",
    "packages/environment-package/browser.ts",
    "packages/environment-package/node.ts",
    "tsconfig.json",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all([
    writeFile(files[0]!, JSON.stringify({
      name: "package-imports-root",
      version: "1.0.0",
      workspaces: ["packages/*"],
      dependencies: { "environment-package": "workspace:*" },
      imports: {
        "#": "./server/nested.ts",
        "#/invalid": "./server/nested.ts",
        "#local/*": { browser: "./browser/*.ts", default: "./server/*.ts" },
        "#typed": { types: ["./missing.d.ts", "./browser/item.ts"], default: "./server/item.ts" },
        "#nested": { browser: "environment-package", default: "./server/nested.ts" },
        "#query": "./browser/item.ts?raw",
        "#multi/*/*": "./server/*.ts",
        "#capture/*": "./server/nested.ts",
        "#alias": "alias",
        "#cycle-a": "#cycle-b",
        "#cycle-b": "#cycle-a",
      },
    })),
    writeFile(files[1]!, "export {};\n"),
    writeFile(files[2]!, "export const item = 'browser';\n"),
    writeFile(files[3]!, "export const item = 'server';\n"),
    writeFile(files[4]!, "export const nested = 'server';\n"),
    writeFile(files[5]!, JSON.stringify({
      name: "environment-package",
      version: "1.0.0",
      exports: { browser: "./browser.ts", node: "./node.ts" },
    })),
    writeFile(files[6]!, "export const environment = 'browser';\n"),
    writeFile(files[7]!, "export const environment = 'node';\n"),
    writeFile(files[8]!, JSON.stringify({ compilerOptions: { paths: { alias: ["server/nested.ts"] } } })),
  ]);
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages.find((record) => record.name === "package-imports-root")!;
  const paths = (resolution: Awaited<ReturnType<ModuleResolver["resolve"]>>): string[] => resolution.targets
    .filter((target): target is Extract<(typeof resolution.targets)[number], { kind: "file" }> => target.kind === "file")
    .map((target) => path.relative(root, target.absolutePath).replaceAll("\\", "/"))
    .sort();
  const pattern = await resolver.resolve(rawDependency("#local/item"), files[1]!, owner);
  assert.deepEqual(paths(pattern), ["browser/item.ts", "server/item.ts"]);
  const nested = await resolver.resolve(rawDependency("#nested"), files[1]!, owner);
  assert.deepEqual(paths(nested), [
    "packages/environment-package/browser.ts",
    "server/nested.ts",
  ]);
  assert.ok(!paths(nested).includes("packages/environment-package/node.ts"));
  const typed = await resolver.resolve(rawDependency("#typed", { typeOnly: true }), files[1]!, owner);
  assert.deepEqual(paths(typed), ["browser/item.ts"]);
  assert.deepEqual(paths(await resolver.resolve(rawDependency("#query"), files[1]!, owner)), ["browser/item.ts"]);
  assert.equal((await resolver.resolve(rawDependency("#query", { useTypesCondition: true }), files[1]!, owner)).status, "unresolved");
  assert.equal((await resolver.resolve(rawDependency("#multi/a/b"), files[1]!, owner)).status, "unresolved");
  assert.equal((await resolver.resolve(rawDependency("#multi/*/*"), files[1]!, owner)).status, "unresolved");
  for (const specifier of ["#capture/node_modules/private", "#capture/../private", "#capture/%2e%2e/private"]) {
    assert.equal((await resolver.resolve(rawDependency(specifier), files[1]!, owner)).status, "unresolved", specifier);
  }
  assert.deepEqual(paths(await resolver.resolve(rawDependency("#alias"), files[1]!, owner)), ["server/nested.ts"]);
  assert.match((await resolver.resolve(rawDependency("#cycle-a"), files[1]!, owner)).reason ?? "", /cycle_or_depth_limit/u);
  const patternRoot = await resolver.resolve(rawDependency("#/invalid"), files[1]!, owner);
  assert.deepEqual(paths(patternRoot), ["server/nested.ts"]);
  const invalid = await resolver.resolve(rawDependency("#"), files[1]!, owner);
  assert.equal(invalid.status, "unresolved");
  assert.match(invalid.reason ?? "", /package_import_specifier_invalid/u);
});

test("condition canonicalization follows protocol UTF-8 ordering for Unicode values", () => {
  assert.deepEqual(canonicalizeCondition({
    op: "in",
    key: "environment",
    // UTF-16 orders the surrogate pair before U+E000; UTF-8/Rust orders U+E000 first.
    values: ["\u{10000}", "\uE000"],
  }), {
    op: "in",
    key: "environment",
    values: ["\uE000", "\u{10000}"],
  });
});

test("extracts ESM, CJS, re-export, type-only, literal and computed imports", () => {
  const source = [
    "",
    'import type { A } from "./a"',
    'import value from "./value"',
    'import "./side-effect"',
    'export { other } from "./other"',
    'const common = require("./common")',
    'const lazy = import("./lazy")',
    'const name = "computed"',
    'const unknown = import(`./${name}`)',
    "",
  ].join("\n");
  const result = extractDependencies("/repo/source.ts", "source.ts", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier, literal }) => ({ kind, specifier, literal })), [
    { kind: "type_import", specifier: "./a", literal: true },
    { kind: "import", specifier: "./value", literal: true },
    { kind: "side_effect_import", specifier: "./side-effect", literal: true },
    { kind: "reexport", specifier: "./other", literal: true },
    { kind: "require", specifier: "./common", literal: true },
    { kind: "dynamic_import", specifier: "./lazy", literal: true },
    { kind: "dynamic_import", specifier: "`./${name}`", literal: false },
  ]);
  assert.equal(result.parseErrors.length, 0);
  assert.ok(result.dependencies.every((dependency) => dependency.evidence.start_line > 0 && dependency.evidence.start_column > 0));
});

test("Flow type imports with a name list keep their dependency", () => {
  for (const clause of ["import typeof { Foo }", "import type { Foo }"]) {
    const { dependencies, parseErrors } = extractDependencies("/repo/source.js", "source.js", `${clause} from "./foo";`);
    assert.deepEqual([dependencies.map(({ specifier }) => specifier), parseErrors], [["./foo"], []], clause);
  }
});

test("module clauses of any length keep their file dependency", () => {
  const names = Array.from({ length: 2_000 }, (_, index) => `n${index}`);
  const clause = (count: number, name: (value: string) => string): string => (
    `{\n${names.slice(0, count).map((value) => `  ${name(value)},\n`).join("")}}`
  );
  const source = [
    ...[62, 63, 64, 2_000].flatMap((count) => [
      `import ${clause(count, (value) => value)} from "./import-${count}"`,
      `export ${clause(count, (value) => value)} from "./export-${count}"`,
    ]),
    `import ${clause(100, (value) => `${value} as local_${value}`)} from "./renamed"`,
    `import ${clause(100, (value) => `type ${value}`)} from "./types"`,
    `import fallback, ${clause(100, (value) => value)} from "./default-and-named"`,
    "",
  ].join("\n");
  const result = extractDependencies("/repo/long.ts", "long.ts", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier }) => [kind, specifier]), [
    ...[62, 63, 64, 2_000].flatMap((count) => [["import", `./import-${count}`], ["reexport", `./export-${count}`]]),
    ["import", "./renamed"],
    ["type_import", "./types"],
    ["import", "./default-and-named"],
  ]);
  assert.deepEqual(result.parseErrors, []);
});

test("module clauses accept keywords and strings as names", () => {
  const source = [
    'import { from as origin, import as load, "a-b" as dashed } from "./names"',
    'export { default as import, load as export } from "./keywords"',
    'export * as "every thing" from "./namespace"',
    "",
  ].join("\n");
  const result = extractDependencies("/repo/names.ts", "names.ts", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier, evidence }) => [kind, specifier, evidence.start_column]), [
    ["import", "./names", 1],
    ["reexport", "./keywords", 1],
    ["reexport", "./namespace", 1],
  ]);
  assert.deepEqual(result.parseErrors, []);
});

test("a malformed module clause still leads to its module", () => {
  const clauses = ["import foo-bar", "import foo.bar", "import [a]", "import a: b", "export [a]", "import { a: b }"];
  for (const clause of clauses) {
    const { dependencies } = extractDependencies("/repo/malformed.ts", "malformed.ts", `${clause} from "./module"\n`);
    assert.deepEqual(dependencies.map(({ specifier }) => specifier), ["./module"], clause);
  }
  // Where the clause cannot go on, the file is not reported as fully analyzed. The compiler reports an `export`.
  for (const clause of ["import foo()", "import a = b", "import foo { a }"]) {
    const { dependencies, parseErrors } = extractDependencies("/repo/malformed.ts", "malformed.ts", `${clause} from "./module"\n`);
    assert.deepEqual(dependencies, [], clause);
    assert.match(parseErrors[0]?.message ?? "", /expected/u, clause);
  }
});

test("a repeated `from` is reported, but a binding can have that name", () => {
  for (const [clause, isRepeated] of [
    ["import { a } from", true],
    ["import { from as origin } from", true],
    ["import a from", true],
    ["import as from", true],
    ["import * as a from", true],
    ["import from", false],
    ["import type from", false],
    ["import * as from", false],
    ["import { from }", false],
  ] as const) {
    const { dependencies, parseErrors } = extractDependencies("/repo/repeated.ts", "repeated.ts", `${clause} from "./module"\n`);
    assert.deepEqual(dependencies.map(({ specifier }) => specifier), ["./module"], clause);
    // The error is at the second `from`, after the clause and a space.
    assert.deepEqual(parseErrors.map(({ evidence }) => evidence.start_column), isRepeated ? [clause.length + 2] : [], clause);
  }
});

test("a template literal names no module", () => {
  for (const clause of ["import foo", "import { a }", "export *", "export type * as a", "export { a }", "export type { a as b }"]) {
    const { dependencies, parseErrors } = extractDependencies("/repo/template.ts", "template.ts", `${clause} from \`./module\`\n`);
    assert.deepEqual(dependencies, [], clause);
    assert.deepEqual(parseErrors.map(({ message }) => /module string literal expected/u.test(message)), clause.startsWith("import") ? [true] : [], clause);
  }
  const tagged = extractDependencies("/repo/tagged.ts", "tagged.ts", "export default from`./module`\n");
  assert.deepEqual([tagged.dependencies, tagged.parseErrors], [[], []]);
  // `export` is also the name of a member, a field or an attribute.
  for (const source of ["const total = rates.export * quantity;", "class Rates { export\n* names() {} }", 'const link = <Link export {...props} from="a" />;']) {
    const { dependencies, parseErrors } = extractDependencies("/repo/member.tsx", "member.tsx", `${source}\nexport {};\n`);
    assert.deepEqual([dependencies, parseErrors], [[], []], source);
  }
});

test("the body of an exported declaration is not a list of names", () => {
  const source = [
    "export class C {",
    "  label = from`not-a-module`",
    '  loaded = require("./loaded")',
    '  render() { return <p>from "./text"</p> }',
    "}",
    "",
  ].join("\n");
  const { dependencies } = extractDependencies("/repo/body.tsx", "body.tsx", source);
  assert.deepEqual(dependencies.map(({ kind, specifier }) => [kind, specifier]), [["require", "./loaded"]]);
});

test("a module clause does not reach a later statement", () => {
  const source = [
    "import Alias = Outer.Inner",
    'const loaded = require("./loaded")',
    "export const list = [1]",
    'label: from "./not-a-module"',
    'import { malformed: name } from "./malformed"',
    "import { unfinished",
    'import { next } from "./next"',
    "",
  ].join("\n");
  const result = extractDependencies("/repo/statements.ts", "statements.ts", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier, evidence }) => [kind, specifier, evidence.start_line]), [
    ["require", "./loaded", 2],
    ["import", "./malformed", 5],
    ["import", "./next", 7],
  ]);
});

test("dynamic import options do not change whether the first argument is literal", () => {
  const source = `
const json = import("./data.json", { with: { type: "json" } });
const template = import(\`./other.json\`, { with: { type: "json" } });
const name = "computed.json";
const computed = import(name, { with: { type: "json" } });
`;
  const result = extractDependencies("/repo/options.ts", "options.ts", source);
  assert.deepEqual(result.dependencies.map(({ specifier, literal }) => ({ specifier, literal })), [
    { specifier: "./data.json", literal: true },
    { specifier: "./other.json", literal: true },
    { specifier: 'name, { with: { type: "json" } }', literal: false },
  ]);
  assert.equal(result.parseErrors.length, 0);
});

test("JavaScript files are read with the JSX lexical rules", () => {
  const jsx = 'import { c } from "./c.js";\nexport const App = () => <p>Don\'t {c} it`s</p>; export const later = () => import("./d.js");\n';
  const read = (file: string, source: string) => {
    const { dependencies, parseErrors } = extractDependencies(`/repo/${file}`, file, source);
    return { specifiers: dependencies.map((dependency) => dependency.specifier), errors: parseErrors.map((error) => error.message) };
  };
  for (const file of ["App.js", "App.mjs", "App.cjs", "App.jsx", "App.JS"]) {
    assert.deepEqual(read(file, jsx), { specifiers: ["./c.js", "./d.js"], errors: [] }, file);
    assert.ok(extractPotentialTypeScriptModuleSpecifiers(`/repo/${file}`, jsx).includes("./d.js"), file);
  }
  // `.ts` has no JSX: there `<T>value` is a type assertion.
  assert.deepEqual(read("assertion.ts", 'const value = <T>"it`s"; import("./d.js"); "</T>";\n').specifiers, ["./d.js"]);

  // A comparison is not an element, even when text later looks like its closing tag.
  for (const comparison of ["a <n", "a[0] <n", "f() <n", "0 <n", "10n <n", "'a' <n", "`a` <n", "i++ <n", "i-- <n", "null <n", "/a/ <n", "'a'\n<n", "'a'\u2028<n", "a.type\nb = 'a'\n<n", "type\nb = 'a'\n<n", "of <n", "typeof of <n", "0 || of <n", "(of <n)", "list.of <n"]) {
    const source = `const smaller = ${comparison} && 2 >1; const text = "it's </n>"; import("./d.js");\n`;
    assert.deepEqual(read("compare.js", source), { specifiers: ["./d.js"], errors: [] }, comparison);
  }
  // After the binding of a `for`, `of` puts an element on its right side.
  for (const binding of ["const x", "const [x]", "const { x }", "x.y", "x[0]", "const of", "of", "x!", "x.default", "const package", "const type"]) {
    const source = `for (${binding} of <p>it's</p>) {} import("./d.js");\n`;
    assert.deepEqual(read("loop.js", source), { specifiers: ["./d.js"], errors: [] }, binding);
  }
  for (const newline of ["\n", "\r\n", "\u2028", "\u2029"]) {
    for (const declaration of ['import "./c.js"', 'export * from "./c.js"']) {
      const source = `${declaration}${newline}<p>it's</p>; import("./d.js")\n`;
      assert.deepEqual(read("statement.js", source), { specifiers: ["./c.js", "./d.js"], errors: [] }, JSON.stringify([declaration, newline]));
    }
  }
});

test("an element after a type alias that ends with a string is not a comparison", () => {
  for (const alias of ['type Status = "ok"', "export type Status = 'ok' | 'ng'", 'type Status = | Other.Name | "ok"', 'type Status = null | -1 | true | undefined | "ok"']) {
    for (const newline of ["\n", "\u2028"]) {
      const { dependencies, parseErrors } = extractDependencies("/repo/alias.tsx", "alias.tsx", `${alias}${newline}<p>it's</p>; import("./d.js");\n`);
      assert.deepEqual(dependencies.map(({ specifier }) => specifier), ["./d.js"], alias);
      assert.deepEqual(parseErrors, [], alias);
    }
  }
});

test("import.meta expressions are not dependency declarations", async () => {
  const source = `
const metadata = (import.meta, { from: "ghost" });
const resolved = import.meta.resolve("also-not-a-static-import");
`;
  const analysis = await analyzeTypeScriptProject(new Map([["meta.ts", source]]));
  assert.deepEqual(analysis.get("meta.ts"), []);
  const result = extractDependencies("/repo/meta.ts", "meta.ts", source, analysis.typeOnlyDependencyRanges.get("meta.ts"));
  assert.deepEqual(result.dependencies, []);
  assert.deepEqual(result.parseErrors, []);
});

test("import.defer and import.source load a module like import()", () => {
  const source = `
const deferred = () => import.defer("./deferred");
const source = () => import.source("./module.wasm", { with: {} });
const computed = () => import.defer(name);
const missing = () => import . defer();
import.defer("./before-block")
{ const block = 1; }
const member = loader.import.defer("./member")
const required = require("./required")
const meta = import.meta("./meta");
import defer * as namespace from "./static";
`;
  const result = extractDependencies("/repo/phases.ts", "phases.ts", source);
  assert.deepEqual(result.dependencies.map(({ kind, edgeKind, specifier, literal, evidence }) => (
    { kind, edgeKind, specifier, literal, start: evidence.start_column, end: evidence.end_column }
  )), [
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./deferred", literal: true, start: 24, end: 50 },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./module.wasm", literal: true, start: 22, end: 66 },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "name", literal: false, start: 24, end: 42 },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "", literal: false, start: 23, end: 39 },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./before-block", literal: true, start: 1, end: 31 },
    { kind: "require", edgeKind: "imports", specifier: "./required", literal: true, start: 18, end: 39 },
    { kind: "import", edgeKind: "imports", specifier: "./static", literal: true, start: 1, end: 44 },
  ]);
  assert.deepEqual(result.parseErrors, []);
});

test("all-inline type bindings are classified without requiring an AST transfer", () => {
  const source = `
import { type A, type B as C } from "./types";
import { type D, runtime } from "./mixed";
export { type E, type F as G } from "./export-types";
export { type H, runtimeExport } from "./export-mixed";
`;
  const result = extractDependencies("/repo/inline.ts", "inline.ts", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier, typeOnly }) => ({ kind, specifier, typeOnly })), [
    { kind: "type_import", specifier: "./types", typeOnly: true },
    { kind: "import", specifier: "./mixed", typeOnly: false },
    { kind: "type_reexport", specifier: "./export-types", typeOnly: true },
    { kind: "reexport", specifier: "./export-mixed", typeOnly: false },
  ]);
});

test("native parser metadata separates ImportType, JSDoc, and all-inline type bindings from runtime imports", async () => {
  const typescript = `
import { type InlineA, type InlineB as Renamed } from "./all-inline";
import { type MixedType, runtimeValue } from "./mixed";
export { type ExportedA, type ExportedB as PublicB } from "./all-inline-export";
export { type MixedExport, runtimeExport } from "./mixed-export";
type Query = import("./query").Query;
let annotated: import("./annotation").Annotation;
type Namespace = typeof import("./namespace");
type Nested = Promise<Array<import("./nested").Nested>>;
const runtime = import("./runtime");
const runtimeTypeof = typeof import("./runtime-typeof");
`;
  const javascript = `
/** @type {import("./jsdoc").JSDocType} */
let fromJsDoc;
/** @returns {Promise<import("./jsdoc-return").Result>} */
function returnedFromJsDoc() {}
// Prose mentioning import("./not-a-site") is not a JSDoc type dependency.
`;
  const analysis = await analyzeTypeScriptProject(new Map([
    ["source.ts", typescript],
    ["source.js", javascript],
  ]));
  const typeResult = extractDependencies(
    "/repo/source.ts",
    "source.ts",
    typescript,
    analysis.typeOnlyDependencyRanges.get("source.ts"),
  );
  assert.deepEqual(typeResult.dependencies.map(({ kind, edgeKind, specifier, typeOnly }) => ({ kind, edgeKind, specifier, typeOnly })), [
    { kind: "type_import", edgeKind: "imports", specifier: "./all-inline", typeOnly: true },
    { kind: "import", edgeKind: "imports", specifier: "./mixed", typeOnly: false },
    { kind: "type_reexport", edgeKind: "reexports", specifier: "./all-inline-export", typeOnly: true },
    { kind: "reexport", edgeKind: "reexports", specifier: "./mixed-export", typeOnly: false },
    { kind: "type_import", edgeKind: "imports", specifier: "./query", typeOnly: true },
    { kind: "type_import", edgeKind: "imports", specifier: "./annotation", typeOnly: true },
    { kind: "type_import", edgeKind: "imports", specifier: "./namespace", typeOnly: true },
    { kind: "type_import", edgeKind: "imports", specifier: "./nested", typeOnly: true },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./runtime", typeOnly: false },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./runtime-typeof", typeOnly: false },
  ]);
  assert.equal(typeResult.parseErrors.length, 0);
  assert.ok(typeResult.dependencies.every((dependency) => (
    dependency.evidence.start_line > 0
    && dependency.evidence.start_column > 0
    && dependency.evidence.end_line >= dependency.evidence.start_line
    && (dependency.evidence.end_line > dependency.evidence.start_line
      || dependency.evidence.end_column > dependency.evidence.start_column)
  )));

  const jsResult = extractDependencies(
    "/repo/source.js",
    "source.js",
    javascript,
    analysis.typeOnlyDependencyRanges.get("source.js"),
  );
  assert.deepEqual(jsResult.dependencies.map(({ kind, edgeKind, specifier, typeOnly }) => ({ kind, edgeKind, specifier, typeOnly })), [
    { kind: "type_import", edgeKind: "imports", specifier: "./jsdoc", typeOnly: true },
    { kind: "type_import", edgeKind: "imports", specifier: "./jsdoc-return", typeOnly: true },
  ]);
  assert.equal(jsResult.parseErrors.length, 0);
});

test("comments that name a file are type-only imports", async () => {
  const sources = new Map([
    ["src/main.ts", `/// <reference path="./globals.d.ts" />
/// <reference path='sub\\sibling.d.ts' />
/// <reference types="node" />
/// <reference lib="dom" />
export const value = 1;
/// <reference path="./late.d.ts" />
`],
    ["src/tag.js", `/** @import { T } from "./a.js" */
/** @type {T} */ export const value = 1;
/**
 * @import D, * as N from './b.js'
 * @import {
 *   U
 * } from "./c.js"
 * Prose such as import { X } from "./prose.js" is no tag.
 */
export const other = import("./runtime.js");
/** @import E from "./end.js" */
`],
    ["src/typedef.js", `/**
 * @import { T } from "./a.js"
 * @typedef {T} Alias
 */
`],
    ["src/prose.ts", `/** @import { T } from "./a.js" */
export const value = 1;
`],
  ]);
  const analysis = await analyzeTypeScriptProject(sources);
  const extracted = [...sources].map(([file, source]) => {
    const { dependencies, parseErrors } = extractDependencies(
      `/repo/${file}`, file, source, analysis.typeOnlyDependencyRanges.get(file), undefined, analysis.commentDependencies.get(file),
    );
    assert.deepEqual(parseErrors, []);
    return dependencies.map(({ kind, edgeKind, specifier, typeOnly, evidence }) => (
      `${evidence.start_line}:${evidence.start_column}-${evidence.end_line}:${evidence.end_column} ${kind} ${edgeKind} ${specifier} ${typeOnly}`
    ));
  });
  assert.deepEqual(extracted, [
    [
      "1:22-1:36 type_import imports ./globals.d.ts true",
      "2:22-2:38 type_import imports ./sub/sibling.d.ts true",
    ],
    [
      "1:5-1:32 type_import imports ./a.js true",
      "4:4-4:35 type_import imports ./b.js true",
      "5:4-7:19 type_import imports ./c.js true",
      "10:22-10:44 dynamic_import lazy_imports ./runtime.js false",
      "11:5-11:30 type_import imports ./end.js true",
    ],
    ["2:4-2:31 type_import imports ./a.js true"],
    [],
  ]);
});

test("import.meta.glob reads the literal patterns and whether they are eager", () => {
  const globOf = (call: string): string => {
    const { dependencies, parseErrors } = extractDependencies("/repo/main.ts", "main.ts", `export const pages = ${call};`);
    assert.deepEqual(parseErrors, []);
    assert.equal(dependencies.length, 1, call);
    const { kind, edgeKind, literal, globPatterns } = dependencies[0]!;
    assert.equal(literal, false);
    return `${kind} ${edgeKind} ${globPatterns?.join(" ") ?? "computed"}`;
  };
  assert.equal(globOf('import.meta.glob("./a/*.ts")'), "dynamic_import lazy_imports ./a/*.ts");
  assert.equal(globOf("import.meta.glob(`./a/*.ts`,)"), "dynamic_import lazy_imports ./a/*.ts");
  assert.equal(globOf('import.meta.glob<{ load: (<T>(value: T) => () => Set<Set<T>>) }>(["./a/*.ts", "!./a/b.ts",], { eager: true })'), "import imports ./a/*.ts !./a/b.ts");
  assert.equal(globOf('import.meta.glob("./a/*.md", { eager: false, query: "?raw" })'), "dynamic_import lazy_imports ./a/*.md");
  for (const call of [
    "import.meta.glob()",
    "import.meta.glob([])",
    "import.meta.glob(pattern)",
    "import.meta.glob(`./${name}/*.ts`)",
    'import.meta.glob("./a" + "/*.ts")',
    'import.meta.glob(["./a/*.ts", pattern])',
    'import.meta.glob("./*.ts", options)',
    'import.meta.glob("./*.ts", { ...options })',
    'import.meta.glob("./*.ts", { base: "./a" })',
    'import.meta.glob("./*.ts", { exhaustive: true })',
    'import.meta.glob("./*.ts", { caseSensitive: false })',
    'import.meta.glob("./*.ts", { ["base"]: "./a" })',
    'import.meta.glob("./*.ts", { eager })',
  ]) assert.equal(globOf(call), "dynamic_import lazy_imports computed", call);
  assert.equal(globOf('import.meta.glob("./*.ts", { import: "base", query: { eager: true } })'), "dynamic_import lazy_imports ./*.ts");
  assert.equal(globOf('import.meta.glob("./*.ts", { import: "eager", "eager": true })'), "import imports ./*.ts");
  assert.equal(globOf('import.meta.glob<<T>() => T>("./*.ts")'), "dynamic_import lazy_imports ./*.ts");
  const typed = extractDependencies("/repo/main.ts", "main.ts", 'import.meta.glob<typeof import("./types")>("./a/*.ts", { import: "default" }); import("./next");');
  assert.deepEqual(typed.dependencies.map(({ specifier, globPatterns }) => globPatterns?.join() ?? specifier), ["./a/*.ts", "./types", "./next"]);
  const other = extractDependencies("/repo/main.ts", "main.ts", "import.meta.glob; import.meta.globs('./*.ts'); vite.import.meta.glob('./*.ts');");
  assert.deepEqual(other.dependencies, []);
});

test("import.meta.glob makes a site for each matching file", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-glob-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  const main = "app/src/[id]/main.ts";
  const relatives = [
    "package.json", "app/package.json", main, "app/src/[id]/a.ts", "app/src/[id]/deep/b.ts", "app/src/[id]/.hidden.ts", "app/src/x,y.ts", "app/src/@core/ui/Page.ts", "app/.config/pages/a.ts", "app/.config/pages/a.test.ts",
    "app/src/pages/one.ts", "app/src/pages/two.ts", "app/src/pages/post.md", "app/src/pages-old/one.ts", "app/src/docs/LICENSE", "src/pages/outside.ts",
    "shared/one.ts", "shared/one.test.ts",
  ];
  const files = relatives.map((relative) => path.join(root, relative));
  await Promise.all(files.map(async (file) => {
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, file.endsWith("package.json") ? `{"name":"${path.basename(path.dirname(file)).toLowerCase()}"}` : "");
  }));
  const workspace = await discoverWorkspace(root, files);
  const owner = workspace.packages.find(({ relativePath }) => relativePath === "app")!;
  const resolver = await ModuleResolver.create(workspace, files);
  const sitesOf = async (...patterns: string[]): Promise<string[]> => {
    const sites = await resolver.resolveSites({ ...rawDependency("", { kind: "dynamic_import" }), literal: false, globPatterns: patterns }, path.join(root, main), owner);
    return sites.map(({ dependency, resolution }) => {
      const target = resolution.targets[0];
      if (target?.kind !== "file") return `${resolution.status} ${resolution.reason}`;
      assert.equal(path.resolve(root, path.dirname(main), dependency.specifier), target.absolutePath);
      return `${resolution.status} ${dependency.specifier}`;
    });
  };
  assert.deepEqual(await sitesOf("./*.ts"), ["resolved ./a.ts"]);
  assert.deepEqual(await sitesOf("./**/*.ts"), ["resolved ./a.ts", "resolved ./deep/b.ts"]);
  assert.deepEqual(await sitesOf("../pages/*.{ts,md}", "!../pages/two.ts"), ["resolved ../pages/one.ts", "resolved ../pages/post.md"]);
  assert.deepEqual(await sitesOf("/src/pages/*.ts", "!**/one.ts"), ["resolved ../pages/two.ts"]);
  assert.deepEqual(await sitesOf("/src//docs/../pages/two.ts"), ["resolved ../pages/two.ts"]);
  assert.deepEqual(await sitesOf("../**/one.ts"), ["resolved ../pages-old/one.ts", "resolved ../pages/one.ts"]);
  assert.deepEqual(await sitesOf("../docs/*"), ["resolved ../docs/LICENSE"]);
  assert.deepEqual(await sitesOf("../\\[id\\]/*.ts"), ["resolved ./a.ts"]);
  for (const pattern of ["../[id]/*.ts", "../[!a]*/*.ts", "./*.(ts|js)", "./{1..99999}.ts", "./{deep,../pages}/*.ts", `./${"{a,b,c}".repeat(6)}.ts`, `./{x,{${"a,".repeat(31)}b}}.ts`, "./{a.ts", `./${"{a},b}".repeat(16)}.ts`, "../\\!a/*.ts"]) {
    assert.deepEqual(await sitesOf(pattern), ["unresolved glob_pattern_unsupported"], pattern);
  }
  for (const pattern of ["./{x,y,z,w,v,u,{a,b,c,d,e,f}}.ts", `./{{${"x,".repeat(30)}a},b}.ts`, `./{a,b}${",".repeat(40)}.ts`, "./*/../{a,b}.ts"]) {
    assert.deepEqual(await sitesOf(pattern), pattern.includes(",,") ? [] : ["resolved ./a.ts"], pattern);
  }
  assert.deepEqual(await sitesOf("../../../shared/*.ts", "!**/*.test.ts"), ["resolved ../../../shared/one.ts"]);
  assert.deepEqual(await sitesOf("/shared/one.ts"), [], "a glob from the root of the package does not reach the repository root");
  assert.deepEqual(await sitesOf("../../.config/pages/*.ts", "!**/*.test.ts"), ["resolved ../../.config/pages/a.ts"]);
  assert.deepEqual(await sitesOf("../*.ts", "!../x,y.ts"), []);
  assert.deepEqual(await sitesOf("../@core/ui/*.ts", "!**/ui/**"), ["resolved ../@core/ui/Page.ts"]);
  assert.deepEqual(await sitesOf("../@core/ui/?age.ts", "../@core/ui/*page.ts"), ["resolved ../@core/ui/Page.ts"]);
  assert.deepEqual(await sitesOf(`${"../".repeat(30)}outside/*.ts`, "./*.ts"), ["resolved ./a.ts"]);
  for (const exclusion of ["!./deep", "!./deep/", "!**/deep"]) {
    assert.deepEqual(await sitesOf("./**/*.ts", exclusion), ["resolved ./a.ts"], exclusion);
  }
  assert.deepEqual(await sitesOf("./deep/**/*.ts", "!./*"), ["resolved ./deep/b.ts"], "Vite starts inside the excluded directory");
  assert.deepEqual(await sitesOf("!./a.ts"), []);
  assert.deepEqual(await sitesOf("./missing/*.ts"), []);
  assert.deepEqual(await sitesOf("./*.ts", "@/pages/*.ts"), ["unresolved glob_alias_unsupported"]);
});

test("import.meta.glob with too many matches stays one unresolved site", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-glob-limit-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  const manifest = path.join(root, "package.json");
  await writeFile(manifest, '{"name":"demo"}');
  const pages = Array.from({ length: MAX_GLOB_MATCHES + 1 }, (_, index) => path.join(root, "pages", `${index}.ts`));
  const workspace = await discoverWorkspace(root, [manifest]);
  const sitesWith = async (files: string[]) => {
    const resolver = await ModuleResolver.create(workspace, [manifest, ...files]);
    const dependency = { ...rawDependency("", { kind: "dynamic_import" }), literal: false, globPatterns: ["./pages/*.ts"] };
    return await resolver.resolveSites(dependency, path.join(root, "main.ts"), workspace.packages[0]!);
  };
  assert.equal((await sitesWith(pages.slice(1))).length, MAX_GLOB_MATCHES);
  assert.deepEqual((await sitesWith(pages)).map(({ resolution }) => resolution.reason), ["glob_match_limit_exceeded"]);
});

test("a referenced path names one file, without the lookup of a module", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-reference-path-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  const files = ["package.json", "main.ts", "legacy.js", "legacy.d.ts", "script.js", "only.ts", "globals.d.ts", "types/index.d.ts"]
    .map((relative) => path.join(root, relative));
  await mkdir(path.join(root, "types"));
  await Promise.all(files.map((file, index) => writeFile(file, index === 0 ? '{"name":"demo"}' : "export {};\n")));
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const targetOf = async (specifier: string): Promise<string> => {
    const dependency: RawDependency = { ...rawDependency(specifier, { kind: "type_import", typeOnly: true }), isFilePath: true };
    const { targets, reason } = await resolver.resolve(dependency, files[1]!, workspace.packages[0]!);
    const target = targets[0];
    return target?.kind === "file" ? path.relative(root, target.absolutePath) : String(reason);
  };
  assert.equal(await targetOf("./legacy.js"), "legacy.js");
  assert.equal(await targetOf("./globals"), "globals.d.ts");
  assert.equal(await targetOf("./legacy"), "legacy.d.ts");
  assert.equal(await targetOf("./script"), "script.js");
  assert.equal(await targetOf("./only.js"), "relative_target_not_found");
  assert.equal(await targetOf("./types"), "relative_target_not_found");
});

test("const assertions are not parser diagnostics or named type dependencies", async () => {
  const source = `
export const scalar = "red" as const;
export const array = ["red", "blue"] as const;
export const object = { color: "red" } as const;
export const template = \`red\` as const;
export const checked = { color: "red" } as const satisfies Record<string, string>;
`;
  const analysis = await analyzeTypeScriptProject(new Map([["const-assertions.ts", source]]));
  const result = extractDependencies(
    "/repo/const-assertions.ts",
    "const-assertions.ts",
    source,
    analysis.typeOnlyDependencyRanges.get("const-assertions.ts"),
  );
  assert.deepEqual(result.parseErrors, []);
  assert.equal(
    analysis.dependencyGraph.sites.some((site) => site.kind === "type_use" && site.specifier === "const"),
    false,
  );
});

test("TSX scanner ignores JSX text and attributes but keeps imports in JSX expressions", () => {
  const source = `
export const View = () => (
  <section title={"import('./attribute-text')"} data-label="import('./quoted-attribute')">
    import("./jsx-text")
    {({ nested: { enabled: true } }).nested.enabled && import("./real-expression")}
    import("./false-after-expression")
    {import("./real-second-expression")}
  </section>
);
`;
  const result = extractDependencies("/repo/view.tsx", "view.tsx", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier, literal }) => ({ kind, specifier, literal })), [
    { kind: "dynamic_import", specifier: "./real-expression", literal: true },
    { kind: "dynamic_import", specifier: "./real-second-expression", literal: true },
  ]);
  assert.equal(result.parseErrors.length, 0);
});

test("TSX scanner does not treat comparison-like JSX text as a tag", () => {
  const source = `
export const View = () => (
  <>
    2 < 3 && import("./not-a-dependency")
    <span>{import("./real-expression")}</span>
  </>
);
import after from "./after";
`;
  const result = extractDependencies("/repo/view.tsx", "view.tsx", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier, literal }) => ({ kind, specifier, literal })), [
    { kind: "dynamic_import", specifier: "./real-expression", literal: true },
    { kind: "import", specifier: "./after", literal: true },
  ]);
  assert.equal(result.parseErrors.length, 0);
});

test("TSX scanner distinguishes generic calls from JSX tags with prefix names", () => {
  const source = `
declare function read<T>(arg: object): T;
declare const Text: any;
declare const Table: any;
declare const T: any;

export function demo<T>() {
  const value = read<T>({});
  return <Text>{value}</Text>;
}

export function table<T>() {
  const value = read<T>({});
  return <Table>{value}</Table>;
}

export function sameName<T>() {
  const value = read<T>({});
  return <T>{value}</T>;
}

export const parenthesizedText = () => <T>(text)</T>;
`;
  const result = extractDependencies("/repo/generic-jsx.tsx", "generic-jsx.tsx", source);
  assert.deepEqual(result.parseErrors, []);
});

test("TSX generic boundaries preserve dependencies before a later same-name JSX element", async () => {
  const longComment = "x".repeat(700);
  const constructs = [
    "read <T>({});",
    "read\n<T>({});",
    "read /* before */ <T> /* after */ ({});",
    `read<T> /* ${longComment} */ ({});`,
    "function declaration\n<T>(value: T): T { return value; }",
    "const map = <T,>(value: T): T => value;",
    `const map = <T,>(value: T /* ${longComment} */): T => value;`,
    "const map = <T extends object>(value: T) => value;",
    "const map = <T = unknown>(value: T) => value;",
    "const map = <const T,>(value: T) => value;",
    "const specialized = read<T>;",
    "class Container<T> {}",
    "api.get <T>({});",
    "api.default<T>({});",
    "api.return /* comment */ <T>({});",
    "api?.return<T>({});",
    "const type = read; type<T>({});",
    "const get = read; get<T>({});",
    "const async = read; async<T>({});",
    "const control = await <T>(import('./ignored-text'))</T>;",
    "for (const control of <T>(import('./ignored-text'))</T>) {}",

    "function render() { return <T>(import('./ignored-text'))</T>; }",
    "const control = <T extends>(import('./ignored-text'))</T>;",
    "const control = <T extends={true}>(import('./ignored-text'))</T>;",
    "const control = <$>(import('./ignored-text'))</$>;",
  ];
  const sources = new Map<string, string>([
    ["before-static.ts", "export default 1;\n"],
    ["before-require.ts", "export default 2;\n"],
    ["before-dynamic.ts", "export default 3;\n"],
    ["inside-jsx.ts", "export default 4;\n"],
    ["after-static.ts", "export default 5;\n"],
  ]);
  for (const [index, construct] of constructs.entries()) {
    const file = `generic-boundary-${index}.tsx`;
    const source = `
declare const T: any;
declare const $: any;
type T = unknown;
declare function read<U>(value: unknown): U;
declare const api: { get: typeof read; default: typeof read; return: typeof read };
${construct}
import beforeStatic from "./before-static";
const beforeRequire = require("./before-require");
const beforeDynamic = import("./before-dynamic");
const rendered = <T>{import("./inside-jsx")}</T>;
import afterStatic from "./after-static";
export { beforeStatic, beforeRequire, beforeDynamic, rendered, afterStatic };
`;
    const result = extractDependencies(`/repo/${file}`, file, source);
    assert.deepEqual(result.dependencies.map(({ kind, specifier }) => ({ kind, specifier })), [
      { kind: "import", specifier: "./before-static" },
      { kind: "require", specifier: "./before-require" },
      { kind: "dynamic_import", specifier: "./before-dynamic" },
      { kind: "dynamic_import", specifier: "./inside-jsx" },
      { kind: "import", specifier: "./after-static" },
    ], construct);
    assert.deepEqual(result.parseErrors, [], construct);
    sources.set(file, source);
  }
  const analysis = await analyzeTypeScriptProject(sources);
  assert.equal(analysis.project.status, "ready");
  for (const [file] of sources) assert.deepEqual(analysis.get(file), [], file);
});

test("nested TSX expressions return to code for later imports and JSX", () => {
  const source = `
type Item = { id: number; name: string }

export const Repro = ({
  items,
  show,
}: {
  items: Item[]
  show: boolean
}) => {
  if (show) {
    return (
      <div>
        {items.map((item) => (
          <span key={item.id}>{item.name}</span>
        ))}
        {({ nested: { enabled: true } }).nested.enabled && (
          <small>{items[0]?.name}</small>
        )}
      </div>
    )
  }
  return <div>empty</div>
}

import afterStatic from "./after-static"
const afterDynamic = import("./after-dynamic")
export { afterExport } from "./after-export"
const afterRequire = require("./after-require")
`;
  const result = extractDependencies("/repo/repro.tsx", "repro.tsx", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier, literal }) => ({ kind, specifier, literal })), [
    { kind: "import", specifier: "./after-static", literal: true },
    { kind: "dynamic_import", specifier: "./after-dynamic", literal: true },
    { kind: "reexport", specifier: "./after-export", literal: true },
    { kind: "require", specifier: "./after-require", literal: true },
  ]);
  assert.deepEqual(result.parseErrors, []);

  const malformed = source.replace("        ))}\n", "        ))\n");
  const malformedResult = extractDependencies("/repo/repro.tsx", "repro.tsx", malformed);
  assert.ok(malformedResult.parseErrors.some((error) => /CloseBraceToken expected/u.test(error.message)));
});

function astroDependencies(source: string) {
  const { dependencies, parseErrors, fallbackReason } = extractDependencies("/repo/page.astro", "page.astro", source);
  assert.equal(fallbackReason, undefined);
  assert.deepEqual(parseErrors, []);
  return dependencies;
}

test("Astro extraction scans frontmatter and preserves source spans", () => {
  const dependencies = astroDependencies(`---\nimport Card from "../Card.astro";\n---\n<Card />`);
  assert.equal(dependencies.length, 1);
  assert.equal(dependencies[0]?.specifier, "../Card.astro");
  assert.equal(dependencies[0]?.evidence.start_line, 2);
  assert.equal(dependencies[0]?.evidence.extractor, "astro-compiler-frontmatter");
  assert.equal(dependencies[0]?.evidence.extractor_version, "4.0.0");
  assert.equal(dependencies[0]?.environment, undefined);
});

test("Astro extraction reads processed scripts and template expressions with exact spans", () => {
  const source = [
    "---",
    'import Card from "../Card.astro";',
    "---",
    '<p>日本語😀 {(await import("../lazy")).value}</p>',
    "{items.map((item) => <li title={await import(\"./title\")}>{import('./item')}</li>)}",
    '<Card {...await import("./spread")} label=`あ&amp;&amp;${import("./label")}` />',
    '<script src="../scripts/card.ts"></script>',
    "<script>",
    '  import { track } from "../scripts/track";',
    '  import "./effect";',
    '  if (1 < 2) import("./on-demand");',
    "</script>",
    '{show && <script>import "./conditional";</script>}',
  ].join("\r\n");
  const lines = source.split("\r\n");
  assert.deepEqual(astroDependencies(source).map(({ kind, edgeKind, specifier, environment, evidence }) => ({
    kind, edgeKind, specifier, environment, extractor: evidence.extractor,
    text: lines[evidence.start_line - 1]!.slice(evidence.start_column - 1, evidence.end_column - 1),
  })), [
    { kind: "import", edgeKind: "imports", specifier: "../Card.astro", environment: undefined, extractor: "astro-compiler-frontmatter", text: 'import Card from "../Card.astro"' },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "../lazy", environment: "server", extractor: "astro-compiler-expression", text: 'import("../lazy")' },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./title", environment: "server", extractor: "astro-compiler-expression", text: 'import("./title")' },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./item", environment: "server", extractor: "astro-compiler-expression", text: "import('./item')" },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./spread", environment: "server", extractor: "astro-compiler-expression", text: 'import("./spread")' },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./label", environment: "server", extractor: "astro-compiler-expression", text: 'import("./label")' },
    { kind: "side_effect_import", edgeKind: "side_effect_imports", specifier: "../scripts/card.ts", environment: "browser", extractor: "astro-compiler-script", text: 'src="../scripts/card.ts"' },
    { kind: "import", edgeKind: "imports", specifier: "../scripts/track", environment: "browser", extractor: "astro-compiler-script", text: 'import { track } from "../scripts/track"' },
    { kind: "side_effect_import", edgeKind: "side_effect_imports", specifier: "./effect", environment: "browser", extractor: "astro-compiler-script", text: 'import "./effect"' },
    { kind: "dynamic_import", edgeKind: "lazy_imports", specifier: "./on-demand", environment: "browser", extractor: "astro-compiler-script", text: 'import("./on-demand")' },
    { kind: "side_effect_import", edgeKind: "side_effect_imports", specifier: "./conditional", environment: "browser", extractor: "astro-compiler-script", text: 'import "./conditional"' },
  ]);
});

test("Astro extraction reads an expression around the elements that it contains", () => {
  const source = [
    '<p>{fn(`a ${<b>1</b>} b`, import("./after-element"))}</p>',
    '{ok ? `${n ? `<i>` : ""}` : import("./after-tag-text")}',
    '<Card icon={<p>Don\'t {import("./in-attribute")}</p>} />',
    '<Card icon={<p>import("./prose")</p>} />',
    '{items.map((item) => <p>Don\'t import("./text") {import("./nested")}</p>)}',
    '{a < b && c > d ? import("./compared") : null}',
  ].join("\n");
  assert.deepEqual(astroDependencies(source).map(({ specifier }) => specifier), [
    "./after-element", "./after-tag-text", "./in-attribute", "./nested", "./compared",
  ]);
});

test("Astro extraction matches the scripts that the Astro compiler processes", async () => {
  const body = 'import "./a";';
  const cases: Array<[source: string, isExtracted: boolean]> = [
    [`<script>${body}</script>`, true],
    ['<script src="./a"></script>', true],
    ["<script src='./a'></script>", true],
    ["<script src=./a></script>", true],
    ["<script src=`./a`></script>", true],
    [`<script src="./a">import "./ignored";</script>`, true],
    ['<script>export * from "./a";</script>', true],
    [`<script hoist>${body}</script>`, true],
    ['<script hoist src="./a"></script>', true],
    ['<script hoist src="./a" defer></script>', true],
    ['<script hoist is:inline src="./a"></script>', false],
    [`<script hoist type="module">${body}</script>`, true],
    ['<script hoist={true} src="./a"></script>', true],
    ['<script hoist={false} src="./a"></script>', false],
    ['<script hoist="{true}" src="./a"></script>', false],
    ['<script hoist=`true` src="./a"></script>', false],
    ['<script hoist="false" src="./a"></script>', false],
    ['<script src="./a" src="./b"></script>', false],
    [`<script hoist is:inline>${body}</script>`, false],
    [`<custom-element><script>${body}</script></custom-element>`, true],
    [`<svg><path d="M0"></svg><script>${body}</script>`, true],
    [`<template><li>é</template><script>${body}</script>`, true],
    [`<svg><svg><path></svg><script>${body}</script></svg>`, false],
    [`<svg><path></svg><svg><script>${body}</script></svg>`, false],
    [`<svg><path><svg-icon/><svg/></svg><script>${body}</script>`, true],
    [`<svg><svg data-x="/>"></svg><script>${body}</script></svg>`, false],
    [`<svg><svg style={{ a: { b: 1 } }}></svg><script>${body}</script></svg>`, false],
    [`<template>{"</template>"}<script>${body}</script></template>`, false],
    [`<svg viewBox={"</svg>"}><script>${body}</script></svg>`, false],
    [`<svg><path></svg><script is:inline>"<svg>"</script><script>${body}</script>`, true],
    [`<svg><path></svg><style>/* <svg> */</style><script>${body}</script>`, true],
    [`<template><script is:inline>"</template>"</script><script>${body}</script></template>`, false],
    [`<svg><path></svg><title>a <svg> b</title><script>${body}</script>`, true],
    [`<svg><path></svg><div is:raw><svg></div><script>${body}</script>`, true],
    [`<template><li>x</template><Template><script>${body}</script></Template>`, true],
    [`<template data-a={f("{")}><li>x</template ><script>${body}</script>`, true],
    [`<svg><path><script>${body}</script></svg>`, false],
    ["<script {hoist} src=\"./a\"></script>", false],
    [`<script {...hoist}>${body}</script>`, false],
    [`<svg><path>{size}</svg><script>${body}</script>`, true],
    [`<svg><g data-x="</svg>"><script>${body}</script></g></svg>`, false],
    [`<svg><!-- </svg> --><script>${body}</script></svg>`, false],
    [`<svg>{show && <script>${body}</script>}</svg>`, true],
    [`<script is:inline>${body}</script>`, false],
    [`<script type="module">${body}</script>`, false],
    [`<script define:vars={{ show }}>${body}</script>`, false],
    [`<script {...show}>${body}</script>`, false],
    ['<script is:inline src="./a"></script>', false],
    ['<script src={"./a"}></script>', false],
    [`<svg><g><script>${body}</script></g></svg>`, false],
    [`<noscript><script>${body}</script></noscript>`, false],
    [`<template><script>${body}</script></template>`, false],
    [`<div is:raw><script>${body}</script></div>`, false],
    [`<!-- <script>${body}</script> -->`, false],
  ];
  for (const [source, isExtracted] of cases) {
    const compiled = await transformAstro(source, { filename: "/repo/page.astro", resolvePath: async (specifier) => specifier });
    assert.equal(compiled.scripts.length, isExtracted ? 1 : 0, `compiler: ${source}`);
    assert.deepEqual(astroDependencies(source).map(({ specifier }) => specifier), isExtracted ? ["./a"] : [], source);
  }
});

test("Astro extraction reads valid scripts without parse errors", () => {
  const scripts = [
    "const half = (a + b) / 2, other = c.if(a) / 3; import './a'; // it's",
    "import { from } from './a'; from([1]);",
    "a.replace?.(/[(']/, b); import './a';",
    "const half = { valueOf() { return 4; } }\n/ 2; import './a'; // it's",
    "const names = { import: 'Import', export: 'Export' }.import; import './a';",
  ];
  for (const script of scripts) {
    const { dependencies, parseErrors } = extractDependencies("/repo/page.astro", "page.astro", `<script>${script}</script>`);
    assert.deepEqual(dependencies.map(({ specifier }) => specifier), ["./a"], script);
    assert.deepEqual(parseErrors, [], script);
  }
});

test("Astro extraction reads the frontmatter after a comment that is not ASCII", () => {
  const source = '<!-- 日本語のコメント日本語のコメント -->\n---\nimport "./b";\n---\n<script>import "./a";</script>';
  const { dependencies, fallbackReason } = extractDependencies("/repo/page.astro", "page.astro", source);
  assert.equal(fallbackReason, undefined);
  assert.deepEqual(dependencies.map(({ specifier }) => specifier).sort(), ["./a", "./b"]);
});

test("Astro extraction finds code after characters that the compiler counts as line breaks", () => {
  for (const separator of ["\u2028", "\u2029", "\r"]) {
    const dependencies = astroDependencies(`<p>a${separator}b</p>\n<script>import "./a";</script>\n<p>x</p>`);
    assert.deepEqual(dependencies.map(({ specifier }) => specifier), ["./a"], JSON.stringify(separator));
  }
});

test("Astro extraction leaves out sources that Astro does not bundle and text that only looks like code", () => {
  assert.deepEqual(astroDependencies([
    '<script src="/public.js"></script>',
    '<script src="https://example.com/a.js"></script>',
    '<script src="//example.com/a.js"></script>',
    '<script src=""></script>',
    '<p>import("./prose")</p>',
    '<p title="import(\'./attribute\')">{/* import("./comment") */ "import(\'./string\')"}</p>',
    '<style>@import "./a.css";</style>',
  ].join("\n")), []);
});

test("Astro extraction reports syntax errors in scripts but not in expression fragments", () => {
  const broken = extractDependencies("/repo/page.astro", "page.astro", '<script>import { a from "./a"; (</script>');
  assert.ok(broken.parseErrors.length > 0);
  assert.ok(broken.parseErrors.every((error) => error.evidence.extractor === "astro-compiler-script"));
  const fragments = astroDependencies('{import("./a").then((m) => <b>{m.x}</b>)}');
  assert.deepEqual(fragments.map(({ specifier }) => specifier), ["./a"]);
});

test("Astro compiler failures retain an explicit tokenizer fallback reason", () => {
  const result = extractDependencies("/repo/page.astro", "page.astro", "---\nimport Card from '../Card.astro';\n---\n\u0000");
  assert.match(result.fallbackReason ?? "", /control character/u);
});

test("private fields and regex character classes cannot stall the TypeScript scanner", () => {
  const source = `
class Resolver {
  readonly #root = "/repo";

  #resolveFileBase(base: string): string {
    const clean = base.replace(/[?#].*$/u, "");
    return clean;
  }

  async #load(): Promise<void> {
    await import("./from-private-method");
  }
}

import value from "./after-private-class";
`;
  const result = extractDependencies("/repo/resolver.ts", "resolver.ts", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier }) => ({ kind, specifier })), [
    { kind: "dynamic_import", specifier: "./from-private-method" },
    { kind: "import", specifier: "./after-private-class" },
  ]);
  assert.equal(result.parseErrors.length, 0);
});

test("scanner non-progress is recovered with a diagnostic and later imports remain visible", () => {
  const result = extractDependencies(
    "/repo/malformed.ts",
    "malformed.ts",
    'const invalid = #;\nimport value from "./after-malformed-token";\n',
  );
  assert.deepEqual(result.dependencies.map(({ specifier }) => specifier), ["./after-malformed-token"]);
  assert.equal(result.parseErrors.length, 1);
  assert.match(result.parseErrors[0]?.message ?? "", /scanner made no progress/u);
  assert.equal(result.parseErrors[0]?.evidence.start_line, 1);
});

test("malformed TypeScript module syntax is reported instead of silently completing", () => {
  const result = extractDependencies("/repo/broken.ts", "broken.ts", "import {");
  assert.equal(result.dependencies.length, 0);
  assert.ok(result.parseErrors.some((error) => /CloseBraceToken expected/u.test(error.message)));
  assert.equal(result.parseErrors[0]?.evidence.start_line, 1);
});

test("balanced but invalid import and variable declarations produce parser diagnostics", () => {
  const result = extractDependencies(
    "/repo/broken-balanced.ts",
    "broken-balanced.ts",
    'import { x } "./missing"; const = 1',
  );
  assert.equal(result.dependencies.length, 0);
  assert.ok(result.parseErrors.some((error) => /FromKeyword expected/u.test(error.message)));
  assert.ok(result.parseErrors.some((error) => /variable declaration name/u.test(error.message)));
  assert.ok(result.parseErrors.every((error) => error.evidence.start_line === 1));
});

test("member calls and object methods named import or require are not dependency sites", () => {
  const source = `
const loader = {
  import() { return "not a dependency" },
  require() { return "not a dependency" },
};
loader.import("./member-import");
loader.require("./member-require");
const actual = require("./actual");
const lazy = import("./lazy");
`;
  const result = extractDependencies("/repo/context.ts", "context.ts", source);
  assert.deepEqual(result.dependencies.map(({ kind, specifier }) => ({ kind, specifier })), [
    { kind: "require", specifier: "./actual" },
    { kind: "dynamic_import", specifier: "./lazy" },
  ]);
  assert.equal(result.parseErrors.length, 0);
});

test("dotted extensionless imports preserve TypeScript lookup and asset identity", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-dotted-import-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const relatives = [
    "package.json", "index.ts", "data.gen.ts", "auth.callback.tsx", "plain.ts",
    "directory.gen/index.ts", "style.css", "image.png", "choice.gen.ts", "choice.gen.tsx",
  ];
  const files = await Promise.all(relatives.map(async (relative) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, relative === "package.json"
      ? JSON.stringify({ name: "dotted-import", version: "1.0.0" })
      : "export const value = 1;\n");
    return file;
  }));
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const owner = workspace.packages[0]!;
  for (const useTypesCondition of [false, true]) {
    for (const [specifier, expected] of [
      ["./data.gen", "data.gen.ts"], ["./auth.callback", "auth.callback.tsx"],
      ["./data.gen.ts", "data.gen.ts"], ["./plain", "plain.ts"],
      ["./directory.gen", "directory.gen/index.ts"], ["./choice.gen", "choice.gen.ts"],
    ]) {
      const result = await resolver.resolve(rawDependency(specifier!, { useTypesCondition }), files[1]!, owner);
      assert.equal(result.status, "resolved", `${specifier} (types=${useTypesCondition})`);
      assert.deepEqual(result.targets.filter((target) => target.kind === "file")
        .map((target) => path.relative(root, target.absolutePath).replaceAll("\\", "/")), [expected]);
    }
    const missing = await resolver.resolve(rawDependency("./missing.gen", { useTypesCondition }), files[1]!, owner);
    assert.equal(missing.status, "unresolved");
  }
  for (const asset of ["style.css", "image.png"]) {
    const result = await resolver.resolve(rawDependency(`./${asset}`), files[1]!, owner);
    assert.deepEqual(result.targets.filter((target) => target.kind === "file")
      .map((target) => path.relative(root, target.absolutePath)), [asset]);
  }
});

test("pnpm importer proofs select exact peer variants and invalidate with lock metadata", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-pnpm-importer-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const manifest = JSON.stringify({ name: "importer-fixture", version: "1.0.0", packageManager: "pnpm@10.33.0", dependencies: { lib: "^1.0.0" } });
  const lock = (selected: string) => `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lib:
        specifier: ^1.0.0
        version: ${selected}
packages:
  lib@1.0.0:
  lib@1.1.0:
snapshots:
  lib@1.0.0(peer@1.0.0):
  lib@1.0.0(peer@2.0.0):
  lib@1.1.0(peer@2.0.0):
`;
  const sources = { "package.json": manifest, "pnpm-lock.yaml": lock("1.0.0(peer@1.0.0)"), "index.ts": "import { value } from 'lib';" };
  const files: string[] = [];
  for (const [relative, source] of Object.entries(sources)) {
    const file = path.join(root, relative);
    await writeFile(file, source);
    files.push(file);
  }
  const resolve = async () => {
    const workspace = await discoverWorkspace(root, files);
    const resolver = await ModuleResolver.create(workspace, files);
    return await resolver.resolve(rawDependency("lib", { useTypesCondition: true }), path.join(root, "index.ts"), workspace.packages[0]!);
  };
  const first = await resolve();
  assert.deepEqual(first.targets.map((target) => target.kind === "external_package" ? target.locator : null), ["pnpm:lib@1.0.0(peer@1.0.0)"]);
  assert.match(first.reason ?? "", /package_instance_from_lockfile_importer/u);
  await writeFile(path.join(root, "pnpm-lock.yaml"), lock("1.1.0(peer@2.0.0)"));
  const second = await resolve();
  assert.deepEqual(second.targets.map((target) => target.kind === "external_package" ? target.locator : null), ["pnpm:lib@1.1.0(peer@2.0.0)"]);
  await writeFile(path.join(root, "pnpm-lock.yaml"), lock("9.0.0(peer@1.0.0)"));
  assert.equal((await resolve()).status, "candidates");
  await writeFile(path.join(root, "pnpm-lock.yaml"), lock("1.0.0(peer@1.0.0)").replace("specifier: ^1.0.0", "specifier: ^2.0.0"));
  assert.equal((await resolve()).status, "candidates");
  await writeFile(path.join(root, "pnpm-lock.yaml"), lock("1.0.0(peer@1.0.0)").replace("version: 1.0.0(peer@1.0.0)", "version: 1.0.0(peer@1.0.0)\n        version: 1.1.0(peer@2.0.0)"));
  assert.equal((await resolve()).status, "candidates");
});

test("a leading pnpm environment document does not change which application instances are selected", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-pnpm-env-document-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const manifest = JSON.stringify({ name: "env-document-fixture", version: "1.0.0", packageManager: "pnpm@12.29.0", dependencies: { lib: "^1.0.0" } });
  const application = (selected: string) => `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      lib:
        specifier: ^1.0.0
        version: ${selected}

packages:

  lib@1.0.0:
    peerDependencies: {peer: "*"}

snapshots:

  lib@1.0.0(peer@1.0.0):
    dependencies: {peer: 1.0.0}

  lib@1.0.0(peer@2.0.0):
    dependencies: {peer: 2.0.0}
`;
  // The layout pnpm 12.29.0 writes, with a package manager dependency that
  // has the same name as an application dependency.
  const environment = `lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      lib:
        specifier: 1.0.0
        version: 1.0.0
      tool:
        specifier: 3.0.0
        version: 3.0.0

packages:

  lib@1.0.0:
    resolution: {integrity: sha512-env}

  tool@3.0.0:
    resolution: {integrity: sha512-env}

snapshots:

  lib@1.0.0: {}

  tool@3.0.0: {}
`;
  const lockPath = path.join(root, "pnpm-lock.yaml");
  const source = path.join(root, "index.ts");
  const files = [path.join(root, "package.json"), lockPath, source];
  await writeFile(files[0]!, manifest);
  await writeFile(source, "import { value } from 'lib';");
  const select = async (lock: string) => {
    await writeFile(lockPath, lock);
    const workspace = await discoverWorkspace(root, files);
    const resolver = await ModuleResolver.create(workspace, files);
    const result = await resolver.resolve(rawDependency("lib", { useTypesCondition: true }), source, workspace.packages[0]!);
    return {
      status: result.status,
      locators: result.targets.map((target) => target.kind === "external_package" ? target.locator : null),
      reason: result.reason,
      instances: [...workspace.lockInstances].map(([name, instances]) => [name, instances.map(({ locator }) => locator)]),
      issues: workspace.issues,
    };
  };

  const peer1 = application("1.0.0(peer@1.0.0)");
  const peer2 = application("1.0.0(peer@2.0.0)");
  const beforeApplication = `---\n${environment}\n---\n`;
  const withEmptyImporter = (lock: string) => lock.replace("  .:\n", "  packages/empty: {}\n\n  .:\n");
  const single = await select(peer1);
  assert.deepEqual(single.locators, ["pnpm:lib@1.0.0(peer@1.0.0)"]);
  assert.match(single.reason ?? "", /package_instance_from_lockfile_importer/u);
  for (const [label, lock] of [
    ["LF", `${beforeApplication}${peer1}`],
    ["byte order mark", `\uFEFF${beforeApplication}${peer1}`],
    ["CRLF", `${beforeApplication}${peer1}`.replaceAll("\n", "\r\n")],
    ["another environment section", `---\n${environment.replace("configDependencies: {}", "futureDependencies: {}")}\n---\n${peer1}`],
    // A config dependency can have the name of an application section.
    ["dependency named like a section", `---\n${environment.replace("configDependencies: {}", "configDependencies:\n      dependencies:\n        specifier: 1.0.0\n        version: 1.0.0")}\n---\n${peer1}`],
    ["environment importer without dependencies", `---\n${withEmptyImporter(environment)}\n---\n${peer1}`],
    ["application importer without dependencies", `---\n${withEmptyImporter(peer1)}`],
    ["annotated markers", `# generated\n--- # environment\n${environment}--- # application\n${peer1}`],
    ["application document only", `---\n${peer1}`],
    ["quoted application section", `---\n${peer1.replace("dependencies:", '"dependencies":')}`],
    ["space before the colon of an application section", `---\n${peer1.replace("dependencies:", "dependencies :")}`],
    ["space before the colon of a quoted application section", `---\n${peer1.replace("dependencies:", '"dependencies" :')}`],
  ]) assert.deepEqual(await select(lock!), single, label);

  // A key without a value reads the same with a comment or in quotes.
  for (const [key, rewritten] of [
    ["importers:", "importers: # all"],
    ["  .:", "  .: # root"],
    ["  .:", "  packages/empty: {} # none\n\n  .:"],
    ["  .:", "  'a # b':"],
    ["  .:", "  'it''s':"],
    ["  .:", '  "a\\"b" : # quoted'],
  ] as const) {
    const lock = `---\n${environment.replace(key, rewritten)}\n---\n${peer1}`;
    assert.deepEqual(await select(lock), single, rewritten);
  }

  // A reformatted application document keeps its locked instances.
  const reformatted = await select(`---\n${peer1.replace("    dependencies:", "      dependencies:")}`);
  assert.deepEqual(reformatted.instances, single.instances);

  // So does one that no longer has its sections on lines directly below an importer.
  const lib = "{lib: {specifier: ^1.0.0, version: 1.0.0(peer@1.0.0)}}";
  for (const importer of [
    `  .: {dependencies: ${lib}}\n`,
    `  .: {dependencies:\n      ${lib}}\n`,
    `  .: {dependencies: # locked\n      ${lib}}\n`,
    `  'a: # b': {dependencies: ${lib}}\n`,
    `  .:\n    {\n      dependencies:\n        ${lib},\n    }\n`,
    `  .:\n    dependenciesMeta: {}\n  packages/a:\n      dependencies:\n        ${lib}\n`,
  ]) {
    const { instances } = await select(`---\n${peer1.replace(/ {2}\.:\n(?: {4,}.*\n)+/u, importer)}`);
    assert.deepEqual(instances, single.instances, importer);
  }

  const other = await select(`${beforeApplication}${peer2}`);
  assert.deepEqual(other.locators, ["pnpm:lib@1.0.0(peer@2.0.0)"]);

  // The lockfile of a single project had no importers before version 9.
  const withoutImporters = peer1.replace(/importers:\n\n {2}\.:\n(?: {4,}.*\n)+/u, "dependencies:\n  lib:\n    specifier: ^1.0.0\n    version: 1.0.0\n");
  assert.deepEqual((await select(`---\n${withoutImporters}`)).instances, single.instances);

  // An environment document alone locks nothing for the application.
  // pnpm ends that document with a marker even when nothing follows.
  for (const lock of [beforeApplication, `---\n${environment}`, `---\n${environment.replace("  .:", "  .: # root")}`]) {
    const environmentOnly = await select(lock);
    assert.deepEqual(environmentOnly.instances, []);
    assert.deepEqual(environmentOnly.issues, []);
    assert.deepEqual(environmentOnly.locators, ["pnpm:lib@^1.0.0"]);
  }

  // The environment document does not vouch for a damaged application document.
  const damaged = await select(`${beforeApplication}packages: {}\n`);
  assert.deepEqual(damaged.issues.map(({ code }) => code), ["web.lockfile_invalid"]);

  // Duplicate keys inside one document, and more than one application
  // document, leave the selection open instead of picking the first or last.
  const everyInstance = ["pnpm:lib@1.0.0(peer@1.0.0)", "pnpm:lib@1.0.0(peer@2.0.0)"];
  const duplicated = application("1.0.0(peer@1.0.0)\n        version: 1.0.0(peer@2.0.0)");
  for (const [label, lock, instances = everyInstance] of [
    ["duplicate version", `${beforeApplication}${duplicated}`],
    ["two application documents", `---\n${peer1}\n---\n${peer2}`],
    ["two application documents after the environment", `${beforeApplication}${peer1}\n---\n${peer2}`],
    ["trailing environment document", `${peer1}\n---\n${environment}`, ["pnpm:lib@1.0.0", ...everyInstance]],
  ] as [string, string, string[]?][]) {
    const ambiguous = await select(lock);
    assert.equal(ambiguous.status, "candidates", label);
    assert.deepEqual(ambiguous.locators, instances, label);
  }
});

test("pnpm snapshots, not the registry metadata in packages, are the installed instances", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-pnpm-snapshots-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const packages = `packages:

  react-dom@18.3.1:
    resolution: {integrity: sha512-a}
    peerDependencies:
      react: ^18.3.1

  '@types/react@18.3.1':
    resolution: {integrity: sha512-b}

  react@18.3.1:
    resolution: {integrity: sha512-c}
`;
  const snapshots = `
snapshots:

  react-dom@18.3.1(react@18.3.1):
    dependencies:
      react: 18.3.1

  '@types/react@18.3.1': {}

  react@18.3.1: {} # no dependencies
`;
  const files = ["package.json", "pnpm-lock.yaml"].map((name) => path.join(root, name));
  await writeFile(files[0]!, JSON.stringify({ name: "app", packageManager: "pnpm@12.29.0" }));
  const instances = async (lock: string) => {
    await writeFile(files[1]!, lock);
    const { lockInstances } = await discoverWorkspace(root, files);
    return [...lockInstances.values()].flat().map(({ locator }) => locator).sort();
  };
  const others = ["pnpm:@types/react@18.3.1", "pnpm:react@18.3.1"];
  assert.deepEqual(await instances(`lockfileVersion: '9.0'\n\n${packages}${snapshots}`), [others[0], "pnpm:react-dom@18.3.1(react@18.3.1)", others[1]]);
  assert.deepEqual(await instances(`lockfileVersion: '9.0'\n\n${snapshots}${packages}`), [others[0], "pnpm:react-dom@18.3.1(react@18.3.1)", others[1]]);
  // The value of a snapshot can be on the line of its key.
  const reformatted = snapshots.replace(/ {2}react-dom.*:\n {4}dependencies:\n {6}react: 18.3.1\n/u, "  react-dom@18.3.1(react@18.3.1): {dependencies: {react: 18.3.1}}\n");
  assert.deepEqual(await instances(`lockfileVersion: '9.0'\n\n${packages}${reformatted}`), [others[0], "pnpm:react-dom@18.3.1(react@18.3.1)", others[1]]);
  // A description stays when no install of its version can be read.
  const unread = snapshots.replace("react-dom@18.3.1(react@18.3.1):", "react-dom@18.3.1(react@18.3.1): &anchor");
  assert.deepEqual(await instances(`lockfileVersion: '9.0'\n\n${packages}${unread}`), [others[0], "pnpm:react-dom@18.3.1", others[1]]);
  const unmerged = snapshots.replace("  '@types", "<<<<<<< HEAD\n||||||| base\n=======\n>>>>>>> branch\n  '@types");
  assert.deepEqual(await instances(`lockfileVersion: '9.0'\n\n${packages}${unmerged}`), [others[0], "pnpm:react-dom@18.3.1(react@18.3.1)", others[1]]);
  // An install without the optional peer stays beside the one that has it.
  const both = snapshots.replace("  react-dom", "  react-dom@18.3.1: {}\n\n  react-dom");
  assert.deepEqual(await instances(`lockfileVersion: '9.0'\n\n${packages}${both}`), [others[0], "pnpm:react-dom@18.3.1", "pnpm:react-dom@18.3.1(react@18.3.1)", others[1]]);
  // A patched version is named in `patchedDependencies` without its peers.
  const patched = snapshots.replace("react-dom@18.3.1(", "react-dom@18.3.1(patch_hash=abc)(");
  assert.deepEqual(
    await instances(`lockfileVersion: '9.0'\n\npatchedDependencies:\n  react-dom@18.3.1:\n    hash: abc\n    path: patches/react-dom.patch\n\n${packages}${patched}`),
    [others[0], "pnpm:react-dom@18.3.1(patch_hash=abc)(react@18.3.1)", others[1]],
  );
  // js-yaml writes a long key as `? key`.
  const longPeer = `(${"p".repeat(1_024)}@1.0.0)`;
  const long = snapshots.replace("  react-dom", `  ? react-dom@18.3.1${longPeer} # long\n  : dependencies:\n      react: 18.3.1\n\n  react-dom`);
  assert.deepEqual(
    await instances(`lockfileVersion: '9.0'\n\n${packages}${long}`),
    [others[0], `pnpm:react-dom@18.3.1${longPeer}`, "pnpm:react-dom@18.3.1(react@18.3.1)", others[1]],
  );
  // Before version 9, `packages` lists the installs.
  assert.deepEqual(await instances(`lockfileVersion: '6.0'\n\n${packages}`), [others[0], "pnpm:react-dom@18.3.1", others[1]]);
});

/** Package targets of `name` from `app`, beside a sibling that locks another version. */
async function pnpmAppSelection(context: TestContext, options: {
  manifest: Record<string, unknown>;
  app: string;
  packages: string[];
  overrides?: string;
  name?: string;
  manifests?: Record<string, Record<string, unknown>>;
}): Promise<ReturnType<typeof selectPackageInstallCandidates>> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-pnpm-specifier-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const sources: Record<string, string> = {
    "package.json": JSON.stringify({ name: "root", packageManager: "pnpm@10.33.0" }),
    "pnpm-workspace.yaml": "packages:\n  - packages/*\n",
    "packages/app/package.json": JSON.stringify({ name: "app", version: "1.0.0", ...options.manifest }),
    "pnpm-lock.yaml": `lockfileVersion: '9.0'

${options.overrides ?? ""}
importers:

  packages/app:
${options.app}
  packages/lib:
    dependencies:
      ms:
        specifier: 2.0.0
        version: 2.0.0

packages:

${options.packages.map((key) => `  ${key}:\n    resolution: {integrity: sha512-a}\n`).join("\n")}`,
    ...Object.fromEntries(Object.entries(options.manifests ?? {}).map(([directory, manifest]) => [`${directory}/package.json`, JSON.stringify(manifest)])),
  };
  for (const [relative, source] of Object.entries(sources)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  const workspace = await discoverWorkspace(root, Object.keys(sources).map((file) => path.join(root, file)));
  const app = workspace.packages.find((record) => record.name === "app")!;
  return selectPackageInstallCandidates(workspace, app, options.name ?? "ms");
}

function pnpmLockedImport(section: string, name: string, specifier: string, version: string): string {
  return `    ${section}:\n      ${name}:\n        specifier: ${specifier}\n        version: ${version}\n`;
}

test("pnpm importers settle specifiers that semver cannot read", async (context) => {
  for (const [specifier, version] of [
    ["catalog:", "2.1.3"],
    ["catalog:legacy", "2.1.3"],
    ["latest", "2.1.3"],
    ["2.1.0 - 2.9.0", "2.1.3"],
    ["work:^2.1.0", "work:2.1.3"],
    ["^3.0.0-beta.1", "3.0.0-canary.1"],
    // pnpm 11 reads a range after `npm:` as a version of the alias itself.
    ["npm:^2.1.0", "2.1.3"],
    ["npm:2.x", "2.1.3"],
    ["npm:2||3", "2.1.3"],
    ["npm:x", "2.1.3"],
    ["npm:2.1.x-0", "2.1.3"],
    ["npm:", "2.1.3"],
    ["npm:^3.0.0-beta.1", "3.0.0-canary.1"],
  ] as const) {
    const selection = await pnpmAppSelection(context, {
      manifest: { dependencies: { ms: specifier } },
      app: pnpmLockedImport("dependencies", "ms", `'${specifier}'`, version),
      packages: ["ms@2.0.0", `ms@${version}`],
    });
    assert.deepEqual(selection, {
      workspacePackages: [],
      externalInstances: [{ version, locator: `pnpm:ms@${version}` }],
      declaredLocal: false,
      precision: "exact",
      reason: "package_instance_from_lockfile_importer",
    }, specifier);
  }
});

test("pnpm importers link to the packages of the workspace", async (context) => {
  const importer = "package_instance_from_lockfile_importer";
  const override = "package_instance_from_lockfile_override";
  const missing = "explicit_local_package_target_not_found";
  const linked = "pnpm:workspace:lib@1.0.0#packages/lib";
  for (const [declared, specifier, version, targets, reason] of [
    ["^1.0.0", "^1.0.0", "link:../lib", [linked], importer],
    ["catalog:", "catalog:", "link:../lib", [linked], importer],
    ["^5.0.0", "workspace:*", "link:../lib", [linked], override],
    ["catalog:", "catalog:", "file:packages/lib(ms@2.0.0)", [linked], importer],
    ["catalog:", "catalog:", "lib@file:packages/lib(@scope/ms@2.0.0)", [linked], importer],
    ["catalog:", "catalog:", `file:packages/lib(${"0123abcd".repeat(4)})`, [linked], importer],
    ["catalog:", "catalog:", "file:packages/lib(patch_hash=0123abcd)", [linked], importer],
    // The analysis plan does not know another name of the package, or a package of another workspace.
    ["catalog:", "catalog:", "renamed@file:packages/other(ms@2.0.0)", ["pnpm:renamed@file:packages/other(ms@2.0.0)"], importer],
    ["catalog:", "catalog:", "link:../../nested/lib", [linked, "pnpm:lib@catalog:"], "workspace_and_external_package_candidates"],
    ["catalog:", "catalog:", "link:../other", [linked, "pnpm:lib@catalog:"], "workspace_and_external_package_candidates"],
    ["catalog:", "catalog:", "link:../gone", [], missing],
    ["catalog:", "catalog:", "link:../other/dist", [], missing],
    ["^1.0.0", "^1.0.0", "link:../moved", [linked, "pnpm:lib@^1.0.0"], "workspace_and_external_package_candidates"],
    ["catalog:", "catalog:", "link:../../../outside", [], missing],
    // An archive is an instance of the lockfile.
    ["catalog:", "catalog:", "file:lib.tgz", ["pnpm:lib@file:lib.tgz"], importer],
    // The lockfile is older than the manifest of the package or of the importer.
    ["^2.0.0", "^2.0.0", "link:../lib", ["pnpm:lib@^2.0.0"], "version_from_manifest_range"],
    ["^2.0.0", "^2.0.0", "file:packages/lib(ms@2.0.0)", ["pnpm:lib@file:packages/lib(ms@2.0.0)"], null],
    ["^2.0.0", "^1.0.0", "link:../lib", ["pnpm:lib@^2.0.0"], "version_from_manifest_range"],
    // `publishConfig.directory` links to a directory inside the package.
    ["^1.0.0", "^1.0.0", "link:../lib/dist", [linked, "pnpm:lib@^1.0.0"], "workspace_and_external_package_candidates"],
  ] as const) {
    const selection = await pnpmAppSelection(context, {
      name: "lib",
      manifest: { dependencies: { lib: declared } },
      app: pnpmLockedImport("dependencies", "lib", `'${specifier}'`, version),
      packages: version.includes("file:") ? [version.startsWith("file:") ? `lib@${version}` : version] : [],
      overrides: "overrides:\n  lib: workspace:*\n",
      manifests: { "packages/lib": { name: reason === missing ? "unrelated" : "lib", version: "1.0.0" }, "packages/other": { name: "renamed", version: "1.0.0" }, nested: { name: "nested", workspaces: ["lib"] }, "nested/lib": { name: "lib", version: "1.0.0" } },
    });
    const label = `${declared} ${version}`;
    assert.deepEqual([...selection.workspacePackages, ...selection.externalInstances].map(({ locator }) => locator), targets, label);
    assert.equal(selection.reason, reason, label);
    assert.equal(selection.precision === "exact", reason === importer || reason === override, label);
  }
});

test("a pnpm link stands for the package that its specifier and the lockfile name", async (context) => {
  for (const [specifier, version, lib, isLinked] of [
    // pnpm writes these links, whether or not the version fits.
    ["workspace:^1.0.0", "link:../lib", "1.2.0", true],
    ["workspace:^2.0.0", "link:../lib", "1.0.0", true],
    ["workspace:lib@^2.0.0", "link:../lib", "1.0.0", true],
    ["workspace:1.0.0-beta.1", "link:../lib", "1.0.0-beta.1", true],
    ["workspace:latest", "link:../lib", "1.0.0", true],
    ["workspace:^", "link:../lib", "1.0.0", true],
    ["workspace:../lib", "link:../lib", "1.0.0", true],
    // The lockfile or the specifier names another package, which was at that path.
    ["catalog:", "renamed@file:packages/lib(ms@2.0.0)", "1.0.0", false],
    ["npm:other@^1.0.0", "link:../lib", "1.0.0", false],
    ["workspace:other@*", "link:../lib", "1.0.0", false],
    ["workspace:@scope/lib@*", "link:../lib", "1.0.0", false],
  ] as const) {
    const selection = await pnpmAppSelection(context, {
      name: "lib",
      manifest: { dependencies: { lib: "^5.0.0" } },
      app: pnpmLockedImport("dependencies", "lib", `'${specifier}'`, version),
      packages: version.startsWith("renamed@") ? [version] : [],
      overrides: `overrides:\n  lib: '${specifier}'\n`,
      manifests: { "packages/lib": { name: "lib", version: lib } },
    });
    const label = `${specifier} ${version} ${lib}`;
    assert.equal(selection.workspacePackages.length === 1 && selection.precision === "exact", isLinked, label);
    if (version.startsWith("renamed@")) assert.deepEqual(selection.externalInstances.map(({ locator }) => locator), [`pnpm:${version}`]);
  }
});

test("a pnpm importer can link to the published directory of the workspace root", async (context) => {
  const selection = await pnpmAppSelection(context, {
    name: "root",
    manifest: { dependencies: { root: "catalog:" } },
    app: pnpmLockedImport("dependencies", "root", "'catalog:'", "link:../../dist"),
    packages: [],
  });
  assert.deepEqual(selection.workspacePackages.map(({ relativePath }) => relativePath), ["."]);
});

test("pnpm importers name the package behind an alias", async (context) => {
  for (const [specifier, version, name, installed, alias = "ms"] of [
    ["npm:semver@^6.3.0", "semver@6.3.2", "semver", "6.3.2"],
    ["npm:semver@latest", "semver@7.8.6", "semver", "7.8.6"],
    ["npm:semver", "/semver@6.3.2", "semver", "6.3.2"],
    ["npm:semver@<=6", "semver@6.3.2", "semver", "6.3.2"],
    ["npm:7zip-bin", "7zip-bin@5.2.0", "7zip-bin", "5.2.0"],
    ["npm:2.js@^1.0.0", "2.js@1.0.0", "2.js", "1.0.0"],
    ["npm:2.4-lib@^1", "2.4-lib@1.0.0", "2.4-lib", "1.0.0"],
    ["npm:x", "x@1.0.0", "x", "1.0.0"],
    ["1.2.3-other.tgz", "other@file:1.2.3-other.tgz", "other", "file:1.2.3-other.tgz"],
    ["~/pkgs/other.tgz", "other@file:../pkgs/other.tgz", "other", "file:../pkgs/other.tgz"],
    ["jsr:^1.0.8", "@jsr/std__path@1.1.6", "@jsr/std__path", "1.1.6", "@std/path"],
    ["jsr:@std/path@^1.0.8", "@jsr/std__path@1.1.6", "@jsr/std__path", "1.1.6"],
    ["catalog:", "@scope/other-core@8.4.0(@scope/peer@1.0.0)", "@scope/other-core", "8.4.0"],
    ["work:semver@^6", "semver@work:6.3.2", "semver", "work:6.3.2"],
    ["https://example.test/other.tgz", "other@https://example.test/other.tgz", "other", "https://example.test/other.tgz"],
  ] as const) {
    const lockKey = version.replace(/^\//u, "");
    const selection = await pnpmAppSelection(context, {
      manifest: { dependencies: { [alias]: specifier } },
      app: pnpmLockedImport("dependencies", `'${alias}'`, `'${specifier}'`, `'${version}'`),
      packages: ["ms@2.1.3", "semver@5.7.2", `'${lockKey}'`],
      name: alias,
    });
    assert.deepEqual(selection, {
      workspacePackages: [],
      externalInstances: [{ version: installed, locator: `pnpm:${lockKey}`, name }],
      declaredLocal: false,
      precision: "exact",
      reason: "package_instance_from_lockfile_importer",
    }, `${specifier} ${version}`);
  }
  // An override of a catalog entry replaces the declared range in the lockfile.
  const overridden = await pnpmAppSelection(context, {
    manifest: { dependencies: { ms: "catalog:" } },
    app: pnpmLockedImport("dependencies", "ms", "npm:@scope/other-core@8.4.0", "'@scope/other-core@8.4.0'"),
    packages: ["ms@2.1.3", "'@scope/other-core@8.4.0'"],
    overrides: "overrides:\n  ms: npm:@scope/other-core@8.4.0\n",
  });
  assert.deepEqual(overridden.externalInstances, [{ version: "8.4.0", locator: "pnpm:@scope/other-core@8.4.0", name: "@scope/other-core" }]);
  assert.equal(overridden.reason, "package_instance_from_lockfile_override");
});

test("pnpm importers reject an alias that the lockfile contradicts", async (context) => {
  for (const [specifier, version, packages] of [
    ["npm:semver@^6.3.0", "semver@7.8.6", ["semver@7.8.6"]],
    ["npm:semver@^6.3.0", "semver@6.3.2", ["semver@7.8.6"]],
    ["npm:kleur@^4", "3.0.3", ["kleur@3.0.3"]],
    // The version fits the range, but it belongs to another package.
    ["npm:semver@^6", "other@6.3.2", ["other@6.3.2"]],
    ["npm:semver", "other@6.3.2", ["other@6.3.2"]],
    ["npm:@scope/semver@^6", "@other/semver@6.3.2", ["'@other/semver@6.3.2'"]],
    ["npm:semver@^6", "6.3.2", ["kleur@6.3.2"]],
    ["jsr:@std/path@^1.0.8", "@jsr/std__fs@1.1.6", ["'@jsr/std__fs@1.1.6'"]],
    ["^6", "other@6.3.2", ["other@6.3.2"]],
    ["6||7", "other@6.3.2", ["other@6.3.2"]],
    ["npm:^6", "other@6.3.2", ["other@6.3.2"]],
    ["jsr:@std/path@^1.0.8", "@jsr/std__path@0.9.0", ["'@jsr/std__path@0.9.0'"]],
    // pnpm 8 writes this for a private repository. It has no package named `git`.
    ["git@example.test:org/kleur.git", "git@example.test+org/kleur/0a1b2c3", ["git@example.test+org/kleur/0a1b2c3"]],
    ["git@192.0.2.1:org/kleur.git", "git@192.0.2.1+org/kleur/0a1b2c3", ["git@192.0.2.1+org/kleur/0a1b2c3"]],
  ] as const) {
    const selection = await pnpmAppSelection(context, {
      manifest: { dependencies: { kleur: specifier } },
      app: pnpmLockedImport("dependencies", "kleur", `'${specifier}'`, `'${version}'`),
      packages: [...packages],
      name: "kleur",
    });
    assert.notEqual(selection.precision, "exact", `${specifier} ${version}`);
    assert.ok(selection.externalInstances.every((instance) => instance.name === undefined), `${specifier} ${version}`);
  }
});

test("pnpm importers settle the version in every install section", async (context) => {
  for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const selection = await pnpmAppSelection(context, {
      manifest: { [section]: { ms: "^2.1.0" } },
      app: pnpmLockedImport(section, "ms", "^2.1.0", "2.1.3"),
      // The range alone allows both versions.
      packages: ["ms@2.0.0", "ms@2.1.3", "ms@2.2.0"],
    });
    assert.deepEqual(selection, {
      workspacePackages: [],
      externalInstances: [{ version: "2.1.3", locator: "pnpm:ms@2.1.3" }],
      declaredLocal: false,
      precision: "exact",
      reason: "package_instance_from_lockfile_importer",
    }, section);
  }
});

test("pnpm importers follow an override of the declared range", async (context) => {
  const manifest = { dependencies: { ms: "^2.1.0" } };
  const app = pnpmLockedImport("dependencies", "ms", "2.0.0", "2.0.0");
  const packages = ["ms@2.0.0", "ms@2.1.3"];
  for (const selector of ["ms", "ms@^2", "'ms@<2.1.3'", "'ms@>=2'", "app>ms", "app@1>ms@^2", "'app>ms@>=2'", "ms@^2.1.0", "'ap*>ms'", "'m*'", "'*'"]) {
    const selection = await pnpmAppSelection(context, { manifest, app, packages, overrides: `overrides:\n  ${selector}: 2.0.0\n` });
    assert.deepEqual(selection, {
      workspacePackages: [],
      externalInstances: [{ version: "2.0.0", locator: "pnpm:ms@2.0.0" }],
      declaredLocal: false,
      precision: "exact",
      reason: "package_instance_from_lockfile_override",
    }, selector);
  }
  // `>1` means `>=2.0.0`, so it does not cover 1.5.0.
  const partialParent = await pnpmAppSelection(context, {
    manifest: { ...manifest, version: "1.5.0" }, app, packages, overrides: "overrides:\n  'app@>1>ms': 2.0.0\n",
  });
  assert.deepEqual(partialParent.externalInstances.map((instance) => instance.locator), ["pnpm:ms@2.1.3"]);
  // Without an override that explains the difference, the lock is stale.
  const unrelated = [
    "debug: 2.0.0", "ms: 2.0.1", "ms>debug: 2.0.0", "debug>ms: 2.0.0", "app@2>ms: 2.0.0", "ms@^1: 2.0.0", "ms@latest: 2.0.0", "'ms@>2': 2.0.0", "ms:optional: 2.0.0", "'m*x': 2.0.0",
  ];
  for (const overrides of ["", ...unrelated.map((entry) => `overrides:\n  ${entry}\n`)]) {
    const selection = await pnpmAppSelection(context, { manifest, app, packages, overrides });
    assert.deepEqual(selection.externalInstances.map((instance) => instance.locator), ["pnpm:ms@2.1.3"], overrides);
    assert.equal(selection.reason, null, overrides);
  }
});

test("pnpm importers settle peers from the section that installs them", async (context) => {
  const packages = ["ms@2.0.0", "ms@2.1.3", "ms@2.1.3(debug@4.0.0)"];
  const peerOnly = await pnpmAppSelection(context, {
    manifest: { peerDependencies: { ms: "^2.1.0" } },
    app: pnpmLockedImport("dependencies", "ms", "^2.1.0", "2.1.3(debug@4.0.0)"),
    packages,
  });
  assert.deepEqual(peerOnly.externalInstances.map((instance) => instance.locator), ["pnpm:ms@2.1.3(debug@4.0.0)"]);
  const manifest = { peerDependencies: { ms: "^1.0.0 || ^2.0.0" }, devDependencies: { ms: "^2.1.0" } };
  const installed = await pnpmAppSelection(context, {
    manifest, packages, app: pnpmLockedImport("devDependencies", "ms", "^2.1.0", "2.1.3"),
  });
  assert.deepEqual(installed.externalInstances.map((instance) => instance.locator), ["pnpm:ms@2.1.3"]);
  assert.equal(installed.precision, "exact");
  // `autoInstallPeers: false` leaves a peer-only dependency out of the importer.
  const absent = await pnpmAppSelection(context, {
    manifest: { peerDependencies: { ms: "^2.0.0" } }, packages, app: pnpmLockedImport("dependencies", "debug", "^4.0.0", "4.0.0"),
  });
  assert.equal(absent.externalInstances.length, 3);
  assert.equal(absent.precision, "overapprox");
});

test("pnpm importers do not join sections that lock the same name", async (context) => {
  const manifest = { dependencies: { ms: "^2.1.0" } };
  const packages = ["ms@2.1.3", "ms@2.1.4"];
  const entry = pnpmLockedImport("dependencies", "ms", "^2.1.0", "2.1.3");
  const both = ["pnpm:ms@2.1.3", "pnpm:ms@2.1.4"];
  for (const [label, app, expected] of [
    ["one section", entry, ["pnpm:ms@2.1.3"]],
    ["beside a config dependency", `${pnpmLockedImport("configDependencies", "ms", "2.1.4", "2.1.4")}${entry}`, ["pnpm:ms@2.1.3"]],
    ["halves in two sections", "    dependencies:\n      ms:\n        specifier: ^2.1.0\n    devDependencies:\n      ms:\n        version: 2.1.3\n", both],
    ["complete in two sections", `${entry}${pnpmLockedImport("devDependencies", "ms", "^2.1.0", "2.1.3")}`, both],
    ["in three sections", `${entry}${pnpmLockedImport("devDependencies", "ms", "^2.1.0", "2.1.3")}${pnpmLockedImport("optionalDependencies", "ms", "^2.1.0", "2.1.3")}`, both],
  ] as const) {
    const selection = await pnpmAppSelection(context, { manifest, app, packages });
    assert.deepEqual(selection.externalInstances.map((instance) => instance.locator), expected, label);
  }
});

test("pnpm importers reject a version that contradicts its specifier", async (context) => {
  for (const [specifier, locked, contradicts] of [
    ["^2.1.0", "2.0.0", true],
    ["^2", "3.0.0", true],
    ["^2", "2.5.0", false],
    ["~2", "2.5.0", false],
    ["~2.1", "2.2.0", true],
    ["^2.1", "2.0.9", true],
    ["^2.1", "2.5.0", false],
    ["^0", "0.5.0", false],
    ["^0.0", "0.0.5", false],
    ["^0.3", "0.4.0", true],
    ["<=2", "2.5.0", false],
    ["<=2", "3.0.0", true],
    [">2", "2.5.0", true],
    [">2 <=4.1", "4.1.7", false],
    [">2 <=4.1", "4.2.0", true],
    [">=2", "2.5.0", false],
    ["<=2.5.0", "2.5.0", false],
    ["npm:ms@<=2", "2.5.0", false],
    ["npm:ms@^2", "3.0.0", true],
  ] as const) {
    const selection = await pnpmAppSelection(context, {
      manifest: { dependencies: { ms: specifier } },
      app: pnpmLockedImport("dependencies", "ms", `'${specifier}'`, locked),
      packages: [`ms@${locked}`, "ms@2.1.3"],
    });
    assert.equal(selection.reason === "package_instance_from_lockfile_importer", !contradicts, `${specifier} ${locked}`);
  }
});

test("pnpm importers separate workspace owners and preserve export conditions", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-pnpm-owners-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const sources: Record<string, string> = {
    "package.json": JSON.stringify({ name: "root", packageManager: "pnpm@10.33.0", workspaces: ["packages/*"] }),
    "pnpm-workspace.yaml": "packages:\n  - packages/*\n",
    "pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  packages/a:
    dependencies:
      lib:
        specifier: ^1.0.0
        version: 1.0.0(peer@1.0.0)
  packages/b:
    dependencies:
      lib:
        specifier: ^1.0.0
        version: 1.1.0(peer@2.0.0)
packages:
  lib@1.0.0:
  lib@1.1.0:
snapshots:
  lib@1.0.0(peer@1.0.0):
  lib@1.0.0(peer@2.0.0):
  lib@1.1.0(peer@2.0.0):
`,
  };
  for (const [owner, version] of [["a", "1.0.0"], ["b", "1.1.0"]]) {
    sources[`packages/${owner}/package.json`] = JSON.stringify({ name: owner, version: "1.0.0", dependencies: { lib: "^1.0.0" } });
    sources[`packages/${owner}/index.ts`] = "import 'lib';";
    sources[`packages/${owner}/node_modules/lib/package.json`] = JSON.stringify({ name: "lib", version, exports: { ".": { types: "./index.d.ts", import: "./index.mjs", require: "./index.cjs" } } });
    for (const suffix of ["d.ts", "mjs", "cjs"]) sources[`packages/${owner}/node_modules/lib/index.${suffix}`] = "export {};";
  }
  for (const [relative, source] of Object.entries(sources)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  const files = Object.keys(sources).filter((file) => !file.includes("node_modules")).map((file) => path.join(root, file));
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  for (const [ownerName, locator] of [["a", "pnpm:lib@1.0.0(peer@1.0.0)"], ["b", "pnpm:lib@1.1.0(peer@2.0.0)"]]) {
    const owner = workspace.packages.find((record) => record.name === ownerName)!;
    for (const options of [{ resolutionMode: "import" as const }, { resolutionMode: "require" as const }, { useTypesCondition: true }]) {
      const result = await resolver.resolve(rawDependency("lib", options), path.join(owner.absolutePath, "index.ts"), owner);
      assert.equal(result.status, "external", JSON.stringify(result));
      assert.deepEqual(result.targets.map((target) => target.kind === "external_package" ? target.locator : null), [locator]);
      assert.match(result.reason ?? "", /package_instance_from_lockfile_importer/u);
      const selectedCondition = "useTypesCondition" in options ? "types" : options.resolutionMode;
      assert.match(result.reason ?? "", new RegExp(`package_exports_conditions=${selectedCondition}`, "u"));
    }
  }
});

test("scanTypeScriptFileOnce matches skipTrivia token stream on shebangs, conflict markers, and JSX", () => {
  const cases: ReadonlyArray<{ readonly label: string; readonly source: string; readonly jsx: boolean }> = [
    { label: "shebang LF", source: "#!/usr/bin/env node\nimport \"./a\";\n", jsx: false },
    { label: "shebang CRLF", source: "#!/usr/bin/env node\r\nexport const x = 1;\n", jsx: false },
    { label: "shebang before regex", source: "#!/usr/bin/env node\n/foo\\/bar/gi;\n", jsx: false },
    { label: "shebang JSX", source: "#!/usr/bin/env node\nimport App from \"./App\";\nexport const el = <App />;\n", jsx: true },
    { label: "BOM before shebang", source: "\uFEFF#!/usr/bin/env node\nexport const x = 1;\n", jsx: false },
    { label: "hash at offset 0 without bang", source: "#notShebang\nexport const x = 1;\n", jsx: false },
    { label: "conflict marker in import", source: "import\n<<<<<<< HEAD\n\"./foo\";\n", jsx: false },
    { label: "conflict marker in const", source: "const\n<<<<<<< HEAD\nx = 1;\n", jsx: false },
    { label: "conflict marker equals", source: "import\n=======\n\"./foo\";\n", jsx: false },
    { label: "conflict marker closing", source: "import\n>>>>>>> branch\n\"./foo\";\n", jsx: false },
    { label: "conflict marker diff3", source: "import\n||||||| base\n\"./foo\";\n", jsx: false },
    { label: "conflict marker in JSX text", source: "export const el = <div>\n<<<<<<< HEAD\n</div>;\n", jsx: true },
    { label: "regex after conflict marker", source: "const r =\n<<<<<<< HEAD\n/abc/u;\n", jsx: false },
    { label: "replacement character in import", source: "import \uFFFDfoo from \"./foo\";\n", jsx: false },
    { label: "replacement character in dynamic import", source: "import(\uFFFDfoo);\n", jsx: false },
  ];
  for (const testCase of cases) {
    const once = scanTypeScriptFileOnce(testCase.source, testCase.jsx);
    const directCode = scanTypeScriptSyntaxTokens(testCase.source, testCase.jsx);
    const directWithTrivia = scanTypeScriptSyntaxTokensWithTrivia(testCase.source, testCase.jsx);
    assert.deepEqual(once.codeTokens, directCode, `codeTokens mismatch for ${testCase.label}`);
    assert.deepEqual(once.withTrivia, directWithTrivia, `withTrivia mismatch for ${testCase.label}`);
    const file = testCase.jsx ? "/repo/index.tsx" : "/repo/index.ts";
    const rel = testCase.jsx ? "index.tsx" : "index.ts";
    assert.deepEqual(
      extractDependencies(file, rel, testCase.source, [], once.codeTokens),
      extractDependencies(file, rel, testCase.source),
      `extractDependencies mismatch for ${testCase.label}`,
    );
  }
  const replacementImport = extractDependencies(
    "/repo/replacement.ts",
    "replacement.ts",
    "import \uFFFDfoo from \"./foo\";\n",
    [],
    scanTypeScriptFileOnce("import \uFFFDfoo from \"./foo\";\n", false).codeTokens,
  );
  assert.ok(
    replacementImport.parseErrors.length > 0,
    "replacement character in import must preserve syntax parse diagnostics",
  );
  const conflictImport = extractDependencies(
    "/repo/conflict.ts",
    "conflict.ts",
    "import\n<<<<<<< HEAD\n\"./foo\";\n",
    [],
    scanTypeScriptFileOnce("import\n<<<<<<< HEAD\n\"./foo\";\n", false).codeTokens,
  );
  assert.deepEqual(conflictImport.dependencies.map((dep) => dep.specifier), ["./foo"]);
  assert.deepEqual(conflictImport.parseErrors, []);
});

test("every module that the Cloudflare runtime supplies is an exact external", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-cloudflare-modules-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files = ["package.json", "index.ts"].map((relative) => path.join(root, relative));
  await writeFile(files[0]!, JSON.stringify({ name: "worker", version: "1.0.0" }));
  await writeFile(files[1]!, "export {};\n");
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const modules = ["durable-objects", "email", "node", "pipelines", "sockets", "test", "workers", "workflows"]
    .map((name) => `cloudflare:${name}`);
  const resolved = await Promise.all(modules.map(async (specifier) => {
    const { status, precision, targets } = await resolver.resolve(rawDependency(specifier), files[1]!, workspace.packages[0]!);
    return { status, precision, targets };
  }));
  assert.deepEqual(resolved, modules.map((locator) => ({
    status: "external",
    precision: "exact",
    targets: [{ kind: "external_package", name: locator, version: "builtin", locator }],
  })));
});

test("a module that Astro, Bun or a plugin supplies is not a package of npm", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-virtual-modules-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files = ["package.json", "index.ts"].map((relative) => path.join(root, relative));
  await writeFile(files[0]!, JSON.stringify({ name: "site", version: "1.0.0" }));
  await writeFile(files[1]!, "export {};\n");
  const workspace = await discoverWorkspace(root, files);
  const resolver = await ModuleResolver.create(workspace, files);
  const outcomeOf = async (specifier: string): Promise<unknown> => {
    const { status, precision, reason, targets, unlocated } = await resolver.resolve(rawDependency(specifier), files[1]!, workspace.packages[0]!);
    return [status, precision, reason, targets, unlocated?.complete];
  };
  for (const locator of ["astro:content", "astro:db", "astro:env/server", "bun:sqlite"]) {
    assert.deepEqual(await outcomeOf(locator), ["external", "exact", null, [{ kind: "external_package", name: locator, version: "builtin", locator }], undefined]);
  }
  for (const specifier of ["virtual:pwa-register", "astro:missing", "bun:missing", "cloudflare:worker", "virtual:config?base=https://example.com/"]) {
    assert.deepEqual(await outcomeOf(specifier), ["unresolved", "heuristic", "virtual_module_unresolved", [], false], specifier);
  }
  for (const address of ["npm:chalk", "https://example.com/x.js", "git+ssh://example.com/x", "blob:https://example.com/id", "Data:text/javascript,1", "gi://Gtk"]) {
    assert.equal(((await outcomeOf(address)) as unknown[])[0], "external", address);
  }
});

test("only the exact cloudflare:workers specifier resolves to the runtime, keeping path-alias declarations", async (context) => {
  const runtime = ["external_package:cloudflare:workers@builtin"];
  const workers = (targets: string[]) => ({ "cloudflare:workers": targets });
  const cases: Array<{ paths?: Record<string, string[]>; file?: string; value: string[]; typeOnly: string[] }> = [
    { value: runtime, typeOnly: runtime },
    // Declarations type the module; the runtime still supplies the value.
    { paths: workers(["./types/workers.d.ts"]), file: "types/workers.d.ts", value: runtime, typeOnly: ["types/workers.d.ts"] },
    // An implementation file keeps the ordinary alias resolution.
    { paths: workers(["./test/shim.ts"]), file: "test/shim.ts", value: ["test/shim.ts"], typeOnly: ["test/shim.ts"] },
    // A catch-all pattern that finds no file falls back to the runtime.
    { paths: { "*": ["./src/*"] }, file: "types/other.d.ts", value: runtime, typeOnly: runtime },
  ];
  const lookalikes: Array<readonly [string, string[]]> = [];
  for (const [index, testCase] of cases.entries()) {
    const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-runtime-module-"));
    context.after(async () => rm(root, { recursive: true, force: true }));
    const relatives = ["package.json", "index.ts", ...(testCase.paths === undefined ? [] : ["tsconfig.json", testCase.file!])];
    const files = relatives.map((relative) => path.join(root, relative));
    await mkdir(path.join(root, "types"), { recursive: true });
    await mkdir(path.join(root, "test"), { recursive: true });
    await writeFile(files[0]!, JSON.stringify({ name: "worker", version: "1.0.0" }));
    await writeFile(files[1]!, "export {};\n");
    if (testCase.paths !== undefined) {
      await writeFile(files[2]!, JSON.stringify({ compilerOptions: { paths: testCase.paths } }));
      await writeFile(files[3]!, "export declare abstract class WorkerEntrypoint {}\n");
    }
    const workspace = await discoverWorkspace(root, files);
    const resolver = await ModuleResolver.create(workspace, files);
    const owner = workspace.packages.find((record) => record.name === "worker")!;
    const targets = async (specifier: string, typeOnly: boolean): Promise<string[]> => {
      const resolution = await resolver.resolve(rawDependency(specifier, { typeOnly, useTypesCondition: typeOnly }), files[1]!, owner);
      assert.equal(resolution.precision, specifier === "cloudflare:workers" ? "exact" : "heuristic", `${index} ${specifier}`);
      return resolution.targets.map((target) => target.kind === "file"
        ? path.relative(root, target.absolutePath).replaceAll("\\", "/")
        : target.kind === "external_package" ? `external_package:${target.locator}@${target.version}` : target.kind);
    };
    assert.deepEqual(await targets("cloudflare:workers", false), testCase.value, `case ${index} value import`);
    assert.deepEqual(await targets("cloudflare:workers", true), testCase.typeOnly, `case ${index} type-only import`);
    lookalikes.push(...await Promise.all(["cloudflare:worker", "workerd:workers", "cloudflare:workers/internal"]
      .map(async (lookalike) => [`${index} ${lookalike}`, await targets(lookalike, false)] as const)));
  }
  assert.equal(lookalikes.length, 3 * cases.length);
  for (const [name, targets] of lookalikes) assert.notDeepEqual(targets, runtime, name);
});
