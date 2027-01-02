import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { isConfigOf, isMetadataConfig, loadedConfigs } from "../src/config-files";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";
import type { ScanModel } from "../src/types";

type Files = Readonly<Record<string, string>>;

const manifest = (dependencies: Files): string => JSON.stringify({ name: "app", private: true, dependencies });
const router: Files = { "package.json": manifest({ "@tanstack/react-router": "1.172.1" }) };
const start: Files = { "package.json": manifest({ "@tanstack/react-router": "1.172.1", "@tanstack/react-start": "1.170.3" }) };
const routes = (directory: string, id = "/about"): Files => ({
  [`${directory}/__root.tsx`]: 'import { createRootRoute } from "@tanstack/react-router"; export const Route = createRootRoute();',
  [`${directory}/page.tsx`]: `import { createFileRoute } from "@tanstack/react-router"; export const Route = createFileRoute("${id}")({});`,
});
const routerPlugin = (options = ""): string => (
  `import { tanstackRouter } from "@tanstack/router-plugin/vite"; export default { plugins: [tanstackRouter(${options})] };`
);
const startPlugin = (options: string): string => (
  `import { tanstackStart } from "@tanstack/react-start/plugin/vite"; export default { plugins: [tanstackStart(${options})] };`
);

async function scanFiles(context: TestContext, files: Files): Promise<ScanModel> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-tanstack-config-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, source] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return scan(root, await walkFiles(root));
}

/** The files that the scan reads as routes. */
function routeFiles(model: ScanModel): string[] {
  const files = model.nodes.filter(({ kind }) => kind === "route").map(({ properties }) => String(properties.source_path));
  return [...new Set(files)].sort();
}

const configDiagnostics = (model: ScanModel): string[] => model.diagnostics
  .filter(({ code, message }) => (code === "web.static_config_unresolved" || code === "web.config_read_failed" || code === "web.tanstack_routes_outside_directory" || message.startsWith("Applied")))
  .map(({ path: file, message }) => `${file}: ${message}`).sort();

const inDirectory = (directory: string): string[] => [`${directory}/__root.tsx`, `${directory}/page.tsx`];

test("only the config that Vite or Next.js loads counts", () => {
  assert.deepEqual(loadedConfigs(["a/next.config.mts", "a/next.config.ts", "a/vite.config.ts"]), ["a/next.config.ts", "a/vite.config.ts"]);
  const files = ["a/astro.config.js", "a/astro.config.mjs", "a/vite.config.mts", "a/vite.config.ts"];
  assert.deepEqual(loadedConfigs(files), ["a/astro.config.js", "a/astro.config.mjs", "a/vite.config.ts"]);
  assert.deepEqual(loadedConfigs(["a/vite.config.ts", "a/vite.config.js"]), ["a/vite.config.js"]);
  assert.deepEqual(loadedConfigs(["a/vite.config.tsx", "a/vite.config.jsx", "a/vite.config.ts"]), ["a/vite.config.ts"]);
});

test("knows the config modules of each tool with every extension", () => {
  for (const extension of ["js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts"]) assert.ok(isConfigOf(`a/vite.config.${extension}`, ["vite"]), extension);
  for (const file of ["vite.config.json", "vite.config.d.ts", "my.vite.config.ts", "vite.ts"]) assert.ok(!isConfigOf(file, ["vite"]), file);
  assert.deepEqual(["tsr.config.json", "vite.config.mts", "rsbuild.config.ts"].map(isMetadataConfig), [true, true, false]);
});

test("reads the routes directory from every config that can state it", async (context) => {
  const pages = '{ routesDirectory: "./src/pages" }';
  for (const [name, files] of Object.entries<Files>({
    mts: { "vite.config.mts": routerPlugin(pages) },
    cts: { "vite.config.cts": routerPlugin(pages) },
    rsbuild: { "rsbuild.config.ts": routerPlugin(pages) },
    "a quoted name": { "vite.config.ts": routerPlugin('{ "routesDirectory": "./src/pages" }') },
    json: { "tsr.config.json": '{"routesDirectory":"./src/pages"}' },
    "json below a plugin without options": { "tsr.config.json": '{"routesDirectory":"./src/pages"}', "vite.config.ts": routerPlugin() },
    "json that the plugin replaces": { "tsr.config.json": '{"routesDirectory":"./src/other"}', "vite.config.ts": routerPlugin(pages) },
    "json that the plugin of another bundler replaces": { "tsr.config.json": '{"routesDirectory":"./src/other"}', "rsbuild.config.ts": routerPlugin(pages) },
  })) assert.deepEqual(routeFiles(await scanFiles(context, { ...router, ...routes("src/pages"), ...files })), inDirectory("src/pages"), name);
});

test("the paths of Start are relative to its source directory", async (context) => {
  const named: Files = { "{ tsr }": 'const tsr = { routesDirectory: "web/pages" };', options: 'const options = { tsr: { routesDirectory: "web/pages" } };',
    shorthand: 'const tsr = { routesDirectory: "web/pages" }; const shorthand = { tsr };', reference: 'const places = { routesDirectory: "web/pages" }; const reference = { tsr: places };' };
  for (const [options, directory] of [
    ['{ srcDirectory: "web" }', "web/routes"],
    ['{ router: { routesDirectory: "pages" } }', "src/pages"],
    ['{ srcDirectory: "./web", router: { routesDirectory: "./pages" } }', "web/pages"],
    ["", "src/routes"],
    ['{ pages: [...pages], router: { routesDirectory: "pages" } }', "src/pages"],
    // The first releases of the plugin.
    ['{ tsr: { routesDirectory: "web/pages" } }', "web/pages"],
    ['{ tsr: { srcDirectory: "web" } }', "web/routes"],
    ['{ "tsr": { routesDirectory: "web/pages" } }', "web/pages"],
    ['{ tsr: { srcDirectory: "web", routesDirectory: "app/pages" } }', "app/pages"],
    ["{ tsr }", "web/pages"],
    ["options", "web/pages"],
    ["shorthand", "web/pages"],
    ['{ ...{ routesDirectory: "other" }, router: { routesDirectory: "pages" } }', "src/pages"],
    ['{ routesDirectory: "pages" }', "src/routes"],
    ["reference", "web/pages"],
  ] as const) {
    const model = await scanFiles(context, { ...start, ...routes(directory), "vite.config.ts": `const alias = { tsr: "./tsr" }; ${named[options] ?? ""} ${startPlugin(options)}`, "tsr.config.json": '{"routesDirectory":"ignored"}' });
    assert.deepEqual(routeFiles(model), inDirectory(directory), options);
  }
});

test("knows the plugin of Start by an import alias", async (context) => {
  const config = 'import { tanstackStart as start } from "@tanstack/react-start/plugin/vite"; export default { plugins: [start({ srcDirectory: "web" })] };';
  assert.deepEqual(routeFiles(await scanFiles(context, { ...start, ...routes("web/routes"), "vite.config.ts": config })), inDirectory("web/routes"));
});

test("compares the routes with the tree that the config of Start names", async (context) => {
  const tree = 'export interface FileRoutesByPath { "/gone": { id: "/gone"; path: "/gone"; fullPath: "/gone" } }\nconst a = { fullPath: "/gone" };';
  const model = await scanFiles(context, {
    ...start, ...routes("web/routes"), "web/tree.ts": tree,
    "vite.config.ts": startPlugin('{ srcDirectory: "web", router: { generatedRouteTree: "tree.ts" } }'),
  });
  assert.equal(model.diagnostics.filter(({ code }) => code === "web.tanstack_route_tree_drift").length, 1);
});

test("finds the JavaScript tree that disableTypes writes", async (context) => {
  const model = await scanFiles(context, {
    ...router, ...routes("src/routes"), "src/tree.js": 'const a = { fullPath: "/gone" };',
    "tsr.config.json": '{"disableTypes":true,"generatedRouteTree":"./src/tree.ts"}',
  });
  assert.equal(model.diagnostics.filter(({ code }) => code === "web.tanstack_route_tree_drift").length, 1);
});

test("a setting that only running the config can tell is reported with the route that it hides", async (context) => {
  const hidden = "src/pages/page.tsx: TanStack file routes were found outside the routes directory of the package (src/routes, app/routes), so they are no routes of it";
  for (const [files, message] of [
    [{ ...router, "vite.config.ts": routerPlugin("{ routesDirectory: directory() }") }, "vite.config.ts: TanStack routesDirectory is not a static string literal"],
    [{ ...router, "tsr.config.json": '{"routesDirectory":1}' }, "tsr.config.json: TanStack routesDirectory is not a static string literal"],
    [{ ...router, "tsr.config.json": "{ broken" }, "tsr.config.json: tsr.config.json is no readable JSON object; the default routes directory was assumed"],
    [{ ...router, "tsr.config.json": '{"routesDirectory":"./src/routes"}', "vite.config.ts": routerPlugin("{ routesDirectory }") }, "vite.config.ts: TanStack routesDirectory is not a static string literal"],
    [{ ...start, "vite.config.ts": startPlugin('{ srcDirectory: "../outside" }') }, "vite.config.ts: srcDirectory escapes the repository and was ignored"],
    [{ ...start, "vite.config.ts": startPlugin('{ router: { routesDirectory: "/outside" } }') }, "vite.config.ts: routesDirectory escapes the repository and was ignored"],
    [{ ...start, "vite.config.ts": startPlugin('{ srcDirectory: directory(), router: { routesDirectory: "pages" } }') }, "vite.config.ts: TanStack srcDirectory is not a static string literal"],
    [{ ...start, "vite.config.ts": startPlugin("{ srcDirectory: directory() }") }, "vite.config.ts: TanStack srcDirectory is not a static string literal"],
  ] as const) {
    const model = await scanFiles(context, { ...files, ...routes("src/pages") });
    assert.deepEqual(routeFiles(model), []);
    assert.deepEqual(configDiagnostics(model), [hidden, message].sort());
  }
  assert.deepEqual(configDiagnostics(await scanFiles(context, { ...router, ...routes("src/pages"), "src/routes/helper.ts": "export {};" })), [hidden]);
});

test("only a file route among the routes hides those outside of them", async (context) => {
  const outside = { ...router, "src/pages/about.tsx": routes("src/pages")["src/pages/page.tsx"]! };
  const isReported = async (files: Files): Promise<boolean> => (
    (await scanFiles(context, { ...outside, ...files })).diagnostics.some(({ code }) => code === "web.tanstack_routes_outside_directory")
  );
  assert.equal(await isReported({ "src/routes/helper.ts": 'import { createRoute } from "@tanstack/react-router"; export const Route = createRoute({ getParentRoute: () => root, path: "/a" });' }), true);
  assert.equal(await isReported({ "src/routes/posts.component.tsx": "export const component = () => null;", "src/routes/draft.tsx": "" }), true);
  assert.equal(await isReported({ "src/routes/__root.tsx": "export {};" }), false);
});

test("a condition around the options leaves the places to tsr.config.json", async (context) => {
  for (const options of ['preview ? { routesDirectory: "./preview" } : {}', 'merge({ routesDirectory: "./preview" })']) {
    const model = await scanFiles(context, { ...router, ...routes("src/pages"), "tsr.config.json": '{"routesDirectory":"./src/pages"}', "vite.config.ts": routerPlugin(options) });
    assert.deepEqual(routeFiles(model), inDirectory("src/pages"), options);
    assert.ok(configDiagnostics(model).includes("vite.config.ts: Some options of the TanStack plugin could not be read from this file"), options);
  }
});

test("the router of another config does not replace the places of Start", async (context) => {
  const files = { ...start, ...routes("web/routes"), "rsbuild.config.ts": routerPlugin('{ routesDirectory: "./src/pages" }'), "vite.config.ts": startPlugin('{ srcDirectory: "web" }') };
  assert.deepEqual(routeFiles(await scanFiles(context, files)), inDirectory("web/routes"));
});

test("options from another module are reported, and tsr.config.json counts", async (context) => {
  const config = 'import { tanstackRouter } from "@tanstack/router-plugin/vite"; import { options } from "./options"; export default { plugins: [tanstackRouter(options), docs({ routesDirectory: "./docs" })] };';
  const model = await scanFiles(context, { ...router, ...routes("src/pages"), "tsr.config.json": '{"routesDirectory":"./src/pages"}', "vite.config.ts": config });
  assert.deepEqual(routeFiles(model), inDirectory("src/pages"));
  assert.ok(configDiagnostics(model).includes("vite.config.ts: Some options of the TanStack plugin could not be read from this file"));
});

test("an unrelated object does not replace what tsr.config.json states", async (context) => {
  for (const config of ['export default { plugins: [docs({ routesDirectory: "./docs" })] };', 'export default { plugins: [docs({ routesDirectory })] };']) {
    const model = await scanFiles(context, { ...router, ...routes("src/pages"), "tsr.config.json": '{"routesDirectory":"./src/pages"}', "vite.config.ts": config });
    assert.deepEqual(routeFiles(model), inDirectory("src/pages"), config);
  }
});

test("no warning names a file that is no route on purpose, or that a virtual tree places", async (context) => {
  const page = routes("src/pages")["src/pages/page.tsx"]!;
  const tree = 'import { rootRoute, route } from "@tanstack/virtual-file-routes"; export const routes = rootRoute("../pages/root.tsx", [route("/about", "../pages/page.tsx")]);';
  for (const files of [
    { "src/routes/-drafts/page.tsx": page },
    { "src/pages/page.tsx": page, "routes.ts": tree, "tsr.config.json": '{"virtualRouteConfig":"./routes.ts"}' },
  ]) assert.deepEqual(configDiagnostics(await scanFiles(context, { ...router, ...files } as Files)), []);
  // The virtual tree of a Start package is not read, so its files are missing.
  const model = await scanFiles(context, { ...start, "src/pages/page.tsx": page, "routes.ts": tree, "vite.config.ts": startPlugin('{ router: { virtualRouteConfig: "./routes.ts" } }') });
  assert.equal(configDiagnostics(model).filter((message) => message.startsWith("src/pages/page.tsx: ")).length, 1);
});

test("tsr.config.json matters only to a package with TanStack", async (context) => {
  const model = await scanFiles(context, { "package.json": manifest({}), ...routes("src/pages"), "tsr.config.json": '{"routesDirectory":"src/pages"}' });
  assert.deepEqual(routeFiles(model), []);
  assert.deepEqual(configDiagnostics(model), []);
});

test("tsr.config.json can name the file of a virtual tree, unless the plugin does", async (context) => {
  const tree = (id: string): string => `import { rootRoute, route } from "@tanstack/virtual-file-routes"; export const routes = rootRoute("__root.tsx", [route("${id}", "page.tsx")]);`;
  const files: Files = { ...router, ...routes("src/routes"), "json.ts": tree("/json"), "plugin.ts": tree("/plugin"), "tsr.config.json": '{"virtualRouteConfig":"./json.ts"}' };
  const virtualUrls = (model: ScanModel): unknown[] => model.nodes.filter(({ properties }) => properties.virtual_config === true).map(({ properties }) => properties.route_pattern).sort();
  assert.deepEqual(virtualUrls(await scanFiles(context, files)), ["/", "/json"]);
  assert.deepEqual(virtualUrls(await scanFiles(context, { ...files, "vite.config.mts": routerPlugin('{ virtualRouteConfig: "./plugin.ts" }') })), ["/", "/plugin"]);
  for (const config of [`const unused = { virtualRouteConfig: "./plugin.ts" }; ${routerPlugin()}`, `${routerPlugin()} tanstackRouter({ virtualRouteConfig: "./plugin.ts" });`]) {
    assert.deepEqual(virtualUrls(await scanFiles(context, { ...files, "vite.config.ts": config })), ["/", "/json"], config);
  }
  const wrapped = 'import { routerPlugins } from "./plugins"; export default { plugins: [routerPlugins({ virtualRouteConfig: "./plugin.ts" })] };';
  assert.deepEqual(virtualUrls(await scanFiles(context, { ...files, "vite.config.ts": wrapped })), ["/", "/plugin"]);
  const named = `const options = { virtualRouteConfig: "./plugin.ts" }; ${routerPlugin("options")}`;
  assert.deepEqual(virtualUrls(await scanFiles(context, { ...files, "vite.config.ts": named })), ["/", "/plugin"]);
  // Without a tree in the file, an object that nothing uses still adds none.
  const { "tsr.config.json": _, ...withoutJson } = files;
  for (const type of ["", ": Options", ": Partial<base.Options> & Other[]", ": Options [] | Options", `: Config /* c */ ["router"]`, ": Parameters<typeof tanstackRouter>[0]", `: Config["router"]["options"]`, ": typeof defaults", `: import("./types").Options`, ": readonly [Options]", ": Record<string, string>", ": { virtualRouteConfig: string; target?: string }"]) {
    assert.deepEqual(virtualUrls(await scanFiles(context, { ...withoutJson, "vite.config.ts": `const unused${type} = { virtualRouteConfig: "./plugin.ts" }; ${routerPlugin()}` })), [], type);
  }
  for (const config of [
    `export const options = { virtualRouteConfig: "./plugin.ts" }; ${routerPlugin()}`,
    `export const options: Record<string, string> = { virtualRouteConfig: "./plugin.ts" }; ${routerPlugin()}`,
    `const options: Record<string, string> = { virtualRouteConfig: "./plugin.ts" }; ${routerPlugin("options")}`,
    ...["let options\nlet cache: Cache\noptions", "let options\nlet cache: Cache<string>\noptions", "let options\nlet cache: Cache\n(options as Options)", "let cache: Cache\n[a.options]", "let cache: Cache /*\n*/ [a.options]", `let cache: Cache\n["a"].options`, "let cache: Cache\nimport.meta.options", "let cache: Cache\n{ setup() }[a.options]", "let options;\nlet locked: typeof flags.readonly\noptions", "let readonly;\nlet cache: Cache\nreadonly", "let options; function f() { let unused: string }; options", "const options: { const?: string }", "export const options: { let?: boolean }", "let unused: Foo<<T>(x: T) => T>, options"]
      .map((declaration) => `${declaration} = { virtualRouteConfig: "./plugin.ts" };\n${routerPlugin("options")}`),
    `let cache: Cache\nexport function routes(options = { virtualRouteConfig: "./plugin.ts" }) { return tanstackRouter(options) }`,
    `let unused: string; let options; options = { virtualRouteConfig: "./plugin.ts" }; ${routerPlugin("options")}`,
    `let unused: string, options = { virtualRouteConfig: "./plugin.ts" }; ${routerPlugin("options")}`,
    `let unused: string, options: object = { virtualRouteConfig: "./plugin.ts" }; ${routerPlugin("options")}`,
    'const withRouter = (options) => tanstackRouter({ ...options }); export default { plugins: [withRouter({ virtualRouteConfig: "./plugin.ts" })] };',
    'const done = (async () => { await build({ plugins: [tanstackRouter({ virtualRouteConfig: "./plugin.ts" })] }); })();',
    'const built = { result: build(tanstackRouter({ virtualRouteConfig: "./plugin.ts" })) };',
    'const helper = { test(id) { if (id) /\\{/.test(id); } }; export default { plugins: [tanstackRouter({ virtualRouteConfig: "./plugin.ts" })] };',
    'const helper = { test(id) { if (id) /\\{/.test(id); } };\nconst options = { virtualRouteConfig: "./plugin.ts" }; export default { plugins: [tanstackRouter(options)] };',
    'const options = { virtualRouteConfig: "./plugin.ts" }; const quote = (id) => { if (id) /`/.test(id); }; export default { plugins: [tanstackRouter(options)] };',
    'const { router } = { router: { virtualRouteConfig: "./plugin.ts" } }; tanstackRouter(router);',
    'let options = {}; options = { virtualRouteConfig: "./plugin.ts" }; tanstackRouter(options);',
  ]) assert.deepEqual(virtualUrls(await scanFiles(context, { ...withoutJson, "vite.config.ts": config })), ["/", "/plugin"], config);
  assert.deepEqual(virtualUrls(await scanFiles(context, { ...withoutJson, "vite.config.ts": `const base = { virtualRouteConfig: "./plugin.ts" }; const options = () => ({ ...base }); ${routerPlugin("options")}` })), ["/", "/plugin"]);
  // The plugin takes the result of a function as all of its settings.
  assert.deepEqual(virtualUrls(await scanFiles(context, { ...files, "vite.config.ts": routerPlugin('() => ({ target: "react" })') })), []);
  assert.deepEqual(virtualUrls(await scanFiles(context, { ...files, "rsbuild.config.ts": routerPlugin('() => ({ target: "react" })'), "vite.config.ts": routerPlugin() })), ["/", "/json"]);
  const inline = await scanFiles(context, { ...files, "tsr.config.json": '{"virtualRouteConfig":{"type":"root","file":"__root.tsx"}}' });
  assert.deepEqual(configDiagnostics(inline), ["tsr.config.json: TanStack virtualRouteConfig does not name a file of this package"]);
});
