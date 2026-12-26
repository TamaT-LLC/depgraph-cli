import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { walkFiles } from "../src/fs";
import { tanStackRouteUrl } from "../src/routes";
import { scan } from "../src/scanner";
import type { ScanModel } from "../src/types";

type Files = Readonly<Record<string, string>>;

const manifest = (dependencies: Files): string => JSON.stringify({ name: "app", private: true, dependencies });
const router: Files = {
  "package.json": manifest({ "@tanstack/react-router": "1.172.1" }),
  "src/routes/__root.tsx": 'import { createRootRoute } from "@tanstack/react-router"; export const Route = createRootRoute();',
};
const fileRoute = (id: string, body = ""): string => (
  `import { createFileRoute, useNavigate } from "@tanstack/react-router"; export const Route = createFileRoute("${id}")({});${body}`
);
const generatedTree = (urls: readonly string[]): string => (
  `declare module "@tanstack/react-router" { interface FileRoutesByPath { ${urls.map((url) => `"${url}": { id: "${url}"; fullPath: "${url}" }`).join("; ")} } }`
);

async function scanFiles(context: TestContext, files: Files): Promise<ScanModel> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-tanstack-route-files-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, source] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return scan(root, await walkFiles(root));
}

/** `file -> URL` of the files that the scan reads as routes, without the root. */
function routeUrls(model: ScanModel): string[] {
  const files = new Map(model.nodes.map((node) => [node.id, String(node.properties.path)]));
  const routes = new Map(model.nodes.filter(({ kind }) => kind === "route").map((node) => [node.id, String(node.properties.pattern ?? node.properties.route_pattern)]));
  const entries = model.edges.filter(({ kind, generated }) => kind === "route_entry" && !generated);
  return [...new Set(entries.map(({ source, target }) => `${files.get(source)} -> ${routes.get(target)}`))]
    .filter((entry) => !entry.startsWith("src/routes/__root.tsx")).sort();
}

const drifts = (model: ScanModel): string[] => model.diagnostics.filter(({ code }) => code === "web.tanstack_route_tree_drift").map(({ message }) => message);

test("only the files that the generator puts in its tree are routes", async (context) => {
  const files = {
    ...router,
    "tsr.config.json": '{"routeFileIgnorePattern":"\\\\.test\\\\."}',
    "src/routes/posts/index.tsx": fileRoute("/posts/"),
    "src/routes/posts/helpers.ts": "export const formatDate = (date: Date) => date.toISOString();",
    "src/routes/posts/index.test.tsx": fileRoute("/posts/test"),
    "src/routes/[_]under.tsx": fileRoute("/_under"),
  };
  // The tree that `tsr generate` of @tanstack/router-generator 1.169.3 writes for these files.
  const model = await scanFiles(context, { ...files, "src/routeTree.gen.ts": generatedTree(["/_under", "/posts/"]) });
  assert.deepEqual(routeUrls(model), ["src/routes/[_]under.tsx -> /_under", "src/routes/posts/index.tsx -> /posts/"]);
  assert.deepEqual(drifts(model), []);
  const stale = await scanFiles(context, { ...files, "src/routeTree.gen.ts": generatedTree(["/posts/", "/old"]) });
  assert.deepEqual(drifts(stale), ["Generated route tree drift in app; missing=[/_under], generated-only=[/old]"]);
});

test("the settings for file names decide which files are read", async (context) => {
  const names = ["-draft", "_ignored-a", "~page", "page"];
  const files = Object.fromEntries(names.map((name) => [`src/routes/${name}.tsx`, fileRoute(`/${name.replace("~", "")}`)]));
  const plugin = (options: string): Files => ({ "vite.config.ts": `export default { plugins: [tanstackRouter(${options})] };` });
  const cases: Array<[string, Files, string[]]> = [
    ["defaults", {}, ["_ignored-a", "page", "~page"]],
    ["another prefix", { "tsr.config.json": '{"routeFileIgnorePrefix":"_ignored"}' }, ["-draft", "page", "~page"]],
    ["no prefix", plugin('{ routeFileIgnorePrefix: "" }'), ["-draft", "_ignored-a", "page", "~page"]],
    ["pattern", plugin('{ routeFileIgnorePattern: "^(_|~)" }'), ["page"]],
    ["only a prefix", plugin('{ routeFilePrefix: "~" }'), ["~page"]],
    ["the plugin wins", { "tsr.config.json": '{"routeFilePrefix":"_"}', ...plugin('{ routeFilePrefix: "~" }') }, ["~page"]],
    ["Start reads the other settings", {
      "package.json": manifest({ "@tanstack/react-router": "1.172.1", "@tanstack/react-start": "1.170.3" }),
      "tsr.config.json": '{"routeFilePrefix":"~","routesDirectory":"./other"}', "vite.config.ts": "export default { plugins: [tanstackStart()] };",
    }, ["~page"]],
  ];
  for (const [name, config, expected] of cases) {
    const read = routeUrls(await scanFiles(context, { ...router, ...files, ...config })).map((entry) => path.posix.parse(entry.split(" -> ")[0]!).name);
    assert.deepEqual(read, expected, name);
  }
});

test("a pattern that is no regular expression is reported and ignores nothing", async (context) => {
  const model = await scanFiles(context, { ...router, "src/routes/page.tsx": fileRoute("/page"), "tsr.config.json": '{"routeFileIgnorePattern":"("}' });
  assert.deepEqual(routeUrls(model), ["src/routes/page.tsx -> /page"]);
  assert.deepEqual(model.diagnostics.filter(({ code }) => code === "web.static_config_unresolved").map(({ message, path: file }) => [file, message]), [
    ["tsr.config.json", "TanStack routeFileIgnorePattern is no regular expression"],
  ]);
});

test("an empty file is a route by its path, but not for certain", async (context) => {
  const model = await scanFiles(context, { ...router, "src/routes/posts.$id.tsx": "", "src/routes/page.tsx": fileRoute("/page") });
  assert.deepEqual(routeUrls(model), ["src/routes/page.tsx -> /page", "src/routes/posts.$id.tsx -> /posts/$id"]);
  const precisions = (file: string): string[] => {
    const source = model.nodes.find(({ kind, properties }) => kind === "file" && properties.path === file)!.id;
    return model.edges.filter((edge) => edge.kind === "route_entry" && edge.source === source).map(({ precision }) => precision).sort();
  };
  assert.deepEqual(precisions("src/routes/posts.$id.tsx"), ["heuristic"]);
  // The semantic layer keeps the other routes.
  assert.deepEqual(precisions("src/routes/page.tsx"), ["exact", "exact"]);
  assert.deepEqual(model.diagnostics.filter(({ code }) => code.endsWith("_discarded")), []);
});

test("a relative navigation from an escaped route starts at its URL", async (context) => {
  const model = await scanFiles(context, {
    ...router,
    "src/routes/[_]under.tsx": fileRoute("/_under", ' export function Go() { const navigate = useNavigate({ from: "/_under" }); return navigate({ to: "./child" }); }'),
    "src/routes/[_]under/child.tsx": fileRoute("/_under/child"),
  });
  const targets = model.edges.filter(({ kind }) => kind === "navigates_to").map(({ target }) => model.nodes.find(({ id }) => id === target)?.properties.route_pattern);
  assert.deepEqual(targets, ["/_under/child"]);
});

test("brackets keep an underscore in the URL", () => {
  for (const [routeId, escaped, url] of [
    ["/_under", "/[_]under", "/_under"], ["/_under", "/[_under]", "/_under"], ["/_under", "/_under", "/"],
    ["/blog_", "/blog[_]", "/blog_"], ["/blog_", "/[blog_]", "/blog_"], ["/blog_/new", "/blog_/new", "/blog/new"],
    ["/_auth/_x/", "/_auth/[_]x/", "/_x/"], ["/_a.b", "/_a[.]b", "/"],
  ] as const) assert.equal(tanStackRouteUrl(routeId, escaped), url, escaped);
});
