import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { parseAnalysisUnitRequest } from "../src/analysis-unit";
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

async function writeFiles(context: TestContext, files: Files): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-tanstack-route-files-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, source] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return root;
}

async function scanFiles(context: TestContext, files: Files): Promise<ScanModel> {
  const root = await writeFiles(context, files);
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

test("a pattern that is no regular expression or could take too long is reported and ignores nothing", async (context) => {
  for (const pattern of ["(", `^${"a?".repeat(40)}b`]) {
    const model = await scanFiles(context, { ...router, "src/routes/page.tsx": fileRoute("/page"), [`src/routes/-${"a".repeat(40)}.tsx`]: "", [`src/routes/${"a".repeat(40)}/-page.tsx`]: "", "tsr.config.json": JSON.stringify({ routeFileIgnorePattern: pattern }) });
    assert.deepEqual(routeUrls(model), ["src/routes/page.tsx -> /page"], pattern);
    assert.deepEqual(model.diagnostics.filter(({ code }) => code === "web.static_config_unresolved").map(({ message, path: file }) => [file, message]), [
      ["tsr.config.json", "TanStack routeFileIgnorePattern is no regular expression, or takes too long"],
    ], pattern);
  }
});

test("the prefix of route files does not hide what a name means", async (context) => {
  const parentsWith = async (prefix: string): Promise<string[]> => {
    const file = (name: string): string => `src/routes/${name.split("/").map((part) => prefix + part).join("/")}.tsx`;
    const model = await scanFiles(context, {
      "package.json": router["package.json"]!, "tsr.config.json": JSON.stringify({ routeFilePrefix: prefix }),
      [file("__root")]: "export const Route = wrap(createRootRoute());",
      [file("posts/component")]: "export const component = () => null;",
      [file("posts/lazy")]: 'import { createLazyFileRoute } from "@tanstack/react-router"; export const Route = createLazyFileRoute("/posts")({});',
      [file("posts/route")]: fileRoute("/posts"),
      [file("posts/$id")]: fileRoute("/posts/$id"),
    });
    const nodes = new Map(model.nodes.map((node) => [node.id, String(node.properties.source_path).replaceAll(prefix, "")]));
    return model.edges.filter(({ kind }) => kind === "parent_route").map(({ source, target, phase }) => `${phase}: ${nodes.get(source)} -> ${nodes.get(target)}`).sort();
  };
  const parents = await parentsWith("~");
  assert.ok(parents.includes("semantic: src/routes/posts/$id.tsx -> src/routes/posts/route.tsx"));
  assert.deepEqual(parents, await parentsWith(""));
});

test("a root file that the names leave out is no route in code", async (context) => {
  const files = {
    "package.json": router["package.json"]!, "tsr.config.json": '{"routeFilePrefix":"~"}',
    "src/routes/~__root.tsx": router["src/routes/__root.tsx"]!, "src/routes/~about.tsx": fileRoute("/about"),
  };
  const oldRoot = `import { createRootRoute, useNavigate } from "@tanstack/react-router"; export const Route = createRootRoute();
    export function Go() { const navigate = useNavigate(); return navigate({ to: "/about" }); }`;
  const entriesOf = (model: ScanModel): string[] => {
    const files = new Map(model.nodes.map((node) => [node.id, String(node.properties.path)]));
    return [...new Set(model.edges.filter(({ kind }) => kind === "route_entry").map(({ source }) => files.get(source)!))].sort();
  };
  const model = await scanFiles(context, { ...files, "src/routes/__root.tsx": oldRoot });
  assert.deepEqual(entriesOf(model), ["src/routes/~__root.tsx", "src/routes/~about.tsx"]);
  assert.deepEqual(model.edges.filter(({ kind }) => kind === "navigates_to").map(({ resolution_status }) => resolution_status), ["resolved"]);
  // A comment or an import does not make a tree in code.
  for (const unused of ["// createRouter and addChildren moved to another file.\n", 'import { createRouter } from "@tanstack/react-router";\n']) {
    assert.deepEqual(entriesOf(await scanFiles(context, { ...files, "src/routes/__root.tsx": unused + oldRoot })), ["src/routes/~__root.tsx", "src/routes/~about.tsx"], unused);
  }
  // The config can name the file as the root of a virtual tree.
  const virtual = 'import { rootRoute, route } from "@tanstack/virtual-file-routes"; export default { plugins: [tanstackRouter({ virtualRouteConfig: rootRoute("__root.tsx", [route("/about", "~about.tsx")]) })] };';
  assert.ok(entriesOf(await scanFiles(context, { ...files, "src/routes/__root.tsx": oldRoot, "vite.config.ts": virtual })).includes("src/routes/__root.tsx"));
  // Any other file and a root with children can be a tree in code.
  const preview = 'import { createRootRoute, createRouter } from "@tanstack/react-router"; const Route = createRootRoute(); export const router = createRouter({ routeTree: Route });';
  for (const file of ["src/routes/preview.tsx", "src/routes/__root.tsx"]) {
    assert.deepEqual(entriesOf(await scanFiles(context, { ...files, [file]: preview })), [file, "src/routes/~__root.tsx", "src/routes/~about.tsx"]);
  }
  for (const tree of ["createRootRoute().addChildren([page])", "Router.createRouter({ routeTree: root })", "(make as any)({ routeTree: root })", "createAppRouter(root)", "createRouter(root)", `root["addChildren"]([page])`, "root[`addChildren`]([page])"]) {
    const chained = `import * as Router from "@tanstack/react-router"; import { createRootRoute, createRouter as make } from "@tanstack/react-router"; import { page } from "../page"; import { createRouter as createAppRouter, buildRouter as createRouter } from "../router"; export const root = createRootRoute(); export const tree = ${tree};`;
    assert.ok(entriesOf(await scanFiles(context, { ...files, "src/routes/__root.tsx": chained })).includes("src/routes/__root.tsx"), tree);
  }
  const code = `import { createRootRoute, createRoute } from "@tanstack/react-router"; export const Route = createRootRoute();
    const page = createRoute({ getParentRoute: () => Route, path: "/page" }); export const tree = Route.addChildren([page]);`;
  assert.deepEqual(entriesOf(await scanFiles(context, { ...files, "src/routes/__root.tsx": code })), ["src/routes/__root.tsx", "src/routes/~__root.tsx", "src/routes/~about.tsx"]);
});

test("a virtual tree can name a file without the prefix", async (context) => {
  const model = await scanFiles(context, {
    ...router, "tsr.config.json": '{"routeFilePrefix":"~","virtualRouteConfig":"./routes.ts"}',
    "routes.ts": 'import { physical, rootRoute } from "@tanstack/virtual-file-routes"; export const routes = rootRoute("__root.tsx", [physical("/posts", "features/posts")]);',
    "src/routes/features/posts/~detail.tsx": fileRoute("/posts/detail"),
  });
  assert.deepEqual(routeUrls(model).filter((entry) => !entry.startsWith("routes.ts")), ["src/routes/features/posts/~detail.tsx -> /posts/detail"]);
});

test("the pattern does not hide the files of a virtual subtree", async (context) => {
  const model = await scanFiles(context, {
    ...router, "tsr.config.json": '{"routeFileIgnorePattern":"shared"}',
    "src/routes/admin/__virtual.ts": 'import { defineVirtualSubtreeConfig, route } from "@tanstack/virtual-file-routes"; export default defineVirtualSubtreeConfig([route("/settings", "shared-settings.tsx")]);',
    "src/routes/admin/shared-settings.tsx": fileRoute("/admin/settings"),
  });
  assert.deepEqual(routeUrls(model), ["src/routes/admin/shared-settings.tsx -> /admin/settings"]);
  const prefixed = await scanFiles(context, {
    ...router, "tsr.config.json": '{"routeFilePrefix":"~","routeFileIgnorePrefix":"_"}', "src/routes/~admin/~__virtual.ts": "",
    "src/routes/~admin/settings.tsx": fileRoute("/admin/settings"), "src/routes/_legacy/page.tsx": fileRoute("/legacy"),
  });
  assert.deepEqual(routeUrls(prefixed), ["src/routes/_legacy/page.tsx -> /legacy", "src/routes/~admin/settings.tsx -> /admin/settings"]);
  const abandoned = await scanFiles(context, { ...router, "tsr.config.json": '{"routeFileIgnorePattern":"shared|legacy"}', "src/routes/-old/__virtual.ts": "", "src/routes/legacy/__virtual.ts": "", "src/routes/shared.tsx": fileRoute("/shared") });
  assert.deepEqual(routeUrls(abandoned), []);
});

test("a split file without a route is none, as for the generator", async (context) => {
  const model = await scanFiles(context, {
    ...router, "src/routes/posts.tsx": fileRoute("/posts"), "src/routes/posts.component.tsx": "export const component = () => null;",
    "src/routes/dashboard/loader.ts": "export const load = () => 1;",
    // A code route and a route that only the generated tree lists have no place in the tree of files.
    "src/routes/code.tsx": 'import { createRoute } from "@tanstack/react-router"; export const Route = createRoute({});',
    "src/routeTree.gen.ts": generatedTree(["/posts", "/reports"]),
    "src/routes/page.tsx": fileRoute("/page", ' export function Go() { const navigate = useNavigate(); navigate({ to: "/posts" }); return navigate({ to: "/reports" }); }'),
  });
  assert.deepEqual(model.edges.filter(({ kind }) => kind === "navigates_to").map(({ resolution_status }) => resolution_status), ["resolved", "resolved"]);
  assert.deepEqual(routeUrls(model).map((entry) => entry.split(" -> ")[0]), ["src/routes/code.tsx", "src/routes/page.tsx", "src/routes/posts.tsx"]);
});

test("an export that the scanner misses or does not know still makes a route", async (context) => {
  const misread = "function check(x) { if (x) /[\"'`]/.test(x) }";
  const cases = {
    "misread server route": `${misread}\nexport const ServerRoute = createServerFileRoute("/users").methods({});`,
    "misread wrapper": `${misread}\nexport const Route = declare();`,
    "misread list": `${misread}\nconst ServerRoute = createServerFileRoute("/users").methods({});\nexport { ServerRoute };`,
    "misread list with another name": `${misread}\nconst size = 1, users = declare();\nexport { size, users as Route, };`,
    "misread list with comments": `${misread}\nconst Route = declare();\nexport {\n  // The route.\n  Route, // Not a, b.\n};`,
    // `tsr generate` of @tanstack/router-generator 1.169.3 puts these two in its tree.
    "exported type": "type Route = { id: string };\nexport { type Route };",
    "exported type with another name": "type Page = { id: string };\nexport { type Page as Route };",
    "second variable": "export const size = 20, Route = declare();",
  };
  for (const [name, source] of Object.entries(cases)) {
    assert.deepEqual(routeUrls(await scanFiles(context, { ...router, "src/routes/users.ts": source })), ["src/routes/users.ts -> /users"], name);
  }
  for (const source of ["/*\nexport const Route = declare();\n*/ export const size = 20;", "export const size = 20; const Route = 1;", "export const RouteList = [];", 'export { Route } from "./other";',
    'export const PostList = () => {\n  const Route = getRouteApi("/posts");\n  return null; };', "export const isSame = (a) => a.Route === 1;", "export const size = 20; // , Route = 1", "const Route = 1;\nexport { Route as helper };", "const Route = 1, size = 2;\nexport { size, Route as helper, };"]) {
    assert.deepEqual(routeUrls(await scanFiles(context, { ...router, "src/routes/users.ts": source })), [], source);
  }
});

test("a navigation in an unnamed component of a helper is kept", async (context) => {
  const model = await scanFiles(context, {
    ...router, "src/routes/about.tsx": fileRoute("/about"),
    "src/routes/posts.component.tsx": 'import { Link } from "@tanstack/react-router"; export default () => <Link to="/about" />;',
  });
  assert.deepEqual(model.edges.filter(({ kind }) => kind === "navigates_to").map(({ resolution_status }) => resolution_status), ["resolved"]);
});

test("an API route of an earlier TanStack Start is a route", async (context) => {
  const model = await scanFiles(context, {
    "package.json": manifest({ "@tanstack/react-router": "1.90.0", "@tanstack/start": "1.90.0" }),
    "app/routes/api/hello.ts": 'import { createAPIFileRoute } from "@tanstack/start/api"; export const APIRoute = createAPIFileRoute("/api/hello")({ GET: () => new Response() });',
  });
  assert.deepEqual(routeUrls(model), ["app/routes/api/hello.ts -> /api/hello"]);
});

test("a unit with only a helper of the routes keeps its navigations", async (context) => {
  const root = await writeFiles(context, { ...router, "src/routes/about.tsx": fileRoute("/about"), "src/routes/Links.tsx": 'import { Link } from "@tanstack/react-router"; export const Links = () => <Link to="/about" />;' });
  const helper = ["src/routes/Links.tsx"];
  const model = await scan(root, await walkFiles(root), [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:helper", adapter: "web", unit_root: ".",
    source_paths: helper, context_paths: [...helper, "src/routes/__root.tsx", "src/routes/about.tsx"], auxiliary_paths: [],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 2, context_fingerprint: "a".repeat(64),
  }));
  assert.equal(model.edges.filter(({ kind }) => kind === "navigates_to").length, 1);
});

test("an empty file is a route by its path, but not for certain", async (context) => {
  const model = await scanFiles(context, {
    ...router, "src/routes/posts.$id.tsx": "", "src/routes/page.tsx": fileRoute("/page"), "src/routes/page.component.tsx": "", "src/routes/posts.$id.edit.tsx": fileRoute("/posts/$id/edit"),
  });
  assert.deepEqual(routeUrls(model), ["src/routes/page.tsx -> /page", "src/routes/posts.$id.edit.tsx -> /posts/$id/edit", "src/routes/posts.$id.tsx -> /posts/$id"]);
  // It is the parent of other routes all the same.
  const parents = model.edges.filter(({ kind }) => kind === "parent_route");
  assert.ok(parents.length > 0);
  assert.deepEqual(parents.filter(({ resolution_status }) => resolution_status !== "resolved"), []);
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

test("a code route below an escaped file route has its URL in front", async (context) => {
  const model = await scanFiles(context, {
    ...router,
    "src/routes/[_]under.tsx": `${fileRoute("/_under")} const child = createRoute({ getParentRoute: () => Route, path: "child" }); Route.addChildren([child]);`.replace("{ createFileRoute,", "{ createFileRoute, createRoute,"),
  });
  const code = model.nodes.filter(({ properties }) => properties.route_kind === "tanstack-code-route").map(({ properties }) => properties.route_pattern);
  assert.deepEqual(code, ["/_under/child"]);
});

test("the root file with a prefix gives the base path of navigations", async (context) => {
  const model = await scanFiles(context, {
    "package.json": router["package.json"]!, "tsr.config.json": '{"routeFilePrefix":"~"}', "vite.config.ts": 'export default { basepath: "/app" };',
    "src/auth.ts": 'export const auth = { basePath: "/api/auth" };',
    "src/routes/~__root.tsx": router["src/routes/__root.tsx"]!, "src/routes/~posts.tsx": fileRoute("/posts"),
    "src/routes/~page.tsx": fileRoute("/page", ' export function Go() { const navigate = useNavigate(); return navigate({ to: "/posts" }); }'),
  });
  assert.deepEqual(model.edges.filter(({ kind }) => kind === "navigates_to").map(({ resolution_status }) => resolution_status), ["resolved"]);
});

test("brackets keep an underscore in the URL", () => {
  for (const [routeId, escaped, url] of [
    ["/_under", "/[_]under", "/_under"], ["/_under", "/[_under]", "/_under"], ["/_under", "/_under", "/"],
    ["/blog_", "/blog[_]", "/blog_"], ["/blog_", "/[blog_]", "/blog_"], ["/blog_/new", "/blog_/new", "/blog/new"],
    ["/_auth/_x/", "/_auth/[_]x/", "/_x/"], ["/_a.b", "/_a[.]b", "/"],
  ] as const) assert.equal(tanStackRouteUrl(routeId, escaped), url, escaped);
});
