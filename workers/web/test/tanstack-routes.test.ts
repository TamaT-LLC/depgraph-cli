import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { parseAnalysisUnitRequest } from "../src/analysis-unit";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";
import type { GraphEdge, GraphNode, ScanModel } from "../src/types";

type Files = Readonly<Record<string, string>>;

const manifest = (name: string, dependencies: Files = { "@tanstack/react-router": "1.172.1" }): string => (
  JSON.stringify({ name, private: true, dependencies })
);
const rootRoute = 'import { createRootRoute } from "@tanstack/react-router"; export const Route = createRootRoute();';
const fileRoute = (id: string): string => (
  `import { createFileRoute } from "@tanstack/react-router"; export const Route = createFileRoute("${id}")({});`
);
const lazyRoute = (id: string): string => (
  `import { createLazyFileRoute } from "@tanstack/react-router"; export const Route = createLazyFileRoute("${id}")({});`
);

async function project(context: TestContext, files: Files): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-tanstack-routes-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, source] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return root;
}

async function scanWhole(root: string): Promise<ScanModel> {
  return scan(root, await walkFiles(root));
}

type Stage = "syntax" | "semantic";

/** Scans one package as units of at most `unitSources` sources, as the core does when it splits a large package. */
async function scanUnits(root: string, stage: Stage, unitSources: number): Promise<ScanModel[]> {
  const files = await walkFiles(root);
  const scripts = files.map((file) => path.relative(root, file)).filter((file) => /\.tsx?$/u.test(file)).sort();
  const isConfig = (file: string): boolean => file === "vite.config.ts";
  const sources = scripts.filter((file) => !isConfig(file));
  const chunkCount = Math.ceil(sources.length / unitSources);
  const models: ScanModel[] = [];
  for (let index = 0; index < chunkCount; index += 1) {
    models.push(await scan(root, files, [], undefined, parseAnalysisUnitRequest({
      contract_version: "depgraph-analysis-unit-v2", unit_id: "web:split", adapter: "web", unit_root: ".",
      source_paths: sources.slice(index * unitSources, (index + 1) * unitSources), context_paths: sources,
      auxiliary_paths: index === 0 && stage === "semantic" ? scripts.filter(isConfig) : [],
      stage, chunk_id: `chunk-${index}`, chunk_index: index, chunk_count: chunkCount, context_fingerprint: "a".repeat(64),
    })));
  }
  return models;
}

const isSemantic = (edge: GraphEdge): boolean => edge.phase === "semantic";

/** `child file -> parent file` of the parent edges in one layer. */
function parentFiles(models: readonly ScanModel[], semantic: boolean): string[] {
  const nodes = new Map<string, GraphNode>(models.flatMap((model) => model.nodes.map((node) => [node.id, node] as const)));
  const sourceOf = (id: string): string => String(nodes.get(id)?.properties.source_path ?? nodes.get(id)?.kind);
  return models.flatMap((model) => model.edges)
    .filter((edge) => edge.kind === "parent_route" && isSemantic(edge) === semantic)
    .map((edge) => `${sourceOf(edge.source)} -> ${sourceOf(edge.target)}`)
    .sort();
}

/** `[file, kind, corroborated]` of the routes that the semantic layer takes from files and generated trees. */
function semanticRoutes(model: ScanModel): unknown[][] {
  return model.nodes
    .filter(({ kind, properties }) => kind === "route" && properties.generated_tree_corroborated !== undefined)
    .map(({ properties }) => [properties.source_path, properties.route_kind, properties.generated_tree_corroborated])
    .sort(([left], [right]) => (String(left) < String(right) ? -1 : 1));
}

const nestedRoutes: Files = {
  "src/routes/__root.tsx": rootRoute,
  "src/routes/(marketing)/index.tsx": fileRoute("/(marketing)/"),
  "src/routes/_auth.tsx": fileRoute("/_auth"),
  "src/routes/_auth.lazy.tsx": lazyRoute("/_auth"),
  "src/routes/_auth/dash.tsx": fileRoute("/_auth/dash"),
  "src/routes/only.lazy.tsx": lazyRoute("/only"),
  "src/routes/only.child.tsx": fileRoute("/only/child"),
  "src/routes/posts.tsx": fileRoute("/posts"),
  "src/routes/posts.index.tsx": fileRoute("/posts/"),
  "src/routes/posts.$id.tsx": fileRoute("/posts/$id"),
  "src/routes/posts_.$id.edit.tsx": fileRoute("/posts_/$id/edit"),
};
// The parents that `tsr generate` of @tanstack/router-generator 1.169.3 writes for these files.
const nestedParents = [
  "src/routes/(marketing)/index.tsx -> src/routes/__root.tsx",
  "src/routes/_auth.tsx -> src/routes/__root.tsx",
  "src/routes/_auth/dash.tsx -> src/routes/_auth.tsx",
  "src/routes/only.child.tsx -> src/routes/only.lazy.tsx",
  "src/routes/only.lazy.tsx -> src/routes/__root.tsx",
  "src/routes/posts.$id.tsx -> src/routes/posts.tsx",
  "src/routes/posts.index.tsx -> src/routes/posts.tsx",
  "src/routes/posts.tsx -> src/routes/__root.tsx",
  "src/routes/posts_.$id.edit.tsx -> src/routes/__root.tsx",
];
// The semantic layer keeps a node for the lazy half of a route.
const nestedSemanticParents = [...nestedParents, "src/routes/_auth.lazy.tsx -> src/routes/__root.tsx"].sort();

const inApp = (app: string, values: readonly string[]): string[] => values.map((value) => value.replaceAll("src/", `${app}/src/`));

test("file routes nest by route ID in every package, with and without a base path", async (context) => {
  const root = await project(context, {
    "package.json": JSON.stringify({ name: "repo", private: true, workspaces: ["apps/*"] }),
    "apps/based/package.json": manifest("based"),
    "apps/based/vite.config.ts": 'export default { basepath: "/base" };',
    "apps/plain/package.json": manifest("plain"),
    ...Object.fromEntries(Object.entries(nestedRoutes).flatMap(([file, source]) => [
      [`apps/based/${file}`, source],
      // Without its layouts, this package must not borrow those of the other one.
      ...(["src/routes/_auth.tsx", "src/routes/_auth.lazy.tsx", "src/routes/posts.tsx"].includes(file) ? [] : [[`apps/plain/${file}`, source]]),
    ])),
  });
  const model = await scanWhole(root);
  const plainParents = [
    "src/routes/(marketing)/index.tsx -> src/routes/__root.tsx",
    "src/routes/_auth/dash.tsx -> src/routes/__root.tsx",
    "src/routes/only.child.tsx -> src/routes/only.lazy.tsx",
    "src/routes/only.lazy.tsx -> src/routes/__root.tsx",
    "src/routes/posts.$id.tsx -> src/routes/__root.tsx",
    "src/routes/posts.index.tsx -> src/routes/__root.tsx",
    "src/routes/posts_.$id.edit.tsx -> src/routes/__root.tsx",
  ];
  assert.deepEqual(parentFiles([model], true), [
    ...inApp("apps/based", nestedSemanticParents), ...inApp("apps/plain", plainParents),
  ].sort());
  // The two halves of a route share a structural node, whose source is the first file.
  const structural = (values: readonly string[]): string[] => values.map((value) => value.replaceAll("/_auth.tsx", "/_auth.lazy.tsx"));
  assert.deepEqual(parentFiles([model], false), [
    ...inApp("apps/based", structural(nestedParents)), ...inApp("apps/plain", plainParents),
  ].sort());
  for (const edge of model.edges.filter((candidate) => candidate.kind === "parent_route")) {
    assert.equal(edge.resolution_status, "resolved");
    if (isSemantic(edge)) assert.equal(JSON.stringify(edge.condition).includes('"value":"route-id"'), true);
  }
});

test("route parents do not depend on how a package is split into units", async (context) => {
  const root = await project(context, {
    "package.json": manifest("split"),
    ...nestedRoutes,
    "src/routeTree.gen.ts": 'export const routes = [{ fullPath: "/posts" }, { fullPath: "/generated-only" }];',
  });
  const unitGraph = (models: readonly ScanModel[]): string[] => {
    const records = new Map<string, string>();
    for (const model of models) {
      const parentEdges = model.edges.filter((edge) => edge.kind === "parent_route");
      for (const { id, kind, properties } of model.nodes.filter((node) => node.kind === "route")) {
        // Units that share a route must agree on it; only the profile names the unit.
        const record = JSON.stringify({ kind, ...properties, profile_id: null });
        assert.equal(records.get(id) ?? record, record);
        records.set(id, record);
      }
      for (const { id, source, target } of parentEdges) {
        assert.ok(!records.has(id), "one unit draws an edge");
        records.set(id, `${source} -> ${target}`);
      }
    }
    return [...records].map(([id, record]) => `${id} ${record}`).sort();
  };
  for (const stage of ["syntax", "semantic"] as const) {
    const whole = await scanUnits(root, stage, 1_000);
    assert.equal(whole.length, 1);
    assert.equal(parentFiles(whole, stage === "semantic").length, stage === "semantic" ? nestedSemanticParents.length : nestedParents.length);
    // Some parents are in the unit of their child for the larger size, and none for the smaller.
    for (const unitSources of [3, 1]) {
      assert.deepEqual(unitGraph(await scanUnits(root, stage, unitSources)), unitGraph(whole), `${stage} ${unitSources}`);
    }
  }
});

test("a file route without a literal takes its route ID from the path", async (context) => {
  const root = await project(context, {
    "package.json": manifest("implied"),
    "src/routes/__root.tsx": rootRoute,
    "src/routes/_shell.tsx": "export const Route = declare();",
    "src/routes/_shell/users.route.tsx": "export const Route = declare();",
    "src/routes/_shell/users.index.tsx": fileRoute("/_shell/users/"),
    "src/routes/users_.$id.tsx": "export const Route = declare();",
    "src/routes/users.tsx": fileRoute("/users"),
    // This is the lazy half of a route without a main file.
    "src/routes/terms.lazy.tsx": "export const Route = declare();",
    "src/routes/terms.child.tsx": fileRoute("/terms/child"),
  });
  assert.deepEqual(parentFiles([await scanWhole(root)], true), [
    "src/routes/_shell.tsx -> src/routes/__root.tsx",
    "src/routes/_shell/users.index.tsx -> src/routes/_shell/users.route.tsx",
    "src/routes/_shell/users.route.tsx -> src/routes/_shell.tsx",
    "src/routes/terms.child.tsx -> src/routes/terms.lazy.tsx",
    "src/routes/terms.lazy.tsx -> src/routes/__root.tsx",
    "src/routes/users.tsx -> src/routes/__root.tsx",
    "src/routes/users_.$id.tsx -> src/routes/__root.tsx",
  ]);
});

test("a file whose exported route cannot be read is still a route", async (context) => {
  const base = {
    "package.json": manifest("unread"),
    // Its name alone makes this file the root.
    "src/routes/__root.tsx": '// createFileRoute("/old")\nexport const Route = wrap(createRootRoute());',
    "src/routes/posts.$id.tsx": fileRoute("/posts/$id"),
  };
  const parents = ["src/routes/posts.$id.tsx -> src/routes/screens/list.tsx", "src/routes/screens/list.tsx -> src/routes/__root.tsx"];
  // The scanner takes these expressions for a division and the start of a template or a comment, so it sees no export.
  for (const [expression, before, after] of [
    ["/`/", "", ""],
    ["/\\/*$/", "", ""],
    ["/\\/*$/", "", "/** The page. */"],
    ["/[ /*]/", "", "/** The page. */"],
    // The backquote of the expression ends at that of the next template, whose rest then looks like the start of a comment.
    ["/`/", "const glob = `src/*`;", "/** The page. */"],
    ["/`/", "const headers = `\n/*\n  X-Frame-Options: DENY\n`;", "/** The page. */"],
    ["/`/", "const redirects = `\\n/* /index.html 200\\n`;", "/** The page. */"],
    // The comment that the scanner sees ends in a glob, or at a comment right after a word.
    ["/\\/*$/", "", 'const files = import.meta.glob("src/**/*.tsx");'],
    ["/\\/*$/", "", "const page = load/* the page */();"],
    ["/`/", "const headers = `\n/* /index.html 200\n`;", 'const files = import.meta.glob("src/**/*.tsx");'],
    ["/`/", "const headers = `\n/* /index.html 200\n`;", "const page = load/* the page */();"],
  ] as const) {
    const misread = `function f(x) { if (x) ${expression}.test(x) }\n${before}\n${fileRoute("/posts")}\n${after}`;
    assert.deepEqual(parentFiles([await scanWhole(await project(context, { ...base, "src/routes/screens/list.tsx": misread }))], false), parents, misread);
  }
  const oneLine = `function f(x) { if (x) /[ /*]/.test(x) } ${fileRoute("/posts")} /** The page. */`;
  assert.deepEqual(parentFiles([await scanWhole(await project(context, { ...base, "src/routes/screens/list.tsx": oneLine }))], false), parents);

  const otherVariable = `${fileRoute("/posts").replace("export const Route", "const route")} export const Route = route;`;
  const model = await scanWhole(await project(context, { ...base, "src/routes/screens/list.tsx": otherVariable }));
  for (const semantic of [false, true]) assert.deepEqual(parentFiles([model], semantic), parents);
});

test("units that share a route node do not both draw its parent edge", async (context) => {
  const root = await project(context, {
    "package.json": manifest("groups"),
    "src/routes/__root.tsx": rootRoute,
    "src/routes/posts.tsx": fileRoute("/posts"),
    // Without literals, only the URL names these.
    "src/routes/posts/(a)/new.ts": "export const helper = 1;",
    "src/routes/posts/(b)/new.tsx": "export const Route = declare();",
    "src/routes/posts/(c)/new.tsx": "export const Route = declare();",
    // The inner layout comes first, and its parent is the layout with which it shares a node.
    "src/routes/posts/_d/_e.tsx": "export const Route = declare();",
    "src/routes/posts/_d/route.tsx": "export const Route = declare();",
  });
  // The core rejects one edge with two pieces of evidence.
  const units = await scanUnits(root, "syntax", 1);
  const edges = units.flatMap((unit) => unit.edges).filter((edge) => edge.kind === "parent_route");
  assert.deepEqual(edges.map((edge) => edge.evidence[0]?.path), [
    "src/routes/posts.tsx", "src/routes/posts/(b)/new.tsx", "src/routes/posts/_d/route.tsx",
  ]);
  // A unit emits its own route and the parent of that route, and no route of another unit. The helper has none.
  assert.deepEqual(units.map((unit) => unit.nodes.filter((node) => node.kind === "route").length), [1, 2, 0, 2, 1, 1, 2]);
});

test("a child that shares the node of its parent has no edge to itself", async (context) => {
  const root = await project(context, {
    "package.json": manifest("shared-node"),
    "src/routes/__root.tsx": rootRoute,
    // Without literals, only the URL names these two, and it is `/` for both.
    "src/routes/_shell.tsx": "export const Route = declare();",
    "src/routes/_shell/index.tsx": "export const Route = declare();",
  });
  const units = await scanUnits(root, "semantic", 1);
  assert.deepEqual(units.map((unit) => unit.diagnostics.filter(({ code }) => code.endsWith("_delta_discarded"))), [[], [], []]);
  const parentSites = units.flatMap((unit) => unit.sites).filter((site) => site.kind === "parent_route");
  assert.deepEqual(parentSites.map((site) => site.evidence[0]?.path), ["src/routes/_shell.tsx"]);
});

test("a parent that no file defines stays unresolved", async (context) => {
  const root = await project(context, {
    "package.json": manifest("rootless"),
    "src/routes/(group)/index.tsx": fileRoute("/(group)/"),
    "src/routes/posts.$id.tsx": fileRoute("/posts/$id"),
    // These define no file route, so they neither miss a parent nor become one.
    "src/routes/posts.ts": "export const pageSize = 20;",
    "src/routes/posts/types.ts": "export type Route = string;",
    "src/routes/code.tsx": [
      'import { createRootRoute, createRoute } from "@tanstack/react-router";',
      "const root = createRootRoute();",
      'export const Route = createRoute({ getParentRoute: () => root, path: "code" });',
      "export const tree = root.addChildren([Route]);",
    ].join("\n"),
  });
  const model = await scanWhole(root);
  assert.deepEqual(parentFiles([model], true), [
    "src/routes/(group)/index.tsx -> unknown_target",
    // The route tree inside the file: the declared parent and the registered one.
    "src/routes/code.tsx -> src/routes/code.tsx",
    "src/routes/code.tsx -> src/routes/code.tsx",
    "src/routes/posts.$id.tsx -> unknown_target",
  ]);
  assert.deepEqual(
    model.sites
      .filter((site) => site.kind === "parent_route" && site.resolution_status !== "resolved")
      .map((site) => [site.resolution_status, site.reason]),
    [["unresolved", "tanstack_root_route_not_found"], ["unresolved", "tanstack_root_route_not_found"]],
  );
  assert.deepEqual(parentFiles([model], false), []);
});

test("a virtual route config can give the root file any name", async (context) => {
  for (const [name, source] of Object.entries({
    direct: rootRoute,
    class: "export const Route = new RootRoute();",
    typed: "export const Route: RootRoute<Context> = createRootRouteWithContext<Context>()({});",
    renamed: "const shell$ = createRootRoute(); export { helper, shell$ as Route };",
  })) {
    const root = await project(context, {
      "package.json": manifest(name),
      "src/routes/shell.tsx": source,
      "src/routes/posts.tsx": fileRoute("/posts"),
      // A file without a literal route ID hangs from the renamed root too.
      ...(name === "direct" ? {} : { "src/routes/Extra.tsx": "export const Route = createFileRoute(EXTRA)({});" }),
    });
    const model = await scanWhole(root);
    const expected = [
      ...(name === "direct" ? [] : ["src/routes/Extra.tsx -> src/routes/shell.tsx"]),
      "src/routes/posts.tsx -> src/routes/shell.tsx",
    ];
    for (const semantic of [true, false]) assert.deepEqual(parentFiles([model], semantic), expected, name);
  }
});

test("the file that declares a route is its definition", async (context) => {
  const root = await project(context, {
    "package.json": manifest("shared-names"),
    "src/routes/Shell.tsx": rootRoute,
    "src/routes/__root.tsx": rootRoute,
    // One file only shares the name, and the other states no route ID.
    "src/routes/posts.ts": "export const pageSize = 20;",
    "src/routes/posts.tsx": fileRoute("/posts"),
    "src/routes/posts.$id.tsx": fileRoute("/posts/$id"),
    "src/routes/users.js": "export const Route = declare();",
    "src/routes/users.tsx": fileRoute("/users"),
    "src/routes/users.$id.tsx": fileRoute("/users/$id"),
    // A comment and a root of its own do not change what a file exports.
    "src/routes/preview.tsx": [
      'import { createFileRoute, createRootRoute } from "@tanstack/react-router";',
      '// createFileRoute("/preview") was createFileRoute("/old")',
      "const demoRoot = createRootRoute();",
      'const preview = createFileRoute("/preview")({ context: () => demoRoot });',
      "export { preview as Route };",
    ].join("\n"),
  });
  const model = await scanWhole(root);
  // The route is the exported one, and its evidence is not the comment.
  assert.deepEqual(semanticRoutes(model).filter(([file]) => file === "src/routes/preview.tsx"), [
    ["src/routes/preview.tsx", "tanstack-file-route", false],
  ]);
  const previewEvidence = model.edges
    .filter((edge) => edge.kind === "parent_route" && edge.evidence[0]?.path === "src/routes/preview.tsx")
    .map((edge) => edge.evidence[0]?.start_line);
  assert.deepEqual(previewEvidence, [4, 4]);
  assert.deepEqual(parentFiles([model], true), [
    "src/routes/posts.$id.tsx -> src/routes/posts.tsx",
    "src/routes/posts.tsx -> src/routes/__root.tsx",
    "src/routes/preview.tsx -> src/routes/__root.tsx",
    "src/routes/users.$id.tsx -> src/routes/users.tsx",
    "src/routes/users.js -> src/routes/__root.tsx",
    "src/routes/users.tsx -> src/routes/__root.tsx",
  ]);
  // In the structure, a file with a node of its own keeps its parent although another file defines the route.
  const structural = parentFiles([model], false);
  assert.deepEqual(structural.filter((edge) => edge.startsWith("src/routes/users.js")), ["src/routes/users.js -> src/routes/__root.tsx"]);
});

test("a comment does not make a file the parent", async (context) => {
  const root = await project(context, {
    "package.json": manifest("comment"),
    "src/routes/__root.tsx": rootRoute,
    "src/routes/links.ts": '// createFileRoute("/posts")\nexport const pageSize = 20;',
    "src/routes/posts.$id.tsx": fileRoute("/posts/$id"),
    "src/routes/posts.tsx": 'export const ServerRoute = createServerFileRoute("/posts").methods({});',
  });
  const model = (await scanUnits(root, "semantic", 1))[2]!;
  assert.deepEqual(parentFiles([model], true), ["src/routes/posts.$id.tsx -> src/routes/posts.tsx"]);
});

test("a comment in a helper does not state a parent route", async (context) => {
  for (const comment of [
    '// createFileRoute("/posts")',
    '// createFileRoute("/posts") handles /posts/*',
    '/*\nexport const Route = createFileRoute("/posts")({});\n*/',
    '/** Links to `createFileRoute("/posts")`. */',
    '/** createFileRoute("/posts") handles /posts/* */',
    'export const base = "/posts";\n/**\n * createFileRoute("/posts") handles /posts/*\n */',
    '/**\n * createFileRoute("/posts") handles\n * /posts/*\n */',
    'export const size = 1; /* routes/*.tsx: createFileRoute("/posts") */',
  ]) {
    const root = await project(context, {
      "package.json": manifest("comment"),
      "src/routes/__root.tsx": rootRoute,
      "src/routes/links.ts": `${comment}\nexport const pageSize = 20;`,
      "src/routes/posts.$id.tsx": fileRoute("/posts/$id"),
    });
    assert.deepEqual(parentFiles([await scanWhole(root)], false), ["src/routes/posts.$id.tsx -> src/routes/__root.tsx"], comment);
  }
});

test("a package below the routes does not take a parent from the package around it", async (context) => {
  const root = await project(context, {
    "package.json": manifest("outer"),
    "src/routes/__root.tsx": rootRoute,
    "src/routes/legacy.tsx": fileRoute("/legacy"),
    // The core analyzes this directory as a unit of its own, and does not rerun it when the outer routes change.
    "src/routes/legacy/package.json": '{ "type": "commonjs" }',
    "src/routes/legacy/a.tsx": fileRoute("/legacy/a"),
    "src/routes/legacy/a.b.tsx": fileRoute("/legacy/a/b"),
    "src/routeTree.gen.ts": [
      "interface FileRoutesByPath {",
      "  '/legacy/a': { fullPath: '/legacy/a'; preLoaderRoute: typeof LegacyARouteImport; parentRoute: typeof LegacyRoute }",
      "  '/legacy/a/b': { fullPath: '/legacy/a/b'; preLoaderRoute: typeof LegacyABRouteImport; parentRoute: typeof LegacyARoute }",
      "}",
    ].join("\n"),
  });
  const files = await walkFiles(root);
  const unit = await scan(root, files, [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:legacy", adapter: "web", unit_root: "src/routes/legacy",
    source_paths: ["src/routes/legacy/a.b.tsx", "src/routes/legacy/a.tsx"],
    context_paths: ["src/routes/legacy/a.b.tsx", "src/routes/legacy/a.tsx"], auxiliary_paths: [],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1, context_fingerprint: "a".repeat(64),
  }));
  for (const model of [await scan(root, files), unit]) {
    const sites = model.sites.filter((site) => site.kind === "parent_route" && site.evidence[0]?.path?.startsWith("src/routes/legacy/"));
    assert.deepEqual(sites.map((site) => [site.evidence[0]?.path, site.reason, site.evidence[0]?.properties?.generated_tree_corroborated]).sort(), [
      ["src/routes/legacy/a.b.tsx", null, false],
      ["src/routes/legacy/a.tsx", "tanstack_root_route_not_found", false],
    ]);
    // For the same reason, the generated tree of the outer package does not corroborate the route.
    assert.deepEqual(semanticRoutes(model).filter(([file]) => file === "src/routes/legacy/a.tsx"), [["src/routes/legacy/a.tsx", "tanstack-file-route", false]]);
  }
});

test("a server route of an earlier TanStack Start is a file route", async (context) => {
  const root = await project(context, {
    "package.json": manifest("server", { "@tanstack/react-start": "1.121.0" }),
    "src/routes/__root.tsx": rootRoute,
    // This route has both halves.
    "src/routes/api/users.ts": [
      'import { createFileRoute } from "@tanstack/react-router";',
      'export const ServerRoute = createServerFileRoute("/api/users").methods({});',
      'export const Route = createFileRoute("/api/users")({});',
    ].join("\n"),
    "src/routes/api/status.ts": 'export const ServerRoute = createServerFileRoute("/api/status").methods({});',
    "src/routes/api/users.$id.ts": "export const ServerRoute = createServerFileRoute().methods({});",
    "src/routeTree.gen.ts": [
      "interface FileRoutesByPath {",
      "  '/api/users': { fullPath: '/api/users'; preLoaderRoute: typeof ApiUsersRouteImport; parentRoute: typeof rootRouteImport }",
      "}",
      "interface ServerFileRoutesByPath {",
      "  '/api/users': { fullPath: '/api/users'; preLoaderRoute: typeof ApiUsersServerRouteImport; parentRoute: typeof rootServerRouteImport }",
      "  '/api/status': { fullPath: '/api/status'; preLoaderRoute: typeof ApiStatusServerRouteImport; parentRoute: typeof rootServerRouteImport }",
      "  '/api/users/$id': { fullPath: '/api/users/$id'; preLoaderRoute: typeof ApiUsersIdServerRouteImport; parentRoute: typeof ApiUsersServerRoute }",
      "}",
    ].join("\n"),
  });
  const model = await scanWhole(root);
  assert.deepEqual(parentFiles([model], true), [
    "src/routes/api/status.ts -> src/routes/__root.tsx",
    "src/routes/api/users.$id.ts -> src/routes/api/users.ts",
    "src/routes/api/users.ts -> src/routes/__root.tsx",
  ]);
  assert.deepEqual(
    model.sites.filter((site) => site.kind === "parent_route").map((site) => site.evidence[0]?.properties?.generated_tree_corroborated),
    [true, true, true],
  );
});

test("a unit at the AST limit still reads the parents of its routes", async (context) => {
  // Ambient sources are context for every unit. These alone fill the limit.
  const ambient = Object.fromEntries(Array.from({ length: 4_096 }, (_, index) => [`src/ambient/${index}.d.ts`, ""]));
  const root = await project(context, {
    "package.json": manifest("large"),
    "src/routes/__root.tsx": rootRoute,
    "src/routes/posts.tsx": fileRoute("/posts"),
    ...ambient,
  });
  const files = await walkFiles(root);
  const sources = files.map((file) => path.relative(root, file)).filter((file) => /\.tsx?$/u.test(file)).sort();
  const model = await scan(root, files, [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:large", adapter: "web", unit_root: ".",
    source_paths: ["src/routes/posts.tsx"], context_paths: sources, auxiliary_paths: [],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 2, context_fingerprint: "a".repeat(64),
  }));
  assert.ok(model.diagnostics.some(({ code }) => code === "web.typescript_ast_selection_truncated"));
  assert.deepEqual(
    model.sites.filter((site) => site.kind === "parent_route").map((site) => [site.resolution_status, site.reason]),
    [["resolved", null]],
  );
});

test("a generated route tree corroborates only the parent that it registers", async (context) => {
  const root = await project(context, {
    "package.json": manifest("corroborated"),
    "src/routes/__root.tsx": rootRoute,
    "src/routes/_auth.tsx": fileRoute("/_auth"),
    "src/routes/_auth/dash.tsx": fileRoute("/_auth/dash"),
    "src/routes/_auth/moved.tsx": fileRoute("/_auth/moved"),
    "src/routes/_auth/new.tsx": fileRoute("/_auth/new"),
    "src/routeTree.gen.ts": [
      "const AuthRoute = AuthRouteImport.update({ id: '/_auth', getParentRoute: () => rootRouteImport } as any)",
      "declare module '@tanstack/react-router' { interface FileRoutesByPath {",
      "  '/_auth': { id: '/_auth'; path: ''; fullPath: '/'; preLoaderRoute: typeof AuthRouteImport; parentRoute: typeof rootRouteImport }",
      "  '/_auth/dash': { id: '/_auth/dash'; fullPath: '/dash'; preLoaderRoute: typeof AuthDashRouteImport; parentRoute: typeof AuthRoute }",
      "  '/_auth/moved': { id: '/_auth/moved'; fullPath: '/moved'; preLoaderRoute: typeof MovedRouteImport; parentRoute: typeof rootRouteImport }",
      "} }",
      "declare module '@tanstack/start-server-core' { interface ServerFileRoutesByPath {",
      "  '/_auth/dash': { id: '/_auth/dash'; fullPath: '/dash'; preLoaderRoute: typeof AuthDashServerRouteImport; parentRoute: typeof rootServerRouteImport }",
      "} }",
    ].join("\n"),
    // The routes of a nested package can have the same IDs.
    "src/nested/package.json": manifest("nested"),
    "src/nested/routeTree.gen.ts": [
      "interface FileRoutesByPath {",
      "  '/_auth': { preLoaderRoute: typeof AuthRouteImport; parentRoute: typeof rootRouteImport }",
      "  '/_auth/new': { preLoaderRoute: typeof NewRouteImport; parentRoute: typeof AuthRoute }",
      "  '/_auth/dash': { fullPath: '/dash'; preLoaderRoute: typeof DashRouteImport; parentRoute: typeof rootRouteImport }",
      "}",
    ].join("\n"),
  });
  const model = await scanWhole(root);
  // The file of that URL belongs to the package around it.
  assert.deepEqual(model.nodes.filter(({ properties }) => properties.generated_only === true).map(({ properties }) => properties.source_path), [
    "src/nested/routeTree.gen.ts",
  ]);
  const corroboration = Object.fromEntries(model.sites
    .filter((site) => site.kind === "parent_route")
    .map((site) => [site.evidence[0]?.path, site.evidence[0]?.properties?.generated_tree_corroborated]));
  assert.deepEqual(corroboration, {
    "src/routes/_auth.tsx": true,
    "src/routes/_auth/dash.tsx": true,
    "src/routes/_auth/moved.tsx": false,
    "src/routes/_auth/new.tsx": false,
  });
});

const codeRoutes = [
  'import { createRootRoute, createRoute, createRouter } from "@tanstack/react-router";',
  "const rootRoute = createRootRoute();",
  'const aboutRoute = createRoute({ getParentRoute: () => rootRoute, path: "about" });',
  "export const router = createRouter({ routeTree: rootRoute.addChildren([aboutRoute]) });",
].join("\n");
const startDependencies = { "@tanstack/react-router": "1.172.1", "@tanstack/react-start": "1.170.3" };

/** Pattern and kind of the routes that a framework collector emits, once the detection, the ledger and the collectors agree. */
function detectedRoutes(model: ScanModel, frameworks: readonly string[], label: string): string[] {
  assert.deepEqual(model.detectedFrameworks, frameworks, label);
  assert.deepEqual(model.frameworkSemantic.completionLedger.map((entry) => entry.framework), frameworks, label);
  assert.deepEqual(model.frameworkSemantic.emittedFrameworks, frameworks, label);
  assert.deepEqual(model.frameworkSemantic.pendingFrameworks, [], label);
  if (frameworks.length === 0) assert.equal(model.frameworkSemantic.sites, 0, label);
  return model.nodes.filter((node) => node.kind === "route" && node.properties.route_kind !== undefined)
    .map((node) => `${node.properties.framework} ${node.properties.route_kind} ${node.properties.route_pattern}`)
    .sort();
}

test("routes written only in code are detected with and without a config or a file route", async (context) => {
  const about = (framework: string): string[] => [`${framework} tanstack-code-root-route /`, `${framework} tanstack-code-route /about`];
  const cases: Array<{ label: string; files: Files; frameworks: string[]; routes: string[] }> = [
    { label: "no config", files: {}, frameworks: ["tanstack-router"], routes: about("tanstack-router") },
    { label: "config", files: { "vite.config.ts": "export default {};" }, frameworks: ["tanstack-router"], routes: about("tanstack-router") },
    {
      label: "file route",
      files: { "vite.config.ts": "export default {};", "src/routes/zz.tsx": fileRoute("/zz") },
      frameworks: ["tanstack-router"],
      routes: [...about("tanstack-router"), "tanstack-router tanstack-file-route /zz"],
    },
    {
      label: "Start",
      files: { "package.json": manifest("code", startDependencies), "vite.config.ts": "export default {};" },
      frameworks: ["tanstack-start"],
      routes: about("tanstack-start"),
    },
  ];
  for (const { label, files, frameworks, routes } of cases) {
    const root = await project(context, { "package.json": manifest("code"), "src/main.tsx": codeRoutes, ...files });
    assert.deepEqual(detectedRoutes(await scanWhole(root), frameworks, label), routes, label);
    const [unit] = await scanUnits(root, "semantic", 1_000);
    assert.ok(unit, label);
    assert.deepEqual(detectedRoutes(unit, frameworks, label), routes, label);
  }
});

test("a code route that no file registers is reported by a whole scan and by a unit", async (context) => {
  const root = await project(context, {
    "package.json": manifest("unregistered"),
    "src/about.ts": 'import { createRoute } from "@tanstack/react-router"; export const aboutRoute = createRoute({ path: "about" });',
  });
  const models = [await scanWhole(root), ...await scanUnits(root, "semantic", 1_000)];
  assert.equal(models.length, 2);
  for (const model of models) {
    assert.deepEqual(detectedRoutes(model, ["tanstack-router"], "unregistered"), []);
    assert.deepEqual(model.diagnostics.map(({ code }) => code).filter((code) => code.startsWith("web.tanstack")), ["web.tanstack_route_declaration_unregistered"]);
  }
});

test("a Start package with only code routes keeps its server functions", async (context) => {
  const root = await project(context, {
    "package.json": manifest("start", startDependencies),
    "src/main.tsx": codeRoutes,
    "src/server.ts": 'import { createServerFn } from "@tanstack/react-start"; export const save = createServerFn().handler(async () => 1);',
  });
  const model = await scanWhole(root);
  assert.deepEqual(model.nodes.filter(({ kind }) => kind === "server_function").map(({ properties }) => properties.source_path), ["src/server.ts"]);
});

test("a package of a monorepo with code routes leaves the others undetected", async (context) => {
  const root = await project(context, {
    "package.json": JSON.stringify({ name: "repo", private: true, workspaces: ["apps/*", "packages/*"] }),
    "apps/web/package.json": manifest("web"),
    "apps/web/vite.config.ts": "export default {};",
    "apps/web/src/main.tsx": codeRoutes,
    "apps/site/package.json": manifest("site", startDependencies),
    "apps/site/src/routes/__root.tsx": rootRoute,
    "packages/api/package.json": manifest("api", { "@example/openapi": "1.0.0" }),
    "packages/api/src/api.ts": 'import { createRoute } from "@example/openapi"; export const rootRoute = createRoute({ path: "/api" });',
  });
  assert.deepEqual(detectedRoutes(await scanWhole(root), ["tanstack-router", "tanstack-start"], "monorepo"), [
    "tanstack-router tanstack-code-root-route /",
    "tanstack-router tanstack-code-route /about",
    "tanstack-start tanstack-file-root-route /",
  ]);
});

test("a package that declares no route is not detected as a TanStack Router project", async (context) => {
  const cases: Files = {
    "file route outside the route directory": fileRoute("/about"),
    "only links": 'import { Link } from "@tanstack/react-router"; export const Nav = () => <Link to="/about" />;',
    "createRoute of another package": [
      'import { Link } from "@tanstack/react-router";',
      'import { createRoute } from "@example/openapi";',
      'export const rootRoute = createRoute({ path: "/api" });',
      'export const Nav = () => <Link to="/api" />;',
    ].join("\n"),
  };
  for (const [label, source] of Object.entries(cases)) {
    const root = await project(context, {
      "package.json": manifest("links"), "vite.config.ts": "export default {};", "src/nav.tsx": source,
      // The root of file routes in a directory that only the settings of the router name.
      "src/pages/__root.tsx": rootRoute,
    });
    assert.deepEqual(detectedRoutes(await scanWhole(root), [], label), [], label);
    const [unit] = await scanUnits(root, "semantic", 1_000);
    assert.ok(unit, label);
    assert.deepEqual(detectedRoutes(unit, [], label), [], label);
  }
});

test("only a config of a Router package can declare virtual routes", async (context) => {
  const config = 'export default { virtualRouteConfig: { type: "root", children: [{ type: "route", path: "/v" }] } };';
  const cases: Record<string, Files> = {
    "no router": { "package.json": manifest("virtual", {}), "vite.config.ts": config },
    Start: { "package.json": manifest("virtual", startDependencies), "vite.config.ts": config },
    "other source": { "package.json": manifest("virtual"), "src/fixture.ts": config },
  };
  for (const [label, files] of Object.entries(cases)) {
    assert.deepEqual(detectedRoutes(await scanWhole(await project(context, files)), [], label), [], label);
  }
});

test("a virtual route tree outside a config adds no route to a package with file routes", async (context) => {
  const tree = '{ virtualRouteConfig: { type: "root", file: "x.tsx", children: [{ type: "route", path: "/ghost", file: "ghost.tsx" }] } }';
  const files = {
    "package.json": manifest("virtual"),
    "src/routes/__root.tsx": rootRoute,
    "src/routes/a.tsx": fileRoute("/a"),
  };
  const expected = detectedRoutes(await scanWhole(await project(context, files)), ["tanstack-router"], "without the tree");
  assert.ok(expected.length > 0);
  const root = await project(context, { ...files, "src/docs.ts": `declare function describe(options: object): void; describe(${tree});` });
  assert.deepEqual(detectedRoutes(await scanWhole(root), ["tanstack-router"], "with the tree"), expected);

  // The router has plugins for other bundlers too. Vite reads another name only when a command states it.
  const virtual = ["tanstack-router tanstack-virtual-root-route /", "tanstack-router tanstack-virtual-route /ghost"];
  for (const [config, added] of [["rsbuild.config.ts", virtual], ["vite.config.prod.ts", []]] as const) {
    const configured = await project(context, { ...files, [config]: `export default ${tree};` });
    assert.deepEqual(detectedRoutes(await scanWhole(configured), ["tanstack-router"], config), [...expected, ...added].sort());
  }
});

test("virtual routes of a config are detected in the unit that emits the config", async (context) => {
  const root = await project(context, {
    "package.json": manifest("virtual"),
    "vite.config.ts": 'export default { virtualRouteConfig: { type: "root", children: [{ type: "route", path: "/v" }] } };',
    "src/a.ts": "export const a = 1;",
    "src/b.ts": "export const b = 1;",
  });
  const routes = ["tanstack-router tanstack-virtual-root-route /", "tanstack-router tanstack-virtual-route /v"];
  assert.deepEqual(detectedRoutes(await scanWhole(root), ["tanstack-router"], "whole"), routes);
  const units = await scanUnits(root, "semantic", 1);
  assert.equal(units.length, 2);
  assert.deepEqual(detectedRoutes(units[0]!, ["tanstack-router"], "first"), routes);
  assert.deepEqual(detectedRoutes(units[1]!, [], "second"), []);
  assert.deepEqual(units.map((unit) => unit.files.map((file) => file.path)), [["src/a.ts", "vite.config.ts"], ["src/b.ts"]]);
});

/** Routes of the code tree as `id => URL`, or as the URL alone where the URL is the ID. */
function codeRoutePositions(model: ScanModel): string[] {
  return model.nodes.filter(({ properties }) => properties.route_kind === "tanstack-code-route")
    .map(({ properties }) => [properties.route_id, properties.route_pattern].filter(Boolean).join(" => "))
    .sort();
}

const tanstackDiagnostics = (model: ScanModel): string[] => (
  model.diagnostics.map(({ code }) => code).filter((code) => code.startsWith("web.tanstack")).sort()
);

/** `source -> target` of the edges of one kind, by display name or file path. */
function relations(model: ScanModel, kind: string): string[] {
  const names = new Map(model.nodes.map(({ id, display_name: name, properties }) => [id, String(properties.path ?? name)]));
  return [...new Set(model.edges.filter((edge) => edge.kind === kind && isSemantic(edge)).map((edge) => (
    `${names.get(edge.source)} -> ${names.get(edge.target)}`.replaceAll(/tanstack-router:tanstack-code-(?:root-)?route:/gu, "")
  )))].sort();
}

const codeRoutesOf = (...lines: string[]): Files => ({
  "package.json": manifest("code"),
  "src/main.tsx": [
    'import { createRootRoute, createRoute, createRouter, lazyRouteComponent, useNavigate } from "@tanstack/react-router";',
    "const rootRoute = createRootRoute();",
    ...lines,
  ].join("\n"),
});
const postsRoutes = [
  'const postsRoute = createRoute({ getParentRoute: () => rootRoute, path: "posts" });',
  'const postsIndexRoute = createRoute({ getParentRoute: () => postsRoute, path: "/" });',
  'const postRoute = createRoute({ getParentRoute: () => postsRoute, path: "/$postId" });',
];

test("nested addChildren registers the routes of an array and of an object", async (context) => {
  for (const [label, registration] of Object.entries({
    array: "rootRoute.addChildren([postsRoute.addChildren([postsIndexRoute, postRoute])]);",
    object: "rootRoute.addChildren({ posts: postsRoute.addChildren({ postsIndexRoute, post: postRoute }) });",
    "in two steps": "postsRoute.addChildren([postsIndexRoute, postRoute]); rootRoute.addChildren([postsRoute]);",
    parenthesized: "(rootRoute).addChildren([(postsRoute.addChildren([postsIndexRoute, (postRoute)]))]);",
  })) {
    const model = await scanWhole(await project(context, codeRoutesOf(...postsRoutes, registration)));
    // `routesById` of @tanstack/react-router 1.172.1 has the same URLs.
    assert.deepEqual(codeRoutePositions(model), ["/posts", "/posts/", "/posts/$postId"], label);
    assert.deepEqual(relations(model, "parent_route"), ["/posts -> /", "/posts/ -> /posts", "/posts/$postId -> /posts"], label);
    assert.deepEqual(tanstackDiagnostics(model), [], label);
  }
});

test("children that only running the code can tell stay unresolved", async (context) => {
  for (const [label, children] of Object.entries({
    spread: "[...routes]", "object spread": "{ ...routes }", map: "routes.map((route) => route)", "nested map": "[routes.map((route) => route)]",
  })) {
    const model = await scanWhole(await project(context, codeRoutesOf("declare const routes: any[];", `rootRoute.addChildren(${children});`)));
    assert.deepEqual(relations(model, "parent_route"), ["/ -> Unresolved web dependency"], label);
    assert.deepEqual(tanstackDiagnostics(model), ["web.tanstack_route_registration_unresolved"], label);
  }
});

test("a pathless layout of a code tree adds its ID to the route ID and nothing to the URL", async (context) => {
  const root = await project(context, {
    ...codeRoutesOf(
      'const layoutRoute = createRoute({ getParentRoute: () => rootRoute, id: "layout" });',
      'const innerRoute = createRoute({ getParentRoute: () => layoutRoute, id: "inner" });',
      'const homeRoute = createRoute({ getParentRoute: () => innerRoute, path: "/" });',
      'const dashRoute = createRoute({ getParentRoute: () => innerRoute, path: "/dash" });',
      "rootRoute.addChildren([layoutRoute.addChildren([innerRoute.addChildren([homeRoute, dashRoute])])]);",
      'export function Nav() { const navigate = useNavigate(); navigate({ to: "/dash" }); }',
    ),
  });
  const model = await scanWhole(root);
  assert.deepEqual(codeRoutePositions(model), ["/layout => /", "/layout/inner => /", "/layout/inner/ => /", "/layout/inner/dash => /dash"]);
  assert.deepEqual(relations(model, "navigates_to"), ["Nav -> /dash"]);
  assert.deepEqual(tanstackDiagnostics(model), []);
});

test("code routes keep the base path in front of their URL", async (context) => {
  const root = await project(context, {
    ...codeRoutesOf(
      ...postsRoutes,
      'const homeRoute = createRoute({ getParentRoute: () => rootRoute, path: "/" });',
      "rootRoute.addChildren([homeRoute, postsRoute.addChildren([postsIndexRoute, postRoute])]);",
    ),
    "vite.config.ts": 'export default { basepath: "/base" };',
  });
  assert.deepEqual(codeRoutePositions(await scanWhole(root)), ["/base", "/base/posts", "/base/posts/", "/base/posts/$postId"]);
});

test("a navigation to a code route with an index route has both as candidates", async (context) => {
  const model = await scanWhole(await project(context, codeRoutesOf(
    ...postsRoutes,
    'const homeRoute = createRoute({ getParentRoute: () => rootRoute, path: "/" });',
    "rootRoute.addChildren([homeRoute, postsRoute.addChildren([postsIndexRoute, postRoute])]);",
    'export function Nav() { const navigate = useNavigate(); navigate({ to: "/posts" }); navigate({ to: "/" }); }',
  )));
  const targets = model.edges.filter((edge) => edge.kind === "navigates_to").map((edge) => model.nodes.find(({ id }) => id === edge.target)?.display_name);
  assert.deepEqual(targets.sort(), [
    "tanstack-router:tanstack-code-root-route:/", "tanstack-router:tanstack-code-route:/",
    "tanstack-router:tanstack-code-route:/posts", "tanstack-router:tanstack-code-route:/posts/",
  ]);
});

test("a route mask is read although the route that it names has an index route", async (context) => {
  const model = await scanWhole(await project(context, codeRoutesOf(
    'import { createRouteMask } from "@tanstack/react-router";',
    ...postsRoutes,
    "const routeTree = rootRoute.addChildren([postsRoute.addChildren([postsIndexRoute, postRoute])]);",
    'export const mask = createRouteMask({ routeTree, from: "/posts", to: "/posts/$postId" });',
  )));
  assert.deepEqual(model.sites.filter((site) => site.kind === "masks_to").map((site) => [site.specifier, site.resolution_status]), [
    ["/posts/$postId", "resolved"],
  ]);
});

test("a code route without a literal position is reported", async (context) => {
  const model = await scanWhole(await project(context, codeRoutesOf(
    "declare const segment: string; declare const common: any;",
    'const dynamicRoute = createRoute({ getParentRoute: () => rootRoute, id: "dynamic", path: segment });',
    "const emptyRoute = createRoute({ getParentRoute: () => rootRoute });",
    'const spreadRoute = createRoute({ ...common, getParentRoute: () => rootRoute, id: "spread" });',
    'const overriddenRoute = createRoute({ getParentRoute: () => rootRoute, path: "posts", ...common });',
    'const loopRoute = createRoute({ getParentRoute: () => loopRoute, path: "loop" });',
    "rootRoute.addChildren([dynamicRoute, emptyRoute, spreadRoute, overriddenRoute, loopRoute]);",
  )));
  assert.deepEqual(codeRoutePositions(model), []);
  assert.deepEqual(tanstackDiagnostics(model), Array(5).fill("web.tanstack_route_pattern_unresolved"));
});

test("a route is linked to the module that it loads lazily", async (context) => {
  const root = await project(context, {
    ...codeRoutesOf(
      'const lazyRoute = createRoute({ getParentRoute: () => rootRoute, path: "lazy" }).lazy(() => import("./lazy").then((d) => d.Route));',
      'const dashRoute = createRoute({ getParentRoute: () => rootRoute, path: "dash", component: lazyRouteComponent(() => import("~/dash"), "Dash") });',
      'const goneRoute = createRoute({ getParentRoute: () => rootRoute, path: "gone" }).lazy(() => import("./gone"));',
      'const blankRoute = createRoute({ getParentRoute: () => rootRoute, path: "blank" }).lazy(() => import(""));',
      'const eitherRoute = createRoute({ getParentRoute: () => rootRoute, path: "either" }).lazy(() => flag ? import("./lazy") : import("./dash"));',
      'const laterRoute = createRoute({ getParentRoute: () => rootRoute, path: "later" });',
      'rootRoute.addChildren([lazyRoute, dashRoute, goneRoute, blankRoute, eitherRoute, laterRoute.lazy(() => import("./lazy"))]);',
    ),
    "tsconfig.json": '{ "compilerOptions": { "paths": { "~/*": ["./src/*"] } } }',
    "src/lazy.tsx": 'import { createLazyRoute } from "@tanstack/react-router"; export const Route = createLazyRoute("/lazy")({ component: () => null });',
    "src/dash.tsx": "export const Dash = () => null;",
  });
  const [unit] = await scanUnits(root, "semantic", 1_000);
  for (const model of [await scanWhole(root), unit!]) {
    assert.deepEqual(codeRoutePositions(model), ["/blank", "/dash", "/either", "/gone", "/later", "/lazy"]);
    assert.deepEqual(relations(model, "loads"), [
      "/blank -> Unresolved web dependency", "/dash -> src/dash.tsx", "/either -> src/dash.tsx", "/either -> src/lazy.tsx",
      "/gone -> Unresolved web dependency", "/later -> src/lazy.tsx", "/lazy -> src/lazy.tsx",
    ]);
    assert.deepEqual(relations(model, "renders"), []);
    // Each `import()` is a site of its own, whether one or all of them run.
    const lazySites = model.sites.filter((site) => site.evidence[0]?.properties?.occurrence_kind === "tanstack_lazy_module");
    assert.deepEqual(lazySites.map((site) => `${site.specifier} ${site.resolution_status}`).sort(), [
      "./dash resolved", "./gone unresolved", "./lazy resolved", "./lazy resolved", "./lazy resolved", "<dynamic-import> unresolved", "~/dash resolved",
    ]);
  }
});

test("children chained to the call that creates a route are registered below it", async (context) => {
  const model = await scanWhole(await project(context, {
    "package.json": manifest("chained"),
    "src/main.tsx": [
      'import { createRootRoute, createRoute } from "@tanstack/react-router";',
      'const aboutRoute = createRoute({ getParentRoute: () => rootRoute, path: "about" });',
      "const rootRoute = createRootRoute().addChildren([aboutRoute]);",
    ].join("\n"),
  }));
  assert.deepEqual(codeRoutePositions(model), ["/about"]);
  assert.deepEqual(relations(model, "parent_route"), ["/about -> /"]);
  assert.deepEqual(tanstackDiagnostics(model), []);
});

test("a route registered below two layouts keeps the one parent that it declares", async (context) => {
  const model = await scanWhole(await project(context, codeRoutesOf(
    "declare const flag: boolean;",
    'const a = createRoute({ getParentRoute: () => rootRoute, path: "a" });',
    'const b = createRoute({ getParentRoute: () => rootRoute, path: "b" });',
    'const home = createRoute({ getParentRoute: () => a, path: "home" });',
    "rootRoute.addChildren([(flag ? a.addChildren([home]) : b.addChildren([home]))]);",
  )));
  assert.deepEqual(tanstackDiagnostics(model), []);
  assert.deepEqual(relations(model, "parent_route"), ["/a -> /", "/a/home -> /a", "/a/home -> /b", "/b -> /"]);
  const declared = model.edges.filter((edge) => edge.evidence[0]?.properties?.occurrence_kind === "tanstack_declared_parent");
  assert.equal(declared.length, 3);
});

test("a code route below a pathless file route has the URL of the file route in front", async (context) => {
  const model = await scanWhole(await project(context, {
    "package.json": manifest("mixed"),
    "src/routes/__root.tsx": rootRoute,
    "src/routes/_auth.settings.tsx": [
      'import { createFileRoute, createRoute } from "@tanstack/react-router";',
      'export const Route = createFileRoute("/_auth/settings")({});',
      'const tabRoute = createRoute({ getParentRoute: () => Route, path: "/tab" });',
      "Route.addChildren([tabRoute]);",
    ].join("\n"),
  }));
  assert.deepEqual(codeRoutePositions(model), ["/_auth/settings/tab => /settings/tab"]);
});

test("two files that declare the same position do not discard the other routes", async (context) => {
  const variant = (name: string): string => [
    'import { createRoute } from "@tanstack/react-router"; import { rootRoute } from "./main";',
    `const ${name}Page = () => null;`,
    `export const ${name} = createRoute({ getParentRoute: () => rootRoute, path: "posts", component: ${name}Page });`,
  ].join("\n");
  const model = await scanWhole(await project(context, {
    ...codeRoutesOf(
      'import { newPosts } from "./new"; import { oldPosts } from "./old"; declare const flag: boolean;',
      'const aboutRoute = createRoute({ getParentRoute: () => rootRoute, path: "about" });',
      "rootRoute.addChildren([aboutRoute, flag ? newPosts : oldPosts]);",
    ),
    "src/new.tsx": variant("newPosts"),
    "src/old.tsx": variant("oldPosts"),
  }));
  assert.deepEqual(codeRoutePositions(model), ["/about", "/posts"]);
  assert.deepEqual(relations(model, "renders"), ["/posts -> newPostsPage", "/posts -> oldPostsPage"]);
  assert.deepEqual(tanstackDiagnostics(model), []);
});

const virtualRoute = (path: string): Files => ({ [`src/routes/${path}`]: "export const element = null;" });
/** The files of an app whose routes a virtual tree places, with the name that each file route has. */
const virtualAppFiles: Files = {
  "package.json": manifest("virtual"),
  "src/routes/root.tsx": rootRoute,
  "src/routes/app/shell.tsx": fileRoute("/_app"),
  "src/routes/app/dash.tsx": fileRoute("/_app/dash"),
};
const builderImport = 'import { index, layout, physical, rootRoute, route } from "@tanstack/virtual-file-routes";';
const virtualAppTree = 'rootRoute("root.tsx", [layout("app", "app/shell.tsx", [route("/dash", "app/dash.tsx")])])';
const routerConfig = (options: string, ...lines: string[]): string => (
  [...lines, `export default { plugins: [tanstackRouter({ ${options} })] };`].join("\n")
);

/** `route ID => URL` of the virtual routes, or the URL alone where the two are the same. */
function virtualPositions(model: ScanModel): string[] {
  return model.nodes.filter(({ properties }) => properties.virtual_config === true)
    .map(({ properties }) => [properties.route_id, properties.route_pattern].filter(Boolean).join(" => "))
    .sort();
}

/** `route -> file or parent route` of the edges that start at a virtual route, by route ID or URL. */
function virtualRelations(model: ScanModel, kind: string): string[] {
  const names = new Map(model.nodes.map(({ id, properties }) => [id, String(properties.path ?? properties.route_id ?? properties.route_pattern)]));
  const virtualIds = new Set(model.nodes.filter(({ properties }) => properties.virtual_config === true).map(({ id }) => id));
  return model.edges.filter((edge) => edge.kind === kind && virtualIds.has(edge.source))
    .map((edge) => `${names.get(edge.source)} -> ${names.get(edge.target)}`)
    .sort();
}

const unreadVirtualRoutes = (model: ScanModel): unknown[] => (
  model.diagnostics.filter(({ code }) => code === "web.static_config_unresolved").map(({ path: file, message }) => [file, message])
);

test("a tree of virtual routes is the same however the config states it", async (context) => {
  const routesFile = `${builderImport}\nexport const routes = ${virtualAppTree};`;
  for (const [label, files] of Object.entries<Files>({
    object: { "vite.config.ts": routerConfig(`virtualRouteConfig: { type: "root", file: "root.tsx", children: [
      { type: "layout", id: "app", file: "app/shell.tsx", children: [{ type: "route", path: "/dash", file: "app/dash.tsx" }] },
    ] }`) },
    call: { "vite.config.ts": routerConfig(`virtualRouteConfig: ${virtualAppTree}`, builderImport) },
    constants: { "vite.config.ts": routerConfig(
      "virtualRouteConfig",
      builderImport,
      'const shell = "app/shell.tsx";',
      'const appRoutes = [route("/dash", "app/dash.tsx")] as const;',
      'const virtualRouteConfig = rootRoute("root.tsx", [layout("app", shell, [...appRoutes])]) satisfies object;',
    ) },
    "renamed builders": { "vite.config.ts": routerConfig(
      'virtualRouteConfig: root("root.tsx", [l("_app", "app/shell.tsx", [r("dash", "app/dash.tsx")])])',
      'import { layout as l, rootRoute as root, route as r } from "@tanstack/virtual-file-routes";',
    ) },
    path: { "vite.config.ts": routerConfig('virtualRouteConfig: "./routes.ts"'), "routes.ts": routesFile },
    "another bundler": { "rsbuild.config.ts": routerConfig(`virtualRouteConfig: ${virtualAppTree}`, builderImport) },
    "default export of a path": {
      "vite.config.ts": routerConfig('virtualRouteConfig: "./routes.ts"'), "routes.ts": `${builderImport}\nexport default ${virtualAppTree};`,
    },
    "listed export of a path": {
      "vite.config.ts": routerConfig('virtualRouteConfig: "routes.ts"'),
      "routes.ts": `${builderImport}\nconst tree = ${virtualAppTree};\nexport { tree as routes };\nexport default null;`,
    },
    "named import": {
      "vite.config.ts": routerConfig("virtualRouteConfig: routes", 'import { routes } from "./routes";'), "routes.ts": routesFile,
    },
    "renamed import": {
      "vite.config.ts": routerConfig("virtualRouteConfig", 'import { tanstackRouter } from "@tanstack/router-plugin/vite";', 'import { routes as virtualRouteConfig } from "./config/routes.js";'),
      "config/routes.ts": routesFile, "config/routes.d.ts": "export declare const routes: object;",
    },
    "constant beside import.meta": { "vite.config.ts": routerConfig(
      "shared: { import: false }, virtualRouteConfig: tree, root: import.meta.dirname",
      'import "dotenv/config";', builderImport, `const tree = ${virtualAppTree};`,
    ) },
    "path in parentheses": { "vite.config.ts": routerConfig("virtualRouteConfig: (('./routes.ts'))"), "routes.ts": routesFile },
    "import with the name of the option": {
      "vite.config.ts": routerConfig("virtualRouteConfig: virtualRouteConfig", 'import { virtualRouteConfig } from "./tree";'),
      "tree.ts": `${builderImport}\nexport const virtualRouteConfig = ${virtualAppTree};`,
    },
    ...Object.fromEntries(["\\(", "'"].map((pattern) => [`path after the misread regular expression ${pattern}`, {
      "vite.config.ts": routerConfig(`keep(word) { if (word) /${pattern}/.test(word); },\nvirtualRouteConfig: "./routes.ts"`), "routes.ts": routesFile,
    }])),
    "default export beside a local pattern": {
      "vite.config.ts": routerConfig('virtualRouteConfig: "./routes.ts"'), "routes.ts": `${builderImport}\nconst { env } = process;\nexport default ${virtualAppTree};`,
    },
    "typed object": { "vite.config.ts": routerConfig(`virtualRouteConfig: { type: "root" as const, file: "root.tsx", children: [
      { type: "layout" as const, id: "app", file: "app/shell.tsx", children: [{ type: "route" as const, path: "/dash", file: "app/dash.tsx" }] },
    ] }`) },
    "constant with the exported name of a renamed import": { "vite.config.ts": routerConfig(
      "virtualRouteConfig: tree", builderImport, 'import { tree as base } from "./base";', `const tree = ${virtualAppTree};`,
    ) },
    "option in a type": {
      "vite.config.ts": `${routerConfig('virtualRouteConfig: "./routes.ts"')}\ninterface Options { virtualRouteConfig: string }`, "routes.ts": routesFile,
    },
    "default import": {
      "vite.config.ts": routerConfig("virtualRouteConfig: tree", 'import "dotenv/config";', 'import tree from "./routes";'), "routes.ts": `${builderImport}\nexport default ${virtualAppTree};`,
    },
  })) {
    const model = await scanWhole(await project(context, { ...virtualAppFiles, ...files }));
    // @tanstack/router-generator 1.169.3 makes the same routes of this tree.
    assert.deepEqual(virtualPositions(model), ["/", "/_app => /", "/_app/dash => /dash"], label);
    assert.deepEqual(virtualRelations(model, "parent_route"), ["/_app -> /", "/_app/dash -> /_app"], label);
    assert.deepEqual(virtualRelations(model, "loads"), [
      "/ -> src/routes/root.tsx", "/_app -> src/routes/app/shell.tsx", "/_app/dash -> src/routes/app/dash.tsx",
    ], label);
    // The misread part can hide other options.
    const unread = label.includes("misread") ? [["vite.config.ts", "Some options of the TanStack plugin could not be read from this file"]] : [];
    assert.deepEqual(unreadVirtualRoutes(model), unread, label);
  }
});

test("virtual routes nest as the generator nests them", async (context) => {
  const tree = `rootRoute("root.tsx", [
    index("home.tsx"),
    layout("app", "app/shell.tsx", [route("/dash", "app/dash.tsx"), layout("app/plain.tsx", [route("inner", "inner.tsx")]), layout("admin/shell", "admin.tsx", [route("users", "users.tsx")])]),
    route("/posts", "posts.tsx", [index("posts-home.tsx"), route("$postId", "post.tsx"), route("/(old)", [])]),
    route("/group", [route("/x[.]y", "xy.tsx")]),
    route("/_auth/login", "auth.tsx"),
    route("/(shop)", [route("/cart/(steps)/pay", "pay.tsx")]),
    physical("/legacy", "legacy"),
  ])`;
  const model = await scanWhole(await project(context, {
    "package.json": manifest("virtual"),
    ...virtualRoute("legacy/old.tsx"),
    "vite.config.ts": routerConfig(`routesDirectory: "./src/routes", virtualRouteConfig: ${tree}`, builderImport),
  }));
  // The IDs, URLs and parents that @tanstack/router-generator 1.169.3 writes. `/group` has no file, so its tree leaves it out.
  assert.deepEqual(virtualPositions(model), [
    "/", "/", "/(shop) => /", "/(shop)/cart/(steps)/pay => /cart/pay", "/_app => /", "/_app/_admin/shell => /shell", "/_app/_admin/shell/users => /shell/users", "/_app/_plain => /", "/_app/_plain/inner => /inner", "/_app/dash => /dash",
    "/_auth/login", "/group", "/group/x.y", "/posts", "/posts/", "/posts/$postId", "/posts/(old) => /posts",
  ]);
  assert.deepEqual(virtualRelations(model, "parent_route"), [
    "/ -> /", "/(shop) -> /", "/(shop)/cart/(steps)/pay -> /(shop)", "/_app -> /", "/_app/_admin/shell -> /_app", "/_app/_admin/shell/users -> /_app/_admin/shell", "/_app/_plain -> /_app", "/_app/_plain/inner -> /_app/_plain", "/_app/dash -> /_app",
    "/_auth/login -> /", "/group -> /", "/group/x.y -> /group", "/posts -> /", "/posts/ -> /posts", "/posts/$postId -> /posts", "/posts/(old) -> /posts",
  ]);
  assert.deepEqual(unreadVirtualRoutes(model), []);
});

test("what only running a virtual route config can tell is reported beside the routes that can be read", async (context) => {
  const inConfig = (children: string, ...lines: string[]): string => (
    routerConfig(`virtualRouteConfig: rootRoute("root.tsx", [route("/kept", "app/dash.tsx"), ${children}])`, builderImport, ...lines)
  );
  const message = (subject: string): string => (
    subject.startsWith("mounts") ? `TanStack virtual route config ${subject}` : `TanStack virtual route config has ${subject} that cannot be read without running it`
  );
  for (const [label, { subjects, positions = ["/", "/kept"], ...files }] of Object.entries<{ subjects: string[]; positions?: string[] } & Record<string, unknown>>({
    path: { "vite.config.ts": inConfig("route(PATH, \"a.tsx\")", "declare const PATH: string;"), subjects: ["a path"] },
    file: { "vite.config.ts": inConfig("route(\"/a\", file(), [])", "declare const file: () => string;"), subjects: ["a file"], positions: ["/", "/a", "/kept"] },
    spread: { "vite.config.ts": inConfig("...more", 'import { more } from "./more";'), subjects: ["a list of routes"] },
    "layout file": { "vite.config.ts": inConfig('layout("app.v2", shell)', 'import { shell } from "./files";'), subjects: ["a file"], positions: ["/", "/_app.v2 => /", "/kept"] },
    "layout children": { "vite.config.ts": inConfig("layout(\"app/shell.tsx\", names.map(index))", "const names: string[] = [];"), subjects: ["a list of routes"], positions: ["/", "/_shell => /", "/kept"] },
    "physical outside": { "vite.config.ts": inConfig("physical(\"/admin\", \"../admin\")"), subjects: ["mounts a directory whose files are not read as file routes"] },
    ...Object.fromEntries([
      "withAdmin(virtualRouteConfig)", "withAdmin(virtualRouteConfig, flags)", "withAdmin(flags, virtualRouteConfig, flags)", "merge([virtualRouteConfig, flags])",
      "admin ? virtualRouteConfig : virtualRouteConfig", "admin && virtualRouteConfig",
    ].map((value) => [value, {
      "vite.config.ts": routerConfig(`virtualRouteConfig: ${value}`, 'import { virtualRouteConfig } from "./tree";'),
      "tree.ts": `${builderImport}\nexport const virtualRouteConfig = ${virtualAppTree};`,
      subjects: ["a route"], positions: [],
    }])),
    ...Object.fromEntries(['"./tree.ts" as const', "treePath", "(treePath)"].map((value) => [value, {
      "vite.config.ts": routerConfig(`virtualRouteConfig: ${value}`, 'const treePath = "./tree.ts";'),
      "tree.ts": `${builderImport}\nexport const routes = ${virtualAppTree};`, subjects: ["a route"], positions: [],
    }])),
    "object spread": { "vite.config.ts": inConfig("{ type: \"route\", path: \"/a\", ...more }", "const more = { file: \"a.tsx\" };"), subjects: ["a route"] },
    push: { "vite.config.ts": inConfig("...late", "const late = [];", "if (process.env.ADMIN) late.push(route(\"/admin\", \"a.tsx\"));"), subjects: ["a list of routes"] },
    "ignored mount": { "vite.config.ts": inConfig("physical(\"/legacy\", \"-legacy\")"), subjects: ["mounts a directory whose files are not read as file routes"] },
    assignment: {
      "vite.config.ts": routerConfig("virtualRouteConfig: tree", builderImport, 'const tree = rootRoute("root.tsx", []);', 'tree.children = [route("/admin", "a.tsx")];'),
      subjects: ["a route"], positions: [],
    },
    "shadowed constant": {
      "vite.config.ts": `${builderImport}\nconst tree = ${virtualAppTree};\nexport default () => { const tree = load(); return tanstackRouter({ virtualRouteConfig: tree }); };`,
      subjects: ["a route"], positions: [],
    },
    "constant shadowed by a pattern": {
      "vite.config.ts": `${builderImport}\nconst tree = ${virtualAppTree};\nexport default ({ tree }) => tanstackRouter({ virtualRouteConfig: tree });`,
      subjects: ["a route"], positions: [],
    },
    "export of another file with the name of a constant": {
      "vite.config.ts": routerConfig('virtualRouteConfig: "./routes.ts"'),
      "routes.ts": `${builderImport}\nconst tree = ${virtualAppTree};\nexport { tree as routes } from "./tree";`, subjects: ["an export"], positions: [],
    },
    "preferred export of another file": {
      "vite.config.ts": routerConfig('virtualRouteConfig: "./routes.ts"'),
      "routes.ts": `${builderImport}\nexport { routes } from "./tree";\nexport default ${virtualAppTree};`, subjects: ["an export"], positions: [],
    },
    ...Object.fromEntries([
      'tree.children!.push(route("/admin", "a.tsx"));',
      '(tree.children as object[]).push(route("/admin", "a.tsx"));',
      '(tree.children ??= []).push(route("/admin", "a.tsx"));',
      'tree.children ??= [route("/admin", "a.tsx")];',
    ].map((change) => [change, {
      "vite.config.ts": routerConfig("virtualRouteConfig: tree", builderImport, 'const tree = rootRoute("root.tsx", []);', change),
      subjects: ["a route"], positions: [],
    }])),
    ...Object.fromEntries(['export * from "./tree";', "export const { routes } = trees;"].map((statement) => [statement, {
      "vite.config.ts": routerConfig('virtualRouteConfig: "./routes.ts"'),
      "routes.ts": `${builderImport}\n${statement}\nexport default ${virtualAppTree};`, subjects: ["an export"], positions: [],
    }])),
    ...Object.fromEntries(['late.fill(index("b.tsx"));', "late.copyWithin(0, 1);", 'late["push"](index("b.tsx"));'].map((change) => [change, {
      "vite.config.ts": inConfig("...late", 'const late = [route("/old", "a.tsx")];', change), subjects: ["a list of routes"],
    }])),
    let: { "vite.config.ts": inConfig("...late", "let late = [];"), subjects: ["a list of routes"] },
    map: { "vite.config.ts": inConfig("...names.map((name) => route(name, name))", "const names = [];"), subjects: ["a list of routes"] },
    "other function": { "vite.config.ts": inConfig("make()", "const make = () => index(\"a.tsx\");"), subjects: ["a route"] },
    "other package": { "vite.config.ts": inConfig("page(\"a\", \"a.tsx\")", 'import { route as page } from "elsewhere";'), subjects: ["a route"] },
    "nested root": { "vite.config.ts": inConfig("rootRoute(\"root.tsx\")"), subjects: ["a route"] },
    cycle: { "vite.config.ts": inConfig("...loop", "const loop: any = [route(\"/l\", loop)];"), subjects: ["a list of routes"], positions: ["/", "/kept", "/l"] },
    async: { "vite.config.ts": routerConfig("virtualRouteConfig: await load()"), subjects: ["a route"], positions: [] },
    "missing export": {
      "vite.config.ts": routerConfig('virtualRouteConfig: "./routes.ts"'), "routes.ts": "export const other = 1;", subjects: ["an export"], positions: [],
    },
  })) {
    const model = await scanWhole(await project(context, { ...virtualAppFiles, ...files as Files }));
    assert.deepEqual(virtualPositions(model), positions, label);
    const file = "routes.ts" in files ? "routes.ts" : "vite.config.ts";
    assert.deepEqual(unreadVirtualRoutes(model), subjects.map((subject) => [file, message(subject)]), label);
  }
  for (const options of ['virtualRouteConfig: "./missing.ts"', 'virtualRouteConfig: "./routes.json"', 'virtualRouteConfig: "../../outside.ts"', "virtualRouteConfig: routes"]) {
    const model = await scanWhole(await project(context, {
      ...virtualAppFiles, "routes.json": "{}", "vite.config.ts": routerConfig(options, 'import { routes } from "shared-routes";'),
    }));
    assert.deepEqual(virtualPositions(model), [], options);
    assert.deepEqual(unreadVirtualRoutes(model), [["vite.config.ts", "TanStack virtualRouteConfig does not name a file of this package"]], options);
  }
});

test("the file of a virtual route is looked up in the configured routes directory", async (context) => {
  const model = await scanWhole(await project(context, {
    "package.json": manifest("virtual"),
    "src/pages/root.tsx": rootRoute,
    "root.tsx": "export const notThisOne = 1;",
    "vite.config.ts": routerConfig('routesDirectory: "./src/pages", virtualRouteConfig: rootRoute("root.tsx", [route("/a", "missing.tsx")])', builderImport),
  }));
  assert.deepEqual(virtualRelations(model, "loads"), ["/ -> src/pages/root.tsx", "/a -> undefined"]);
  assert.deepEqual(
    model.sites.filter(({ kind, resolution_status: status }) => kind === "loads" && status === "unresolved").map(({ specifier, reason }) => [specifier, reason]),
    [["missing.tsx", "tanstack_virtual_route_file_not_in_package"]],
  );
});

test("a list of virtual routes can be used in two places, and a package can have two trees", async (context) => {
  const tree = (home: string): string => `rootRoute("root.tsx", [index("${home}"), route("/a", common), route("/b", common), ...common, route("/", [index("root.tsx"), ...common])])`;
  const common = 'const common = [route("/settings", "app/dash.tsx")];';
  const model = await scanWhole(await project(context, {
    ...virtualAppFiles,
    "vite.config.ts": routerConfig(`virtualRouteConfig: ${tree("app/shell.tsx")}`, builderImport, common),
    "router.config.ts": routerConfig(`virtualRouteConfig: ${tree("app/dash.tsx")}`, builderImport, common),
  }));
  const positions = ["/", "/", "/a", "/a/settings", "/b", "/b/settings", "/settings"];
  assert.deepEqual(virtualPositions(model), [...positions, ...positions].sort());
  assert.deepEqual(tanstackDiagnostics(model), []);
});

test("a list of virtual routes can be below a layout and a path with the same ID", async (context) => {
  const model = await scanWhole(await project(context, {
    ...virtualAppFiles,
    "vite.config.ts": routerConfig(
      'virtualRouteConfig: rootRoute("root.tsx", [layout("app", "app/shell.tsx", common), route("/_app", common)])', builderImport, 'const common = [route("/a", "app/dash.tsx")];',
    ),
  }));
  assert.deepEqual(virtualPositions(model), ["/", "/_app", "/_app => /", "/_app/a", "/_app/a => /a"]);
  assert.deepEqual(tanstackDiagnostics(model), []);
});

test("a tree of another package is not followed", async (context) => {
  const model = await scanWhole(await project(context, {
    "package.json": JSON.stringify({ name: "mono", private: true, workspaces: ["apps/*", "packages/*"] }),
    "apps/web/package.json": manifest("web"),
    "apps/web/vite.config.ts": routerConfig("virtualRouteConfig: routes", 'import { routes } from "../../packages/routes/routes";'),
    "packages/routes/package.json": manifest("routes"),
    "packages/routes/routes.ts": `${builderImport}\nexport const routes = ${virtualAppTree};`,
  }));
  assert.deepEqual(virtualPositions(model), []);
  assert.deepEqual(unreadVirtualRoutes(model), [["apps/web/vite.config.ts", "TanStack virtualRouteConfig does not name a file of this package"]]);
});

test("two configs can share a tree, and one config can state several", async (context) => {
  const shared = await scanWhole(await project(context, {
    ...virtualAppFiles,
    "routes.ts": `${builderImport}\nexport const routes = ${virtualAppTree};`,
    "vite.config.ts": routerConfig('virtualRouteConfig: "./routes.ts"'),
    "router.config.ts": routerConfig("virtualRouteConfig: routes", 'import { routes } from "./routes";'),
  }));
  assert.deepEqual(virtualPositions(shared), ["/", "/_app => /", "/_app/dash => /dash"]);
  assert.deepEqual([tanstackDiagnostics(shared), unreadVirtualRoutes(shared)], [[], []]);
  const two = await scanWhole(await project(context, {
    ...virtualAppFiles,
    "a.ts": `${builderImport}\nexport const routes = rootRoute("root.tsx", [route("/a", [])]);`,
    "b.ts": `${builderImport}\nexport const routes = rootRoute("root.tsx", [route("/b", [])]);`,
    // A quote in a regular expression does not hide the rest.
    "vite.config.ts": "const clean = (text) => text.replace(/'/g, ''); const exclude = ['**/*.e2e.ts'];\n"
      + "export default { plugins: [E2E ? tanstackRouter({ virtualRouteConfig: './a.ts' }) : tanstackRouter({ virtualRouteConfig: './b.ts' }),\n"
      + "tanstackRouter({ virtualRouteConfig: { type: 'root', file: 'root.tsx', children: [{ type: 'route', path: '/c' }] } })] };",
  }));
  assert.deepEqual(virtualPositions(two), ["/", "/", "/", "/a", "/b", "/c"]);
  assert.deepEqual(unreadVirtualRoutes(two), []);
});

test("lists that double a tree at every level do not exhaust the worker", async (context) => {
  const lists = Array.from({ length: 40 }, (_, level) => `const l${level + 1} = [route("/a", l${level}), route("/b", l${level}), ...l${level}];`);
  const model = await scanWhole(await project(context, {
    ...virtualAppFiles,
    "vite.config.ts": routerConfig('virtualRouteConfig: rootRoute("root.tsx", [route("/kept", []), ...l40])', builderImport, "const l0 = [];", ...lists),
  }));
  assert.ok(virtualPositions(model).includes("/kept"));
  assert.deepEqual(unreadVirtualRoutes(model), [["vite.config.ts", "TanStack virtual route config states more routes than are read"]]);
});

test("a chain of lists that is too deep to read leaves the other routes", async (context) => {
  const lists = Array.from({ length: 8_000 }, (_, level) => `const l${level + 1} = [...l${level}];`);
  const model = await scanWhole(await project(context, {
    ...virtualAppFiles,
    "vite.config.ts": routerConfig('virtualRouteConfig: rootRoute("root.tsx", [...l8000, route("/kept", [])])', builderImport, "const l0 = [];", ...lists),
  }));
  assert.deepEqual(virtualPositions(model), ["/", "/kept"]);
  assert.deepEqual(unreadVirtualRoutes(model), [["vite.config.ts", "TanStack virtual route config nests its routes deeper than is read"]]);
});

test("a config that only names the option as a string leaves the base path of the code routes", async (context) => {
  const model = await scanWhole(await project(context, {
    ...codeRoutesOf('const aboutRoute = createRoute({ getParentRoute: () => rootRoute, path: "about" });', 'createRouter({ routeTree: rootRoute.addChildren([aboutRoute]), basepath: "/base" });'),
    "vite.config.ts": 'const known = ["virtualRouteConfig", "routesDirectory"];',
  }));
  assert.deepEqual(codeRoutePositions(model), ["/base/about"]);
  assert.deepEqual(unreadVirtualRoutes(model), []);
});

test("a config that ends before the value of virtualRouteConfig leaves the file routes", async (context) => {
  const model = await scanWhole(await project(context, { ...virtualAppFiles, "vite.config.ts": "export default { plugins: [tanstackRouter({ virtualRouteConfig:" }));
  assert.deepEqual(virtualPositions(model), []);
  assert.ok(model.nodes.some(({ properties }) => properties.route_id === "/_app/dash"));
});

test("the file of a virtual route is not taken from another package", async (context) => {
  const nested = await scanWhole(await project(context, { ...virtualAppFiles, "src/routes/app/package.json": manifest("nested"), "vite.config.ts": routerConfig(`virtualRouteConfig: ${virtualAppTree}`, builderImport) }));
  assert.deepEqual(virtualRelations(nested, "loads"), ["/ -> src/routes/root.tsx", "/_app -> undefined", "/_app/dash -> undefined"]);
});

test("virtual routes belong to the unit of the file that holds their tree", async (context) => {
  const root = await project(context, {
    ...virtualAppFiles,
    "routes.ts": `${builderImport}\nexport const routes = ${virtualAppTree};`,
    "vite.config.ts": routerConfig('virtualRouteConfig: "./routes.ts", basepath: "/base"'),
  });
  const whole = await scanWhole(root);
  const units = await scanUnits(root, "semantic", 1);
  assert.equal(units.length, 4);
  const owners = units.filter((unit) => virtualPositions(unit).length > 0);
  assert.deepEqual(owners.map((unit) => unit.files.some((file) => file.path === "routes.ts")), [true]);
  assert.deepEqual(virtualPositions(whole), ["/_app => /base", "/_app/dash => /base/dash", "/base"]);
  assert.deepEqual(virtualPositions(owners[0]!), virtualPositions(whole));
  for (const kind of ["parent_route", "loads"]) assert.deepEqual(virtualRelations(owners[0]!, kind), virtualRelations(whole, kind), kind);
  assert.deepEqual(owners[0]!.sites.filter(({ kind }) => kind === "loads").map(({ resolution_status: status }) => status), ["resolved", "resolved", "resolved"]);
});

test("the root file and __virtual.ts have the URLs that the generated tree has", async (context) => {
  const model = await scanWhole(await project(context, {
    ...virtualAppFiles,
    "src/routes/mount/__virtual.ts": 'import { defineVirtualSubtreeConfig, index } from "@tanstack/virtual-file-routes"; export default defineVirtualSubtreeConfig([index("home.tsx")]);',
    "src/routes/mount/home.tsx": fileRoute("/mount/"),
    "src/routeTree.gen.ts": "interface FileRoutesByFullPath {} const paths = [{ fullPath: '/' }, { fullPath: '/dash' }, { fullPath: '/mount/' }];",
  }));
  const files = model.nodes.filter(({ kind, properties }) => kind === "route" && properties.generated_tree_corroborated !== undefined);
  assert.deepEqual(files.map(({ properties }) => `${properties.source_path} ${properties.route_pattern}`).sort(), [
    "src/routes/app/dash.tsx /dash", "src/routes/app/shell.tsx /", "src/routes/mount/home.tsx /mount/", "src/routes/root.tsx /",
  ]);
  assert.deepEqual(tanstackDiagnostics(model), []);
});

test("the config of another bundler matters only to a package with TanStack", async (context) => {
  const files = { "package.json": '{"name":"plain","private":true}', "src/index.ts": "export {};", "rspack.config.js": "export default { plugins: [] };" };
  const model = await scanWhole(await project(context, files));
  assert.deepEqual(model.diagnostics.filter(({ code }) => code.startsWith("web.static_config")), []);
});

test("a navigation to a virtual route has the file route as its only target", async (context) => {
  const model = await scanWhole(await project(context, {
    ...virtualAppFiles,
    "src/nav.tsx": 'import { useNavigate } from "@tanstack/react-router"; export function Nav() { const go = useNavigate(); go({ to: "/dash" }); go({ to: "/group" }); go({ to: "/" }); go({ to: "/late" }); }',
    "src/home.tsx": "export const element = null;",
    "src/routeTree.gen.ts": 'export interface FileRoutesByFullPath { "/base/late": typeof LateRoute }\nconst LateRoute = { fullPath: "/late" };',
    "rsbuild.config.ts": routerConfig('virtualRouteConfig: rootRoute("root.tsx", [layout("app", "app/shell.tsx", [route("/dash", "app/dash.tsx")]), route("/group", [route("/(part)", [])]), index("../home.tsx"), route("/late", "../home.tsx")]), basepath: "/base"', builderImport),
    "src/api.ts": 'export const api = { basePath: "/api" };',
  }));
  assert.deepEqual(model.sites.filter(({ kind }) => kind === "navigates_to").map(({ specifier, resolution_status: status }) => [specifier, status]).sort(), [
    // The root, the layout and the index have the URL `/`. A file outside the routes directory has no file route.
    // The generated tree has `/late` and leaves out `/group`, which has no file.
    ["/", "candidates"], ["/dash", "resolved"], ["/group", "unresolved"], ["/late", "resolved"],
  ]);
  assert.ok(model.edges.some((edge) => edge.kind === "navigates_to" && model.nodes.some(({ id, properties }) => (
    id === edge.target && properties.route_kind === "tanstack-virtual-route" && properties.route_pattern === "/base"
  ))));
});

/** The URLs of the file routes, and what is reported about the options of the router. */
function routerBase(model: ScanModel): { urls: unknown[]; reports: string[] } {
  return {
    urls: [...new Set(model.nodes.filter(({ kind, properties }) => kind === "route" && properties.generated_tree_corroborated !== undefined)
      .map(({ properties }) => properties.route_pattern))].sort(),
    reports: model.diagnostics.filter(({ code, message }) => code === "web.static_config_unresolved" && message.startsWith("TanStack router "))
      .map(({ path: file, message }) => `${file}: ${message}`),
  };
}

const baseApp = (files: Files): Files => ({
  "package.json": manifest("app"), "src/routes/__root.tsx": rootRoute, "src/routes/about.tsx": fileRoute("/about"), ...files,
});
const routerFile = (options: string, before = ""): string => (
  `import { createRouter as createTanStackRouter } from "@tanstack/react-router"; import { routeTree } from "./routeTree.gen"; ${before}
  export function createRouter() { return createTanStackRouter(${options}); }`
);

test("file routes get the base path that the source gives to the router", async (context) => {
  const stated = [
    routerFile('{ basepath: "/app", ...(isDev ? { defaultPreload: "intent" } : {}), get context() { return {}; } }'),
    routerFile('{ routeTree, basepath: "/app" }'),
    routerFile("options", 'const base = { basepath: "app/" as const }; const options = { routeTree, ...base };'),
    'import { createRouter, type Register } from "@tanstack/react-router"; export const router = createRouter<Tree, Array<string>>({ basepath: "/app" });',
    'import { Router } from "@tanstack/react-router"; export const router = new Router({ basepath: "/app" }), other = new Router({ basepath: "app/" });',
  ];
  for (const source of stated) {
    assert.deepEqual(routerBase(await scanWhole(await project(context, baseApp({ "src/router.tsx": source })))), { urls: ["/app", "/app/about"], reports: [] });
  }
});

test("the base path of the router of the app wins over a config, and over routers of tests and other libraries", async (context) => {
  const config = await scanWhole(await project(context, baseApp({
    "vite.config.ts": 'export default { basepath: "/config" };', "src/router.tsx": routerFile('{ routeTree, basepath: "/app" }'),
  })));
  assert.deepEqual(routerBase(config), { urls: ["/app", "/app/about"], reports: [] });
  const tested = await scanWhole(await project(context, baseApp({
    "src/router.tsx": routerFile('{ routeTree, basepath: "/app" }'),
    "src/router.test.tsx": routerFile('{ routeTree, basepath: "/test" }'),
    "src/test/render.tsx": routerFile("{ routeTree }"),
    "src/server.ts": 'import type { Router } from "@tanstack/react-router"; import express from "express"; export const api = express.Router();',
    "src/trpc.ts": 'import { createRouter } from "./server"; export const api = createRouter({ basepath: "/api" });',
  })));
  assert.deepEqual(routerBase(tested), { urls: ["/app", "/app/about"], reports: [] });
});

test("a base path that the source does not settle is reported", async (context) => {
  const unread = ["src/router.tsx: TanStack router basepath is not a static string literal"];
  const cases: Array<[Files, string[]]> = [
    [{ "src/router.tsx": routerFile("{ routeTree, ...shared }", 'import { shared } from "./shared";') }, unread],
    [{ "src/router.tsx": routerFile('{ basepath: "/app", ...shared }', 'import { shared } from "./shared";') }, unread],
    [{ "src/router.tsx": routerFile("{ basepath: location.pathname }"), "vite.config.ts": 'export default { basepath: "/config" };' }, unread],
    [{ "src/router.tsx": routerFile("{ routeTree, basepath: import.meta.env.BASE_URL }") }, unread],
    [
      { "src/a.tsx": routerFile('{ routeTree, basepath: "/a" }'), "src/b.tsx": routerFile("{ routeTree }") },
      ["src/b.tsx: TanStack router basepath differs between the routers of the package"],
    ],
    [{ "src/router.tsx": routerFile("{ routeTree, rewrite: { input: ({ url }) => url } }") }, ["src/router.tsx: TanStack router rewrite changes the URLs in a way that only running it can tell"]],
  ];
  for (const [files, reports] of cases) {
    assert.deepEqual(routerBase(await scanWhole(await project(context, baseApp(files)))), { urls: ["/", "/about"], reports });
  }
});

test("each unit of a split package finds the base path of the router", async (context) => {
  const root = await project(context, baseApp({ "src/router.tsx": routerFile('{ routeTree, basepath: "/app" }') }));
  const models = await scanUnits(root, "semantic", 1);
  assert.deepEqual(models.flatMap((model) => routerBase(model).urls).sort(), ["/app", "/app", "/app/about"]);
});
