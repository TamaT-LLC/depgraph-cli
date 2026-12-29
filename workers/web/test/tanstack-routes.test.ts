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
    // This file only adds an option, and there is no main file.
    "src/routes/terms.component.tsx": "export const component = () => null;",
    "src/routes/terms.child.tsx": fileRoute("/terms/child"),
  });
  assert.deepEqual(parentFiles([await scanWhole(root)], true), [
    "src/routes/_shell.tsx -> src/routes/__root.tsx",
    "src/routes/_shell/users.index.tsx -> src/routes/_shell/users.route.tsx",
    "src/routes/_shell/users.route.tsx -> src/routes/_shell.tsx",
    "src/routes/terms.child.tsx -> src/routes/terms.component.tsx",
    "src/routes/terms.component.tsx -> src/routes/__root.tsx",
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
  for (const [expression, rest] of [["/`/", ""], ["/\\/*$/", ""], ["/\\/*$/", "\n/** The page. */"], ["/[ /*]/", "\n/** The page. */"], ["/`/.test(name) || `\n/* /index.html 200\n`", "\n/** The page. */"]] as const) {
    const misread = `function f(x) { if (x) ${expression}.test(x) }\n${fileRoute("/posts")}${rest}`;
    assert.deepEqual(parentFiles([await scanWhole(await project(context, { ...base, "src/routes/screens/list.tsx": misread }))], false), parents);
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
    // The index comes first, and its parent is the layout with which it shares a node.
    "src/routes/posts/_d/index.tsx": "export const Route = declare();",
    "src/routes/posts/_d/route.tsx": "export const Route = declare();",
  });
  // The core rejects one edge with two pieces of evidence.
  const units = await scanUnits(root, "syntax", 1);
  const edges = units.flatMap((unit) => unit.edges).filter((edge) => edge.kind === "parent_route");
  assert.deepEqual(edges.map((edge) => edge.evidence[0]?.path), [
    "src/routes/posts.tsx", "src/routes/posts/(b)/new.tsx", "src/routes/posts/_d/route.tsx",
  ]);
  // A unit emits its own route and the parent of that route, and no route of another unit.
  assert.deepEqual(units.map((unit) => unit.nodes.filter((node) => node.kind === "route").length), [1, 2, 1, 2, 1, 1, 2]);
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

  // The router has plugins for other bundlers too.
  for (const config of ["rsbuild.config.ts", "vite.config.prod.ts"]) {
    const configured = await project(context, { ...files, [config]: `export default ${tree};` });
    assert.deepEqual(detectedRoutes(await scanWhole(configured), ["tanstack-router"], config), [
      ...expected, "tanstack-router tanstack-virtual-root-route /", "tanstack-router tanstack-virtual-route /ghost",
    ].sort());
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
