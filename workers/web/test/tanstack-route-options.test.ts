import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { parseAnalysisUnitRequest } from "../src/analysis-unit";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";
import type { DependencySite, ScanModel } from "../src/types";

type Files = Readonly<Record<string, string>>;

const OPTION_KINDS = ["renders", "loads", "before_load"];

async function project(context: TestContext, files: Files, dependencies: Files = {}): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-tanstack-options-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const manifest = JSON.stringify({ name: "app", private: true, dependencies: { "@tanstack/react-router": "1.172.1", react: "19.3.1", ...dependencies } });
  for (const [relative, source] of Object.entries({ "package.json": manifest, ...files })) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return root;
}

const scanWhole = async (root: string): Promise<ScanModel> => scan(root, await walkFiles(root));

/** Scans each source as a unit of its own. */
async function scanSplit(root: string): Promise<ScanModel[]> {
  const files = await walkFiles(root);
  const sources = files.map((file) => path.relative(root, file)).filter((file) => /\.tsx?$/u.test(file)).sort();
  return Promise.all(sources.map((source, index) => scan(root, files, [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:split", adapter: "web", unit_root: ".",
    source_paths: [source], context_paths: sources, auxiliary_paths: [], stage: "semantic",
    chunk_id: `chunk-${index}`, chunk_index: index, chunk_count: sources.length, context_fingerprint: "a".repeat(64),
  }))));
}

const isOption = ({ kind, evidence }: DependencySite): boolean => OPTION_KINDS.includes(kind) && evidence[0]?.kind === "semantic";

/** `option kind -> target`, or the reason without a target. */
function optionRelations(...models: ScanModel[]): string[] {
  return models.flatMap(({ nodes, sites }) => {
    const names = new Map(nodes.map((node) => [node.id, node.kind === "file" ? String(node.locator) : node.display_name]));
    return sites.filter(isOption).map(({ kind, evidence, reason, target_ids: targets }) => (
      `${String(evidence[0]?.properties?.occurrence_kind).replace("tanstack_", "")} ${kind} -> ${reason ?? targets.map((id) => names.get(id)).join()}`
    ));
  }).sort();
}

const route = (imports: string, options: string, rest = ""): string => [
  'import { createFileRoute } from "@tanstack/react-router";', imports,
  `export const Route = createFileRoute("/about")({ ${options} });`, rest,
].join("\n");

const parts: Files = {
  "src/hero.tsx": "export function Hero() { return null; }\nexport default function Page() { return null; }\nexport function List() { return null; }",
  "src/index.ts": 'export { Hero as Banner } from "./hero";',
  "src/api.ts": "export async function fetchHome() { return 1; }\nexport function guard() {}\nexport const start = () => 1;",
};

test("a route is linked to components and functions of other files, also when another unit has them", async (context) => {
  const root = await project(context, {
    ...parts,
    "src/routes/about.tsx": route(
      'import Page from "../hero"; import { Banner } from "../index"; import { fetchHome as load, guard, start } from "../api";',
      "component: Page, errorComponent: Banner, loader: load, beforeLoad: guard, context: start",
    ),
  });
  const expected = [
    "before_load before_load -> guard", "context loads -> start", "loader loads -> fetchHome",
    "route_component renders -> Page", "route_error_component renders -> Hero",
  ];
  const whole = await scanWhole(root);
  assert.deepEqual(optionRelations(whole), expected);
  const units = await scanSplit(root);
  // The contract of a component needs its file, which another unit has.
  assert.deepEqual(optionRelations(...units), [
    ...expected.slice(0, 3),
    "route_component renders -> tanstack_route_component_in_another_unit",
    "route_error_component renders -> tanstack_route_component_in_another_unit",
  ]);
  assert.deepEqual([whole, ...units].flatMap(({ diagnostics }) => diagnostics.filter(({ code }) => code.includes("discarded"))), []);
});

test("every component option of a route is a relation that tells the options apart", async (context) => {
  const model = await scanWhole(await project(context, {
    "src/routes/__root.tsx": [
      'import { createRootRoute } from "@tanstack/react-router";',
      "export const Route = createRootRoute({ component: Same, shellComponent: Shell, notFoundComponent: Same, errorComponent: Same, pendingComponent: Same });",
      "function Same() { return null; }", "function Shell() { return null; }",
    ].join("\n"),
  }));
  assert.deepEqual(optionRelations(model), [
    "route_component renders -> Same", "route_error_component renders -> Same", "route_not_found_component renders -> Same",
    "route_pending_component renders -> Same", "route_shell_component renders -> Shell",
  ]);
  const conditions = model.sites.filter(isOption).map(({ condition }) => JSON.stringify(condition));
  assert.equal(new Set(conditions).size, 5);
});

test("a loader can be an object or a method", async (context) => {
  for (const [loader, target] of [
    ['loader: { handler: fetchHome, staleReloadMode: "blocking" }', "fetchHome"],
    ["loader: { handler() { return 1; } }", "handler"],
    ["loader() { return 1; }", "loader"],
    ["loader: () => fetchHome()", "anonymous function"],
    ["loader: { ...shared }", "tanstack_route_hook_definition_unresolved"],
    ["loader: (fetchHome as () => unknown)", "fetchHome"],
    ["loader: { handler: fetchHome, ...shared }", "tanstack_route_hook_definition_unresolved"],
    ["loader: { handler() { return 1; }, [key]: fetchHome }", "tanstack_route_hook_definition_unresolved"],
    ["loader: { handler: fetchHome, ...{ gcTime: 0 } }", "fetchHome"],
    ["loader: { ...shared, handler: fetchHome }", "fetchHome"],
  ] as const) {
    const model = await scanWhole(await project(context, { ...parts, "src/routes/about.tsx": route('import { fetchHome } from "../api";', loader) }));
    assert.deepEqual(optionRelations(model), [`loader loads -> ${target}`], loader);
  }
});

test("a function without a name stands for the components that it renders", async (context) => {
  for (const [component, targets] of [
    ["() => <Hero />", ["Hero"]],
    ["() => <section><Hero /><Hero /><Outlet /><List>text</List></section>", ["Hero", "List"]],
    ["function () { return <Hero />; }", ["Hero"]],
    ["() => <Local />", ["Local"]],
    ["() => <main />", []],
    ["() => <Theme.Provider><Hero /></Theme.Provider>", ["Hero"]],
    ["() => <Pages.Hero />", ["tanstack_route_component_definition_unresolved"]],
    ["() => <>{icons.map((Hero) => <Hero />)}<Hero /><Hero /></>", ["Hero", "tanstack_route_component_definition_unresolved"]],
    ["() => <><Hero /><Hero />{icons.map((Hero) => <><Hero /><Hero /></>)}</>", ["Hero", "tanstack_route_component_definition_unresolved"]],
    ["() => <Gone />", ["tanstack_route_component_definition_unresolved"]],
  ] as const) {
    const model = await scanWhole(await project(context, {
      ...parts,
      "src/theme.ts": "export const Theme = { Provider: () => null };",
      "src/routes/about.tsx": route(
        'import { Hero, List } from "../hero"; import { Outlet } from "@tanstack/react-router"; import { Gone } from "../gone"; import { Theme } from "../theme"; import * as Pages from "../hero";',
        `component: ${component}`, "function Local() { return null; }",
      ),
    }));
    assert.deepEqual(optionRelations(model), targets.map((target) => `route_component renders -> ${target}`), component);
  }
});

test("an option without one definition is recorded as unresolved, and never leads to the file of the route", async (context) => {
  const model = await scanWhole(await project(context, {
    ...parts,
    "src/routes/about.tsx": route(
      'import { Outlet } from "@tanstack/react-router"; import { missing } from "../api"; import { load } from "../gone";',
      "component: Outlet, shellComponent: missing, pendingComponent: wrap(Outlet), errorComponent: false, notFoundComponent: undefined, loader: missing, context: load, beforeLoad: wrap(load)",
      "function wrap<Value>(value: Value): Value { return value; }",
    ),
  }));
  assert.deepEqual(optionRelations(model), [
    "before_load before_load -> tanstack_route_hook_definition_unresolved",
    "context loads -> tanstack_route_hook_definition_unresolved",
    "loader loads -> tanstack_route_hook_definition_unresolved",
    "route_pending_component renders -> tanstack_route_component_definition_unresolved",
    "route_shell_component renders -> tanstack_route_component_definition_unresolved",
  ]);
});

test("an option that a later item can replace is recorded as unresolved", async (context) => {
  const unresolved = "tanstack_route_component_definition_unresolved";
  for (const [options, target] of [
    ["errorComponent: Hero, ...shared", unresolved],
    ["errorComponent: Hero, [key]: List", unresolved],
    ["errorComponent: Hero, [key]() { return <List />; }", unresolved],
    ["errorComponent: Hero, get [key]() { return null; }", unresolved],
    ["errorComponent: Hero, ...{ errorComponent: List }", unresolved],
    ["errorComponent() { return null; }, ...shared", unresolved],
    ["errorComponent: Hero, ...{ ssr: false }", "Hero"],
    ["...shared, errorComponent: Hero", "Hero"],
    ["errorComponent: Hero, ...shared, errorComponent: List", "List"],
    ["...shared", null],
  ] as const) {
    const model = await scanWhole(await project(context, { ...parts, "src/routes/about.tsx": route('import { Hero, List } from "../hero"; import { key, shared } from "../shared";', options) }));
    assert.deepEqual(optionRelations(model), target === null ? [] : [`route_error_component renders -> ${target}`], options);
  }
});

test("a name of the route file wins over a method with the same name", async (context) => {
  const model = await scanWhole(await project(context, {
    "src/routes/about.tsx": route("const api = { load() {} };", "loader: load", "async function load() { return api; }"),
  }));
  const [site] = model.sites.filter(isOption);
  const target = model.nodes.find(({ id }) => id === site?.target_ids[0]);
  assert.equal(target?.properties.symbol_kind ?? (target?.properties.canonical_identity as Record<string, unknown> | undefined)?.symbol_kind, "function");
});

test("a class can be a component, but not a loader", async (context) => {
  const model = await scanWhole(await project(context, {
    "src/boundary.tsx": "export class Boundary { render() { return null; } }",
    "src/routes/about.tsx": route(
      'import { Boundary } from "../boundary";',
      "component: () => <Boundary />, errorComponent: Boundary, pendingComponent: Pending, loader: Boundary",
      "class Pending { render() { return null; } }",
    ),
  }));
  assert.deepEqual(optionRelations(model), [
    "loader loads -> tanstack_route_hook_definition_unresolved",
    "route_component renders -> Boundary", "route_error_component renders -> Boundary", "route_pending_component renders -> Pending",
  ]);
});

test("an imported name leads to the JavaScript that Vite loads", async (context) => {
  const root = await project(context, {
    "src/hero.js": "export function Hero() { return null; }",
    "src/hero.d.ts": "export declare function Hero(): null;",
    "src/api.mjs": "export function load() { return 1; }\nexport function check() {}",
    "src/index.ts": 'export { check } from "./api";',
    "src/routes/about.tsx": route('import { Hero } from "../hero"; import { load } from "../api"; import { check } from "../index";', "component: Hero, loader: load, beforeLoad: check"),
  });
  const model = await scanWhole(root);
  const files = new Map(model.nodes.map(({ id, properties }) => [id, properties.source_path]));
  const targets = model.sites.filter(isOption).flatMap(({ target_ids: ids }) => ids.map((id) => files.get(id)));
  assert.deepEqual(targets.sort(), ["src/api.mjs", "src/api.mjs", "src/hero.js"]);
  // Another unit has the JavaScript, and the declaration file is not taken in its place.
  assert.deepEqual(optionRelations(...await scanSplit(root)), [
    "before_load before_load -> tanstack_route_hook_definition_unresolved",
    "loader loads -> tanstack_route_hook_definition_unresolved", "route_component renders -> tanstack_route_component_definition_unresolved",
  ]);
});

test("the caller of a server function does not depend on how the scan is split", async (context) => {
  const start = 'import { createServerFn } from "@tanstack/react-start"; export const getPosts = createServerFn().handler(async () => 1);';
  const file = (id: string, imports: string, options: string, rest: string): string => (
    `import { createFileRoute } from "@tanstack/react-router"; ${imports}\nexport const Route = createFileRoute("${id}")({ ${options} });\n${rest}`
  );
  const root = await project(context, {
    "src/routes/a.tsx": file("/a", 'import { getPosts } from "../posts";', "component: Own", "export function Shared() { getPosts(); return null; }\nfunction Own() { getPosts(); return null; }"),
    "src/routes/b.tsx": file("/b", 'import { Shared } from "./a";', "component: Shared", ""),
    "src/posts.ts": start,
  }, { "@tanstack/react-start": "1.172.1" });
  const model = await scanWhole(root);
  const kinds = new Map(model.nodes.map(({ id, kind }) => [id, kind]));
  const callers = model.edges.filter(({ kind }) => kind === "rpc_call").map(({ source }) => kinds.get(source));
  // The unit of `a.tsx` cannot know that `b.tsx` renders `Shared`.
  assert.deepEqual(callers.sort(), ["component", "route"]);
});
