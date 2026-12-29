import assert from "node:assert/strict";
import { test } from "node:test";
import { readPluginSettings } from "../src/tanstack-plugin-settings";
import { readExportedTanStackRoute } from "../src/tanstack-route-source";

const read = (source: string): readonly [string, string | null] | null | undefined => {
  const route = readExportedTanStackRoute(source, true);
  return route ? [route.factory, route.literal?.value ?? null] : route;
};

test("the exported route is read from its own declaration", () => {
  const cases: ReadonlyArray<readonly [string, string, ReturnType<typeof read>]> = [
    ["literal", 'export const Route = createFileRoute("/posts")({});', ["createFileRoute", "/posts"]],
    ["template literal", "export const Route = createFileRoute(`/posts`)({});", ["createFileRoute", "/posts"]],
    ["constant", "export const Route = createFileRoute(POSTS)({});", ["createFileRoute", null]],
    ["class", 'export const Route = new FileRoute("/posts").createRoute({});', ["FileRoute", "/posts"]],
    ["renamed export", "const posts$ = createFileRoute('/posts')({}); export { helper, posts$ as Route };", ["createFileRoute", "/posts"]],
    ["export before the declaration", "export { Route }; const Route = createRootRoute();", ["createRootRoute", null]],
    ["type annotation", "export const Route: Root<{ user: string; org: string }> = createRootRouteWithContext<{ a: string }>()({});", ["createRootRouteWithContext", null]],
    ["server route", 'export const ServerRoute = createServerFileRoute("/api").methods({});', ["createServerFileRoute", "/api"]],
    ["both halves", 'export const ServerRoute = createServerFileRoute("/a"); export const Route = createFileRoute("/b")({});', ["createFileRoute", "/b"]],
    ["comments and strings", [
      '// export const Route = createRoute({ path: "old" });',
      "const text = 'export const Route = createRootRoute()';",
      'export const Route = /* createRoute( */ createFileRoute("/new")({});',
    ].join("\n"), ["createFileRoute", "/new"]],
    ["inner variable", [
      "function Preview() { const Route = createRoute({}); return <Page>{Route}</Page>; }",
      'export const Route = createFileRoute("/new")({ component: Preview });',
    ].join("\n"), ["createFileRoute", "/new"]],
    ["later variable", 'export const size = 20, Route = createRootRoute();', ["createRootRoute", null]],
    ["regular expression with a bracket", [
      "function f(x) { if (x) /\\(/.test(x) }",
      'export const Route = createFileRoute("/a")({});',
    ].join("\n"), ["createFileRoute", "/a"]],
  ];
  for (const [name, source, expected] of cases) assert.deepEqual(read(source), expected, name);
});

test("a file without an exported route has none", () => {
  const cases: Readonly<Record<string, string>> = {
    empty: "",
    "local variable": 'const Route = createFileRoute("/posts")({});',
    "nested declaration": 'function build() { const Route = createFileRoute("/posts")({}); }',
    "other export": "export const pageSize = 20; export default pageSize;",
    "type argument": "export const cache: Map<string, Route> = new Map();",
    type: "export type Route = string; export interface ServerRoute {}",
    "type-only member": "type Route = string; export { type Route };",
    "type-only list": "type Route = string; export type { Route };",
    "re-export": 'export { Route } from "./posts"; export * from "./users";',
    "property and parameter": "export const parts = { a, Route: Foo }, f = (a, Route = Foo) => a;",
    comment: "// export const Route = createRootRoute();",
    "unfinished export": "export const",
  };
  for (const [name, source] of Object.entries(cases)) assert.equal(read(source), null, name);
});

test("an exported route that its declaration does not create is unknown", () => {
  const route = 'createFileRoute("/a")({})';
  const cases: Readonly<Record<string, string>> = {
    "other function": "export const Route = declare();",
    "route of another variable": `const base = ${route}; export const Route = base;`,
    "parent of another route": "const root = createRootRoute(); export const Route = declare({ parent: root });",
    "next statement": "export const Route = base\nregister(createRootRoute())",
    "wrapped route": `export const Route = withAuth(${route});`,
    import: 'import { Route } from "./a"; export { Route };',
    "variable of a function": `function build() { const Route = createRoute({}); } const Route = ${route}; export { Route };`,
  };
  for (const [name, source] of Object.entries(cases)) assert.equal(read(source), undefined, name);
});

test("reads a string setting only where the config gives it to the plugin", () => {
  const plugin = (options: string): string => `export default { plugins: [tanstackRouter(${options})] };`;
  for (const [source, expected] of [
    [plugin('{ dir: "a" }'), "a"], [plugin("{ 'dir': 'a', }"), "a"], [plugin("{ dir: `a` }"), "a"], [plugin('{ dir: "a" as const }'), "a"],
    [plugin("{ dir }"), null], [plugin("{ a: { b: [1] }, dir, c: f({}) }"), null], [plugin('{ dir: base + "a" }'), null],
    [plugin('{ dir: "a" + base }'), null], [plugin("{ dir: `${base}/a` }"), null], [plugin('{ dirs: "a", option: "dir" }'), undefined],
    [`// dir: "a"\n${plugin("{}")}`, undefined], [`const log = (dir: string) => dir; const { dir } = base; watch({ dir }); ${plugin("")}`, undefined],
    [`const other = { dir: "b" }; ${plugin('{ dir: "a" }')}`, "a"], [`const options = { dir: "a" }; ${plugin("options")}`, "a"], [`const options = { dir: "a" }; ${plugin("{ ...options }")}`, "a"],
    [`const router = { dir: "a" }; ${plugin("{ router }")}`, "a"], [`const options = { dir: "a" }; ${plugin("{ router: options }")}`, "a"],
    [`const shared = { dir: "b" }; ${plugin('{ ...shared, dir: "a" }')}`, "a"], [`const shared = { dir: "b" }; ${plugin("{ ...shared, dir: dir() }")}`, null],
    [`const options = { dir: "a" }; ${plugin("options")}; Array.from([])`, "a"],
    [`function tanstackRouterPlugin() { return tanstackRouter({ dir: "a" }); }`, "a"], [`test ? tanstackRouter() : tanstackStart({ router: { dir: "a" } });`, "a"], [`tanstackStart({ dir: "a" });`, undefined],
    [`${plugin("{ header: [...header], nested: { ...nested } }")}; docs({ dir: "b" })`, undefined], [`${plugin("{ router: { ...shared } }")}; const shared = { dir: "a" };`, "a"],
    [`interface Options { dir: string } const options: Options = { dir: "a" }; ${plugin("options")}`, "a"],
    [`import { options } from "./options"; ${plugin("options")}; docs({ dir: "b" })`, undefined], [`import { options } from "./options"; ${plugin('{ dir: "a", ...options }')}; docs({ dir: "b" })`, "a"],
    [`const shared = { dir: "b" }; ${plugin('{ dir: "a", ...shared }')}`, "b"], [`const shared = {}; ${plugin('{ dir: "a", ...shared }')}`, "a"], [plugin('test ? { dir: "a" } : { dir: "b" }'), undefined],
    [`import { base } from "./base"; const local = { dir: "a" }; ${plugin("{ ...base, ...local }")}`, "a"], [`import { merge } from "./merge"; const local = { dir: "a" }; ${plugin("merge(local)")}`, undefined],
    [`import { router } from "./options"; ${plugin("{ router }")}; docs({ dir: "b" })`, undefined], [`docs({ dir: "b" }); ${plugin('{ dir: "a", router: { ...shared } }')}`, "a"],
    [`${plugin("{ ...(isTest ? { other: 1 } : {}) }")}; docs({ dir: "b" })`, undefined], [`const shared = { dir: "a" }; ${plugin("{ ...(isApp && shared) }")}; docs({ dir: "b" })`, undefined], [`const shared = { dir: "a" }; ${plugin("{ ...(shared ?? {}) }")}`, undefined],
    [`const shared = { router: { dir: "b" } }; ${plugin('{ router: { dir: "a" }, ...shared }')}`, "b"], [`import { load } from "./load"; ${plugin("load()")}; docs({ dir: "b" })`, undefined],
    [`const admin = { dir: "a" }; const web = { dir: "b" }; ${plugin("web")}`, "b"], [`const base = { dir: "a" }; const options = { ...base, dir: "b" }; ${plugin("options")}`, "b"],
    [`const base = { dir: "a" }; const options: Options = { ...base }; ${plugin("{ router: options }")}; docs({ dir: "b" })`, "a"], [`const options = { target: "react" }; ${plugin("options")}; docs({ dir: "b" })`, undefined],
    [`import { merge } from "./merge"; const local = { dir: "a" }; ${plugin("{ ...merge(local) }")}`, undefined], [`const options = () => ({ dir: "a" }); ${plugin("options()")}`, undefined], [`tanstackRouter(options); tanstackRouter({ dir: "b" });`, undefined],
    ['[tanstackRouterCodeSplitter(), tanstackRouterGenerator({ dir: "a" })]', "a"],
    [`tanstackRouter({ dir: "a" }); tanstackRouter({ dir: "b" });`, "a"], [`tanstackRouter({ other: "a" }); tanstackRouter({ dir: "b" });`, undefined],
    [`const options = { dir }; ${plugin("options")}`, null], [`import { shared, dir } from "./paths"; ${plugin("shared")}`, undefined], ["import { tanstackStart as", undefined], [`const options = {}; ${plugin("options")}`, undefined],
    [plugin('test ? { dir: "a" } : {}'), undefined], [plugin('merge({ dir: "a" })'), undefined], [plugin('{ ...(test ? { dir: "b" } : {}), dir: "a" }'), "a"],
    [plugin('{ router: test ? { dir: "a" } : {} }'), undefined], [plugin('{ ...(test && { router: { dir: "b" } }), router: { dir: "a" } }'), "a"], [plugin('{ target: test ? dir : "b" }'), undefined],
    [plugin('{ ...{ dir: "a" } }'), "a"], [plugin('{ dir: "b", ...{ dir: "a" } }'), "a"], [plugin('({ dir: "a" })'), "a"], [plugin('() => ({ dir: "a" })'), "a"], [plugin('() => { return { dir: "a" }; }'), "a"], [plugin('function () { return { dir: "a" } }'), "a"], [plugin('() => { const base = load(); return { dir: "a" }; }'), undefined],
    [plugin('{ router: ({ dir: ("a") } as const) }'), "a"], [`const options = { dir: "a" }; ${plugin("options!")}`, "a"], [`const options = { dir: "a", ...options }; ${plugin("options")}`, "a"],
    [plugin('{ dir: "a", ...(test ? { dir: "b" } : {}) }'), null], [`const shared = { dir: "b" }; ${plugin('{ dir: "a", ...(isApp && shared) }')}`, null], [plugin('{ dir: "a", ...(test ? { other: "b" } : {}) }'), "a"],
    [`const shared = { dir: "b" }; const picked = { ...shared }; ${plugin('{ dir: "a", ...(test ? picked : {}) }')}`, null], [plugin('{ dir: "a", ...(test ? {} as Options : { dir: "b" }) }'), null],
    [plugin('{ keep: (word) => { if (word) /\\(\\(/.test(word); }, dir: "a" }'), "a"], ['export default { keep: (word) => { if (word) /\\(\\(/.test(word); }, dir: "a" };', "a"],
    [plugin('<Record<string, unknown>>{ dir: "a" }'), "a"], [plugin('{ router: { dir: "a" }, dir: "b" }'), null], [`const shared = { router: { dir: "a" } }; ${plugin("{ ...shared, router: { target: 1 } }")}`, undefined],
    [`const extra = test ? { dir: "b" } : {}; ${plugin('{ dir: "a", ...extra }')}`, null], [`const extra = { test: { dir: "b" } }[mode]; ${plugin('{ dir: "a", ...extra }')}`, null],
    [`let options; const other = { dir: "a" }; ${plugin("options")}`, undefined], [`const extra = load()\nmodule.exports = [tanstackRouter({ dir: "a", ...extra })]`, "a"], [`const options = ({ dir: "a" }) as Options; ${plugin("options")}`, "a"],
    [`const options: Record<string, unknown> = { dir: "a" }; ${plugin("options")}`, "a"], [`const options = <Record<string, unknown>>{ dir: "a" }; ${plugin("options")}`, "a"], [`const load = () => ({ dir: "a" }); ${plugin("load")}`, "a"], [plugin('_ => ({ dir: "a" })'), "a"],
    [plugin('{ router: { dir: "a" }, ...(test ? { router: { target: 1 } } : {}) }'), null], [plugin("{ keep(word) { if (word) /'/.test(word); },\ndir: 'a' }"), "a"],
    [`const options = { keep: (word) => { if (word) /\\(/.test(word); }, dir: "a" }; ${plugin("options")}`, "a"],
    [`const isApp = mode === "app"\nreturn { plugins: [tanstackRouter({ dir: "a", ...(isApp && { target: 1 }) })] }`, "a"], [`const isApp = test(mode)\nplugins.push(tanstackRouter({ dir: "a", ...(isApp ? { target: 1 } : {}) }))`, "a"],
    [`const options = ({ dir: "a" })\nreturn tanstackRouter(options)`, "a"], [`const load = async () => ({ dir: "a" })\nreturn tanstackRouter(load)`, "a"], [`const options = { dir: "a" } as const\nreturn tanstackRouter(options)`, "a"],
    ['const plugins = [tanstackRouter({ dir: "a", ...(test ? { plugins: [] } : own.plugins) })];', "a"],
    [`const options: import("./types").Options = { dir: "a" }; ${plugin("options")}`, "a"], [`const extra = isDev && import.meta.env.X ? { dir: "b" } : {}; ${plugin('{ dir: "a", ...extra }')}`, null],
    [plugin('<Partial<A> & B>{ dir: "a" }'), "a"], [plugin(`${"(".repeat(20_000)}{}${")".repeat(20_000)}`), undefined],
    ...["load() as any", "load() as Partial<Options>", "mode as boolean", "process.env.X!", "pkg.type", "undefined", "index++", "pkg.return"].map((value) => (
      [`const base = ${value}\nreturn { plugins: [tanstackRouter({ dir: "a", ...base })] }`, "a"] as const
    )),
    [`const base = load() as Partial<Options>\nplugins.push(tanstackRouter({ dir: "a", ...base }))`, "a"], [`const isMany = count > limit ? { dir: "b" } : {}; ${plugin('{ dir: "a", ...isMany }')}`, null],
    [plugin('(): Partial<Record<string, unknown>> => ({ dir: "a" })'), "a"], [`const load = (): Record<string, unknown> => ({ dir: "a" }); ${plugin("load")}`, "a"], [plugin('{ router: <Record<string, unknown>>{ dir: "a" } }'), "a"],
    [plugin('{ x: a < 1, dir: "a", y: b > 2 }'), "a"], [plugin('{ x: () => { for (let i = 0; i < n.length; i++) {} }, dir: "a", y: b > 2 }'), "a"], [plugin('{ x: a < b, dir, y: b > 2 }'), null],
    [`const extra = low < v && high > v ? { dir: "b" } : {}; ${plugin('{ dir: "a", ...extra }')}`, null], [`const extra = major >= 5 ? { dir: "b" } : {}; ${plugin('{ dir: "a", ...extra }')}`, null],
    [`const plugins = [docs({ dir: "x" })]; ${plugin('{ dir: "a", ...(plugins.length && { target: 1 }) }')}`, "a"], [`const other = { dir: "x" }; ${plugin('{ dir: "a", ...(other ? { target: 1 } : {}) }')}`, "a"],
    [`function make({ mode }) { return { dir: "a" }; } ${plugin("make")}`, "a"], [plugin('function ({ mode }) { return { dir: "a" }; }'), "a"], [plugin("{ x: major < min, dir, keep(size) { return size > 1; } }"), null],
    [`const env = { dir: "x" }; const isDev = env.mode; ${plugin('{ dir: "a", ...(isApp && isDev && { target: 1 }) }')}`, "a"],
    [plugin('() => ({ dir: "a", keep: function () { return { dir: "b" }; } })'), "a"], [`function make(): Promise<{ dir: string }> { return { dir: "a" }; } ${plugin("make")}`, "a"], [`function make(): { dir: string } { return { dir: "a" }; } ${plugin("make")}`, "a"],
    [`const over = { dir: "b" }; ${plugin('{ dir: "a", ...(over || test && {}) }')}`, null], [`const first = { dir: "a" }; const second = first; ${plugin("{ ...second }")}`, "a"], [`const load = () => ({ dir: "a" }); const other = load; ${plugin("other")}`, "a"],
    [`const extra = test ? {} as const : { dir: "b" }; ${plugin('{ dir: "a", ...extra }')}`, null], [`import { options } from "./o"; wrap(function options() { return { dir: "b" }; }); ${plugin("options")}`, undefined],
    [`const loop = loop; ${plugin("loop")}`, undefined],
    ['export default defineConfig(() => { function options() { const t = 1; return { target: 1 }; } return [tanstackRouter(options), docs({ dir: "b" })]; })', undefined],
    [`const flags = { dir: "b" }; ${plugin('{ dir: "a", ...(flags as F ? { target: 1 } : {}) }')}`, "a"], [`const base = {}; ${plugin('{ dir: "a", ...(base as O && { dir: "b" }) }')}`, null],
    [`const load = async function () { return { dir: "a" }; }; ${plugin("load")}`, "a"],
    [plugin('{ ["router"]: { ["dir"]: "a" } }'), "a"],
    [plugin('<Partial<Options>>{ dir: "a" }'), "a"], [plugin('(): Options => ({ dir: "a" })'), "a"], [`const options = { dev: { dir: "a" }, dir: "b" }[mode]; ${plugin("options")}`, undefined],
    [`const shared = { ...(test ? { dir: "b" } : {}) }; ${plugin('{ dir: "a", ...shared }')}`, null], [plugin("{ router: "), undefined], [plugin('{ dir: "a", ...'), "a"], [plugin('{ keep: (word) => /\\(/.test(word), dir: "a" }'), "a"],
    ['export default { dir: "a" };', "a"], ["export default { dir: dir() };", null],
  ] as const) assert.equal(readPluginSettings(source).stringOf("dir"), expected, source);
});

test("tells whether a part of the options is not read", () => {
  const hasUnread = (call: string): boolean => readPluginSettings(`import { base } from "./base"; const local = { ...base }; const own = {}; ${call}`).hasUnread;
  for (const options of ["base", "{ ...base }", "{ router: base }", "{ [key]: 1 }", "{ get router() { return own; } }", "local", "own.router", "load(own)", "() => { log(); return own; }", "{ ...(isTest ? { dir: 1 } : {}) }", "{ ...(own ?? {}) }"]) {
    assert.equal(hasUnread(`tanstackRouter(${options})`), true, options);
  }
  assert.equal(hasUnread("const options = { dev: { target: 1 } }.dev; tanstackRouter(options)"), true);
  assert.equal(hasUnread("tanstackRouter({ keep: (word) => { if (word) /\\(/.test(word); }, router: own })"), true);
  assert.equal(hasUnread("const options = { keep: (word) => { if (word) /\\(/.test(word); }, target: 1 }; tanstackRouter(options)"), true);
  for (const options of ["", "own", "own as Options", "() => own", "() => { return own; }", "(own)", "{ ...{ target: 1 } }", "own, base", "{ ...own }", "{ router: own, target: base }", "{ target: base }"]) assert.equal(hasUnread(`tanstackRouter(${options})`), false, options);
});

test("knows options that are the result of a function", () => {
  const isFunction = (options: string): boolean => readPluginSettings(`const own = {}; const load = () => own; function make() { return own; } let later; const other = () => own; const named = function () {}; const called = function () { return own; }(); run(function shadowed() { const shadowed = {}; }); tanstackRouter(${options})`).isFunction;
  for (const options of ["() => own", "(): Options => own", "(() => own)", "function () { return own; }", "async () => own", "_ => own", "function () { return own; }.bind(null)", "function () { if (a) /\\}/.test(a); return own; }", "load", "make", "named"]) assert.equal(isFunction(options), true, options);
  for (const options of ["", "own", "{ target: () => own }", "(own)", "later", "shadowed", "function () { return own; }()", "(function () { return own; })()", "called", "load()", "isTest ? own : load"]) assert.equal(isFunction(options), false, options);
});

test("knows a call of the plugin by the exported name or the import", () => {
  const isCalled = (source: string): boolean => readPluginSettings(source).isCalled;
  for (const call of ["tanstackRouter()", "TanStackRouterVite({})", "TanStackRouterGeneratorRspack({})", "tanstackStart()"]) assert.equal(isCalled(call), true, call);
  assert.equal(isCalled('import router from "@tanstack/router-plugin/vite"; router();'), true);
  assert.equal(isCalled('import router, { type Config } from "@tanstack/router-plugin/vite"; router();'), true);
  assert.equal(isCalled('import router from "./router"; router();'), false);
  assert.equal(isCalled("tanstackRouterDocs();"), false);
});
