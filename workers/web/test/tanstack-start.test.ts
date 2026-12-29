import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";
import type { ScanModel } from "../src/types";

type Files = Readonly<Record<string, string>>;

const appFiles: Files = {
  "package.json": JSON.stringify({
    name: "app", private: true, dependencies: { "@tanstack/react-router": "1.172.1", "@tanstack/react-start": "1.170.3", react: "19.3.1" },
  }),
  "tsconfig.json": JSON.stringify({ compilerOptions: { paths: { "~/*": ["./src/*"] } } }),
  "src/routes/__root.tsx": 'import { createRootRoute } from "@tanstack/react-router"; export const Route = createRootRoute();',
  "src/fn/posts.ts": 'import { createServerFn } from "@tanstack/react-start"; export const getPosts = createServerFn().handler(async () => ["a"]);',
  "src/fn/auth.ts": 'import { createMiddleware } from "@tanstack/react-start"; export const auth = createMiddleware().server(({ next }) => next()); export const log = createMiddleware().server(({ next }) => next());',
};

/** The file of a route, with imports before it and more statements after it. */
function route(name: string, imports: string, options: string, rest = ""): Files {
  return {
    [`src/routes/${name}.tsx`]: `import { createFileRoute } from "@tanstack/react-router"; ${imports}\nexport const Route = createFileRoute("/${name}")({ ${options} });\n${rest}`,
  };
}

async function scanApp(context: TestContext, files: Files): Promise<ScanModel> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-tanstack-start-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, source] of Object.entries({ ...appFiles, ...files })) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return scan(root, await walkFiles(root));
}

/** `source -> target` of the edges of one kind. */
function relations(model: ScanModel, kind: string): string[] {
  const names = new Map(model.nodes.map(({ id, display_name: name }) => [id, name.replace("tanstack-start:tanstack-file-route:", "")]));
  return model.edges.filter((edge) => edge.kind === kind).map(({ source, target }) => `${names.get(source)} -> ${names.get(target)}`).sort();
}

/** `[name, HTTP method]` of the server functions. */
function serverFunctions(model: ScanModel): unknown[][] {
  return model.nodes.filter(({ kind }) => kind === "server_function").map(({ display_name: name, properties }) => [name, properties.http_method]).sort();
}

function startWarnings(model: ScanModel): unknown[][] {
  return model.diagnostics.filter(({ code, severity }) => severity !== "info" && code.startsWith("web.tanstack")).map(({ code, path: file, message }) => [code, file, message]);
}

test("a server function is found however a route takes it", async (context) => {
  const getPosts = 'import { getPosts } from "../fn/posts";';
  const model = await scanApp(context, {
    ...route("relative", getPosts, "loader: () => getPosts()"),
    ...route("passed", getPosts, "loader: getPosts"),
    ...route("handler", getPosts, 'loader: { handler: getPosts, staleReloadMode: "blocking" }'),
    ...route("guard", getPosts, "beforeLoad: getPosts"),
    ...route("alias", 'import { getPosts } from "~/fn/posts";', "loader: () => getPosts()"),
    ...route("extension", 'import { getPosts } from "../fn/posts.js";', "loader: () => getPosts()"),
    "src/fn/module.mjs": 'import { createServerFn } from "@tanstack/react-start"; export const getModule = createServerFn().handler(async () => 1);',
    ...route("module", 'import { getModule } from "../fn/module";', "loader: () => getModule()"),
    ...route("hook", `${getPosts} import { useServerFn as useFn } from "@tanstack/react-start";`, "component: Page", "function Page() { const get = useFn(getPosts); return <button onClick={() => get()}>x</button>; }"),
    // Only the other function knows whether it calls the server function.
    ...route("query", `${getPosts} import { useQuery } from "@tanstack/react-query";`, "component: Query", "function Query() { useQuery({ queryFn: getPosts }); return null; }"),
  });
  assert.deepEqual(relations(model, "rpc_call"), [
    "/alias -> getPosts", "/extension -> getPosts", "/guard -> getPosts", "/handler -> getPosts", "/module -> getModule", "/passed -> getPosts", "/relative -> getPosts", "Page -> getPosts",
  ]);
  assert.deepEqual(startWarnings(model), []);
});

test("a route takes the middleware of the root that its getParentRoute leads to", async (context) => {
  const start = 'import { createRootRoute, createRoute } from "@tanstack/react-router"; import { auth, log } from "./fn/auth";';
  const imports = 'import { Route as rootRoute } from "./routes/__root"; import { appRoot } from "./root"; import { Route as postsRoute } from "./routes/posts";';
  const model = await scanApp(context, {
    "src/fn/app.ts": 'import { createMiddleware } from "@tanstack/react-start"; export const app = createMiddleware().server(async ({ next }) => next());',
    "src/routes/__root.tsx": 'import { createRootRoute } from "@tanstack/react-router"; import { log } from "../fn/auth"; export const Route = createRootRoute({ server: { middleware: [log] } });',
    "src/root.ts": 'import { createRootRoute } from "@tanstack/react-router"; import { app } from "./fn/app"; export const appRoot = createRootRoute({ server: { middleware: [app] } });',
    "src/routes/posts.tsx": `import { createRoute } from "@tanstack/react-router"; import { appRoot } from "../root"; import { getPosts } from "../fn/posts";
      export const Route = createRoute({ getParentRoute: () => appRoot, path: "posts", loader: getPosts });`,
    "src/routes/unread.tsx": `import { createRoute } from "@tanstack/react-router"; import * as roots from "../root";
      export const Route = createRoute({ getParentRoute: () => roots.appRoot, path: "unread" });`,
    "src/routes/spread.tsx": `import { createRoute } from "@tanstack/react-router"; import { common } from "../common";
      export const Route = createRoute({ ...common, path: "spread" });`,
    // The name of this root is also the name that the other file gives to the root of the files.
    "src/admin.ts": `${start} export const rootRoute = createRootRoute({ server: { middleware: [auth] } });`,
    "src/router.ts": `${start} ${imports} import { rootRoute as admin } from "./admin";
      const users = createRoute({ getParentRoute: () => rootRoute, path: "/users" }); rootRoute.addChildren([users]);
      const teams = createRoute({ getParentRoute: () => rootRoute, path: "/teams" }); admin.addChildren([teams]);
      const team = createRoute({ getParentRoute: () => teams, path: "$id" }); teams.addChildren([team]);
      appRoot.addChildren([postsRoute]);`,
  });
  const inherited = relations(model, "uses_middleware").map((relation) => relation.replace(/^.*route:/u, "")).filter((relation) => !relation.startsWith("/ "));
  assert.deepEqual(inherited.sort(), ["/posts -> app", "/spread -> app", "/spread -> auth", "/spread -> log", "/teams -> log", "/teams/$id -> log", "/unread -> app", "/unread -> auth", "/unread -> log", "/users -> log"]);
  assert.deepEqual(relations(model, "rpc_call"), ["/posts -> getPosts"]);
});

test("a name that the code around a call declares is not the imported one", async (context) => {
  const hidden = {
    parameter: "function Page({ getPosts }) { const load = useServerFn(getPosts); getPosts(); return null; }",
    block: "function Page() { if (ready) { const getPosts = () => 1; getPosts(); useServerFn(getPosts); } return null; }",
    loop: "function Page() { for (const getPosts of loaders) getPosts(); return null; }",
    caught: "function Page() { try { run(); } catch (getPosts) { getPosts(); } return null; }",
    hoisted: "function Page() { { var getPosts = () => 1; } for (var useServerFn of hooks) useServerFn(getPosts); return getPosts(); }",
    own: "const Page = function getPosts() { return getPosts(); };",
    setter: "class Store { set posts(getPosts) { getPosts(); } } function Page() { return null; }",
    hook: "function Page({ useServerFn }) { useServerFn(getPosts); return null; }",
  };
  const imports = 'import { getPosts } from "../fn/posts"; import { useServerFn } from "@tanstack/react-start";';
  const model = await scanApp(context, {
    ...Object.assign({}, ...Object.entries(hidden).map(([name, page]) => route(name, imports, "component: Page", page))),
    ...route("beside", imports, "component: Page", "function Page() { const inner = () => { var getPosts = 1; return getPosts; }; return getPosts(); } function other() { var getPosts = 1; return getPosts; }"),
    ...route("around", imports, "component: Around", "function Around(posts = getPosts()) { class Cache { static { var getPosts = 1; } } { var other = getPosts; } return getPosts(); }"),
    ...route("default", imports, "component: Default", "function Default(posts = getPosts()) { var getPosts = 1; return posts; }"),
  });
  assert.deepEqual(relations(model, "rpc_call"), ["Around -> getPosts", "Around -> getPosts", "Default -> getPosts", "Page -> getPosts"]);
});

test("each route of a file has its own server functions", async (context) => {
  const model = await scanApp(context, {
    "src/fn/two.ts": 'import { createServerFn } from "@tanstack/react-start"; export const getA = createServerFn().handler(async () => 1); export const getB = createServerFn().handler(async () => 2); export const getC = createServerFn().handler(async () => 3);',
    "src/router.ts": `import { createRootRoute, createRoute } from "@tanstack/react-router"; import { getA, getB, getC } from "./fn/two"; import { auth, log } from "./fn/auth";
      const rootRoute = createRootRoute({ server: { middleware: [log] } });
      const aRoute = createRoute({ getParentRoute: () => rootRoute, path: "/a", loader: getA });
      const bRoute = createRoute({ getParentRoute: () => rootRoute, path: "/b", loader: getB, beforeLoad: () => getA(), server: { middleware: [auth] } });
      const path = "/c";
      const cRoute = createRoute({ getParentRoute: () => rootRoute, path, loader: () => getC() });
      export function refresh() { return getC(); }
      rootRoute.addChildren([aRoute, bRoute]);
      const otherRoot = createRootRoute();
      const otherRoute = createRoute({ getParentRoute: () => otherRoot, path: "/other" });
      otherRoot.addChildren([otherRoute]);`,
  });
  assert.deepEqual(relations(model, "rpc_call").map((relation) => relation.replace(/^.*route:/u, "")).sort(), ["/a -> getA", "/b -> getA", "/b -> getB", "anonymous function -> getC", "refresh -> getC"]);
  assert.deepEqual(relations(model, "uses_middleware").map((relation) => relation.replace(/^.*route:/u, "")).sort(), ["/ -> log", "/a -> log", "/b -> auth", "/b -> log"]);
});

test("a file route that is declared with createRoute has its server functions", async (context) => {
  const model = await scanApp(context, {
    "src/routes/posts.tsx": `import { createRoute } from "@tanstack/react-router"; import { getPosts } from "../fn/posts"; import { Route as rootRoute } from "./__root";
      export const Route = createRoute({ getParentRoute: () => rootRoute, path: "posts", loader: getPosts });`,
    "src/router.ts": 'import { Route as rootRoute } from "./routes/__root"; import { Route as postsRoute } from "./routes/posts"; rootRoute.addChildren([postsRoute]);',
  });
  assert.deepEqual(relations(model, "rpc_call"), ["/posts -> getPosts"]);
});

test("a component calls the server functions that its callbacks call", async (context) => {
  const model = await scanApp(context, {
    ...route("page", 'import { getPosts } from "../fn/posts";', "component: Page", "function Page() { return <button onClick={() => getPosts()}>x</button>; }"),
    ...route("arrow", 'import { getPosts } from "../fn/posts";', "component: Arrow", "const Arrow = () => <button onClick={() => getPosts()}>x</button>;"),
  });
  assert.deepEqual(relations(model, "rpc_call"), ["Arrow -> getPosts", "Page -> getPosts"]);
});

test("a route calls the server functions of its loader when its component is imported", async (context) => {
  const model = await scanApp(context, {
    // With the types of the router, the variable of the route is a definition too.
    "node_modules/@tanstack/react-router/package.json": '{"name":"@tanstack/react-router","version":"1.172.1","types":"index.d.ts"}',
    "node_modules/@tanstack/react-router/index.d.ts": "export interface Route { id: string } export declare function createRootRoute(options?: object): Route; export declare function createFileRoute(path: string): (options: object) => Route;",
    "src/components/page.tsx": "export function Page() { return null; }",
    ...route("called", 'import { Page } from "../components/page"; import { getPosts } from "../fn/posts";', "component: Page, loader: () => getPosts()"),
    ...route("passed", 'import { Page } from "../components/page"; import { getPosts } from "../fn/posts";', "component: Page, loader: getPosts"),
  });
  assert.deepEqual(relations(model, "rpc_call"), ["/called -> getPosts", "/passed -> getPosts"]);
});

test("the file route is the exported route also beside another one that createRoute makes", async (context) => {
  const model = await scanApp(context, {
    "src/routes/list.tsx": `import { createRoute } from "@tanstack/react-router"; import { getPosts } from "../fn/posts"; import { Route as root } from "./__root";
      export const Route = createRoute({ getParentRoute: () => root, path: "list", loader: () => getPosts() });
      const detail = createRoute({ getParentRoute: () => Route, path: "$id" });`,
  });
  assert.deepEqual(relations(model, "rpc_call"), ["/list -> getPosts"]);
});

test("the routes below take the middleware of the layout and the root, not that of the routes beside them", async (context) => {
  const middleware = 'import { auth, log } from "../fn/auth";';
  const layout = await scanApp(context, {
    "src/routes/_auth.tsx": `import { createFileRoute, createRoute } from "@tanstack/react-router"; ${middleware}
      export const Route = createFileRoute("/_auth")({ server: { middleware: [auth] } });
      const detail = createRoute({ getParentRoute: () => Route, path: "detail", server: { middleware: [log] } }); Route.addChildren([detail]);`,
    "src/routes/_auth.posts.tsx": 'import { createFileRoute } from "@tanstack/react-router"; export const Route = createFileRoute("/_auth/posts")({});',
  });
  assert.deepEqual(relations(layout, "uses_middleware").filter((relation) => relation.startsWith("/posts")), ["/posts -> auth"]);

  const root = await scanApp(context, {
    "src/routes/__root.tsx": "export {};",
    "src/routes/root.tsx": `import { createRootRoute, createRoute } from "@tanstack/react-router"; ${middleware}
      export const Route = createRootRoute({ server: { middleware: [log] } });
      const below = createRoute({ getParentRoute: () => Route, path: "/below" }); Route.addChildren([below]);
      const other = createRootRoute({ server: { middleware: [auth] } });
      const apart = createRoute({ getParentRoute: () => other, path: "/apart" }); other.addChildren([apart]);`,
  });
  const inherited = relations(root, "uses_middleware");
  assert.ok(inherited.some((relation) => /below -> log$/u.test(relation)), inherited.join());
  assert.ok(inherited.some((relation) => /apart -> auth$/u.test(relation)), inherited.join());
  assert.deepEqual(inherited.filter((relation) => /below -> auth$|apart -> log$/u.test(relation)), []);

  const files = await scanApp(context, {
    "src/routes/__root.tsx": `import { createRootRoute } from "@tanstack/react-router"; ${middleware} export const Route = createRootRoute({ server: { middleware: [log] } });`,
    ...route("posts", "", ""),
    "src/admin.ts": `import { createRootRoute, createRoute } from "@tanstack/react-router"; import { auth } from "./fn/auth";
      const admin = createRootRoute({ server: { middleware: [auth] } });
      const users = createRoute({ getParentRoute: () => admin, path: "/users" }); admin.addChildren([users]);`,
  });
  assert.deepEqual(
    relations(files, "uses_middleware").map((relation) => relation.replace(/^.*route:/u, "")).sort(),
    ["/ -> auth", "/ -> log", "/posts -> log", "/users -> auth"],
  );
});

test("the first form of createServerFn takes the method and the handler", async (context) => {
  const model = await scanApp(context, {
    "src/fn/first.ts": 'import { createServerFn } from "@tanstack/react-start"; export const save = createServerFn("POST", async () => 1);',
    ...route("first", 'import { save } from "../fn/first";', "loader: () => save()"),
  });
  assert.deepEqual(relations(model, "rpc_call"), ["/first -> save"]);
  assert.deepEqual(serverFunctions(model), [["getPosts", "GET"], ["save", "POST"]]);
});

test("a server function is found through the files that export it again", async (context) => {
  const barrel = (name: string, source: string, imported = "list"): Files => ({
    [`src/barrel/${name}.ts`]: source,
    ...route(name, `import { ${imported} } from "../barrel/${name}";`, "loader: () => list()"),
  });
  const model = await scanApp(context, {
    ...barrel("renamed", 'export { getPosts as list } from "../fn/posts";'),
    ...barrel("star", 'export * from "../fn/auth"; export * from "./renamed";'),
    ...barrel("imported", 'import { getPosts } from "../fn/posts"; export { getPosts as list };'),
    ...barrel("default", 'import { getPosts } from "../fn/posts"; export default getPosts;', "default as list"),
    // Neither has the function: `export *` leaves out a default export, and each file of a cycle asks the other.
    ...barrel("starred-default", 'export * from "./default";', "default as list"),
    ...barrel("cycle", 'export * from "./cycle-end";'),
    "src/barrel/cycle-end.ts": 'export * from "./cycle";',
    // The name that a file declares hides that of `export *`.
    ...barrel("function", 'export * from "./renamed"; export function list() { return []; }'),
    ...barrel("pattern", 'export * from "./renamed"; export const { list } = { list: () => [] };'),
    // Two files of `export *` with the same name leave it out, unless both lead to one declaration.
    "src/barrel/local.ts": "export function list() { return []; }",
    ...barrel("ambiguous", 'export * from "./renamed"; export * from "./local";'),
    ...barrel("ambiguous-below", 'export * from "./ambiguous";'),
    ...barrel("same", 'export * from "./renamed"; export * from "./imported"; export * from "./star";'),
    // A module with only types adds no value of that name. The other line makes the file known to the scan.
    ...barrel("types", 'export * from "./renamed"; export type * from "./local"; export * from "./listed-types"; export { list as other } from "./local";'),
    "src/barrel/listed-types.ts": 'export { type list, list as another } from "./local";',
    ...barrel("private", 'import { getPosts } from "../fn/posts"; const list = getPosts; export const other = list;'),
  });
  assert.deepEqual(relations(model, "rpc_call"), ["/default -> getPosts", "/imported -> getPosts", "/renamed -> getPosts", "/same -> getPosts", "/star -> getPosts", "/types -> getPosts"]);
  assert.deepEqual(startWarnings(model), []);
});

test("a declaration file beside a JavaScript file does not hide its server functions", async (context) => {
  const model = await scanApp(context, {
    "src/fn/typed.js": 'import { createServerFn } from "@tanstack/react-start"; export const getTyped = createServerFn().handler(async () => 1);',
    "src/fn/typed.d.ts": "export declare const getTyped: () => Promise<number>;",
    ...route("typed", 'import { getTyped } from "../fn/typed";', "loader: () => getTyped()"),
  });
  assert.deepEqual(relations(model, "rpc_call"), ["/typed -> getTyped"]);
});

test("many files that export each other are searched once", async (context) => {
  const names = Array.from({ length: 14 }, (_, index) => `all${index}`);
  const model = await scanApp(context, {
    ...Object.fromEntries(names.map((name) => [`src/${name}.ts`, names.filter((other) => other !== name).map((other) => `export * from "./${other}";`).join("\n")])),
    ...route("all", 'import { missing } from "../all0";', "loader: () => missing()"),
  });
  assert.deepEqual(relations(model, "rpc_call"), []);
});

test("a method that only running the code tells is not taken from the factory", async (context) => {
  const model = await scanApp(context, {
    "src/fn/methods.ts": `import { createServerFn } from "@tanstack/react-start"; const method = "GET"; const options = { method };
      const post = createServerFn({ method: "POST" });
      export const typed = post({ method: "GET" as const }).handler(async () => 1);
      export const strict = post({ strict: false }).handler(async () => 1);
      export const constant = post({ method }).handler(async () => 1);
      export const spread = post({ ...options }).handler(async () => 1);
      export const after = post({ ...options, method: "PUT" }).handler(async () => 1);
      export const computed = post({ ["method"]: "PATCH" }).handler(async () => 1);
      export const key = post({ [name]: "GET" }).handler(async () => 1);
      export const afterKey = post({ [name]: "GET", method: "PUT" }).handler(async () => 1);
      export const variable = post(options).handler(async () => 1);`,
  });
  assert.deepEqual(serverFunctions(model), [["after", "PUT"], ["afterKey", "PUT"], ["computed", "PATCH"], ["constant", null], ["getPosts", "GET"], ["key", null], ["spread", null], ["strict", "POST"], ["typed", "GET"], ["variable", null]]);
});

test("a server function takes the method, the validator and the middleware of its factory", async (context) => {
  const model = await scanApp(context, {
    "src/fn/factory.ts": `import { createServerFn } from "@tanstack/react-start"; import { auth } from "./auth";
      export const check = (input: string) => input;
      export const authedFn = createServerFn({ method: "POST" }).middleware([auth]).validator(check);`,
    "src/fn/secrets.ts": `import { authedFn } from "~/fn/factory"; import { log } from "./auth";
      const loggedFn = authedFn().middleware([log]);
      export const getSecret = loggedFn({ method: "GET" }).handler(async () => "s");
      export const saveSecret = authedFn.handler(async () => "s");
      export const again = saveSecret().handler(async () => "s");
      export let mutable = authedFn().handler(async () => "s");
      const loop = loop2().handler(async () => 1); const loop2 = loop3(); const loop3 = loop2();`,
    ...route("factory", 'import { getSecret, saveSecret } from "../fn/secrets"; import { authedFn } from "../fn/factory";', "loader: () => { authedFn(); return [getSecret(), saveSecret()]; }"),
  });
  assert.deepEqual(serverFunctions(model), [["getPosts", "GET"], ["getSecret", "GET"], ["saveSecret", "POST"]]);
  assert.deepEqual(relations(model, "uses_middleware"), ["getSecret -> auth", "getSecret -> log", "saveSecret -> auth"]);
  assert.deepEqual(relations(model, "rpc_call"), ["/factory -> getSecret", "/factory -> saveSecret"]);
  const validators = model.nodes.filter(({ display_name: name }) => name === "check").map(({ id }) => id);
  assert.equal(validators.length, 1);
  assert.deepEqual(
    model.nodes.filter(({ kind, display_name: name }) => kind === "server_function" && name !== "getPosts").map(({ properties }) => properties.validator_definition_id),
    [validators[0], validators[0]],
  );
  assert.deepEqual(startWarnings(model), [[
    "web.tanstack_start_mutable_declaration_unsupported", "src/fn/secrets.ts",
    "TanStack Start createServerFn declaration mutable is mutable and was not promoted to a canonical semantic node",
  ]]);
});

test("a long line of builders is followed, also when it does not start with a server function", async (context) => {
  const line = (name: string, start: string): string => [
    `const ${name}0 = ${start};`, ...Array.from({ length: 3_000 }, (_, index) => `const ${name}${index + 1} = ${name}${index}.extend(1);`),
  ].join("\n");
  const model = await scanApp(context, {
    "src/fn/line.ts": `import { createServerFn } from "@tanstack/react-start";\n${line("other", "makeBuilder()")}\n${line("post", 'createServerFn({ method: "POST" })')}
      export const last = post3000.handler(async () => 1); export const none = other3000.handler(async () => 1);`,
  });
  assert.deepEqual(serverFunctions(model), [["getPosts", "GET"], ["last", "POST"]]);
});
