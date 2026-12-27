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

/** The relations with the condition that tells where they come from. */
function middlewareScopes(model: ScanModel): string[] {
  const names = new Map(model.nodes.map(({ id, display_name: name }) => [id, name.replace(/^.*route:/u, "")]));
  return model.edges.filter(({ kind }) => kind === "uses_middleware").map(({ source, target, condition }) => {
    const scope = /"tanstack\.start\.middleware_scope","value":"([^"]+)"/u.exec(JSON.stringify(condition))?.[1];
    return `${names.get(source)} -> ${names.get(target)} (${scope ?? JSON.stringify(condition)})`;
  }).sort();
}

/** The server route handlers: `/posts GET -> list`, with `?` for a handler that is no symbol. */
function handledMethods(model: ScanModel): string[] {
  const nodes = new Map(model.nodes.map((node) => [node.id, node]));
  return model.edges.filter(({ kind }) => kind === "handled_by").flatMap(({ source, target, condition }) => {
    const method = /"tanstack\.start\.http_method","value":"([^"]+)"/u.exec(JSON.stringify(condition))?.[1];
    return method ? [`${nodes.get(source)?.properties.route_pattern} ${method} -> ${nodes.get(target)?.kind === "symbol" ? nodes.get(target)?.display_name : "?"}`] : [];
  }).sort();
}

test("a server route has the handlers and the middleware of each method", async (context) => {
  const imports = 'import { auth, log } from "../fn/auth"; import { list as listUsers } from "../fn/users";';
  const model = await scanApp(context, {
    "src/fn/users.ts": "export async function list() { return new Response(); }",
    ...route("object", imports, "server: { middleware: [auth], handlers: { GET: listUsers, POST: { middleware: [log], handler: listUsers } } }"),
    ...route("created", imports, "server: { handlers: ({ createHandlers }) => createHandlers({ GET: { middleware: [log], handler: listUsers }, ANY: listUsers }) }"),
    ...route("inline", "", "server: { handlers: { GET: async () => new Response(), POST() { return new Response(); }, PUT: { handler() { return new Response(); } } } }"),
    ...route("wrapped", imports, "server: { handlers: { GET: wrap(listUsers) } }", "const wrap = (run: unknown) => run;"),
    ...route("spread", imports, "server: { handlers: { ...shared, GET: listUsers } }", "const shared = {};"),
    ...route("stated", imports, "server: { handlers: { GET: stated } }", "const stated = { middleware: [auth], handler: listUsers };"),
    ...route("variable", "", "server: { handlers: shared }", "const shared = {};"),
    ...route("beside", imports, "server: { handlers: { GET: { ...shared, handler: listUsers } } }", "const shared = {};"),
    "src/fn/save.ts": "export default async function save() { return new Response(); }",
    ...route("default", 'import save from "../fn/save";', "server: { handlers: { PUT: save } }"),
    ...route("only", imports, "server: { handlers: { GET: { middleware: [auth] } } }"),
    ...route("options", "", "...shared", "const shared = {};"),
    ...route("replaced", "", "server: {}, ...shared", "const shared = {};"),
    ...route("server", "", "server: shared", "const shared = {};"),
    ...route("helper", imports, "server: { handlers: () => crud({ table: 1, onError: listUsers }) }", "const crud = (options: unknown) => options;"),
    ...route("method", imports, "server: { handlers({ createHandlers }) { return createHandlers({ GET: { handler: listUsers as unknown } }); } }"),
    ...route("same", "", "server: { handlers: { GET: { handler }, POST: { handler() { return 1; } } } }", "async function handler() { const text = \"a function that is longer than the method\"; return text; }"),
  });
  const nodes = new Map(model.nodes.map((node) => [node.id, node]));
  const handled = handledMethods(model);
  assert.deepEqual(handled.filter((relation) => !relation.startsWith("/inline")).sort(), [
    "/beside GET -> list", "/created ANY -> list", "/created GET -> list", "/default PUT -> save", "/method GET -> list", "/object GET -> list", "/object POST -> list", "/same GET -> handler", "/same POST -> handler", "/spread GET -> list", "/stated GET -> ?", "/wrapped GET -> ?",
  ]);
  const sameTargets = model.edges.filter(({ kind, source }) => kind === "handled_by" && nodes.get(source)?.properties.route_pattern === "/same").map(({ target }) => target);
  assert.equal(new Set(sameTargets).size, 2);
  const inline = handled.filter((relation) => relation.startsWith("/inline"));
  assert.equal(inline.length, 3);
  assert.ok(inline.every((relation) => !relation.endsWith("?")), inline.join());
  assert.deepEqual(middlewareScopes(model), ["/created -> log (route-handler)", "/object -> auth (route-direct)", "/object -> log (route-handler)", "/only -> auth (route-handler)"]);
  assert.deepEqual(startWarnings(model).map(([code, file]) => [code, file]).sort(), ["beside", "helper", "options", "replaced", "server", "spread", "variable"].map((name) => (
    ["web.tanstack_start_server_handlers_unresolved", `src/routes/${name}.tsx`]
  )));
});

test("middleware depends on other middleware, also through a function that makes it", async (context) => {
  const model = await scanApp(context, {
    "src/fn/chain.ts": `import { createMiddleware, createServerFn } from "@tanstack/react-start"; import { auth, log } from "./auth";
      export const audited = createMiddleware().middleware([log, auth]).server(({ next }) => next());
      export const allow = (role: string) => createMiddleware().middleware([auth]).server(({ next }) => next({ context: { role } }));
      export function limit(count: number) { return createMiddleware().server(({ next }) => next({ context: { count } })); }
      export const admin = allow("admin");
      export const authedFn = createServerFn().middleware([auth]);
      export const makeFn = () => createServerFn().handler(async () => 1);
      const roleFn = (role: string, scope: string) => createServerFn().middleware([allow(role)]);
      export const adminFn = roleFn("admin", "write");`,
    "src/fn/use.ts": `import { createServerFn } from "@tanstack/react-start"; import { admin, allow, audited, authedFn, limit } from "./chain";
      export const calls = createServerFn().middleware([allow("admin"), limit(3)]).handler(async () => 1);
      export const names = createServerFn().middleware([admin, audited]).handler(async () => 1);
      export const merged = createServerFn().middleware([authedFn]).handler(async () => 1);`,
  });
  assert.deepEqual(middlewareScopes(model), [
    "admin -> auth (middleware-inherited)", "allow -> auth (middleware)", "audited -> auth (middleware)", "audited -> log (middleware)",
    "calls -> allow (handler)", "calls -> limit (handler)", "merged -> auth (handler-inherited)", "names -> admin (handler)", "names -> audited (handler)",
  ]);
  assert.deepEqual(serverFunctions(model).map(([name]) => name), ["calls", "getPosts", "merged", "names"]);
  assert.deepEqual(startWarnings(model), []);
});

test("middleware that only running the code tells is reported", async (context) => {
  const model = await scanApp(context, {
    "src/fn/use.ts": `import { createMiddleware, createServerFn } from "@tanstack/react-start"; import { auth } from "./auth"; import { allow, limit } from "outside";
      const list = [auth];
      export const outside = createServerFn().middleware([allow("admin"), ...list, auth]).handler(async () => 1);
      export const variable = createServerFn().middleware(list).handler(async () => 1);
      export const given = (auth: any) => createMiddleware().middleware([auth]).server(({ next }) => next());
      export const based = (auth: any) => auth.middleware([list]);
      let changed = createServerFn().middleware([auth]);
      export const mutable = createServerFn().middleware([changed]).handler(async () => 1);
      const factory = createServerFn().middleware([limit]);
      export const merged = createServerFn().middleware([factory]).handler(async () => 1);`,
  });
  assert.deepEqual(middlewareScopes(model), ["outside -> auth (handler)"]);
  const names = startWarnings(model).filter(([code]) => code === "web.tanstack_start_middleware_unresolved").map(([, , message]) => /middleware (\S+) could not/u.exec(String(message))?.[1]);
  assert.deepEqual(names.sort(), ["<dynamic>", "allow", "auth", "changed", "limit", "list"]);
});

test("routes take the middleware of every route above them", async (context) => {
  const middleware = 'import { auth, log } from "../fn/auth";';
  const nested = (path: string): string => `import { createFileRoute } from "@tanstack/react-router"; export const Route = createFileRoute("${path}")({});`;
  const model = await scanApp(context, {
    "src/routes/_auth.tsx": `import { createFileRoute } from "@tanstack/react-router"; ${middleware} export const Route = createFileRoute("/_auth")({ server: { middleware: [auth] } });`,
    "src/routes/_auth/dir.tsx": nested("/_auth/dir"),
    "src/routes/_auth/dir.deep.tsx": nested("/_auth/dir/deep"),
    "src/routes/_auth.flat.tsx": nested("/_auth/flat"),
    "src/routes/_auth_.apart.tsx": nested("/_auth_/apart"),
    "src/routes/_auth_/below.tsx": nested("/_auth_/below"),
    "src/routes/_auth_.variable.tsx": 'import { createFileRoute } from "@tanstack/react-router"; const id = "/_auth_/variable"; export const Route = createFileRoute(id)({});',
    "src/routes/_auth_.later.lazy.tsx": 'import { createLazyFileRoute } from "@tanstack/react-router"; export const Route = createLazyFileRoute("/_auth_/later")({});',
    "src/routes/_team/route.tsx": `import { createFileRoute } from "@tanstack/react-router"; import { log } from "../../fn/auth"; export const Route = createFileRoute("/_team")({ server: { middleware: [log] } });`,
    "src/routes/_team/team.tsx": nested("/_team/team"),
    "src/routes/_app_/_both_.two.tsx": nested("/_app_/_both_/two"),
    "src/routes/posts.lazy.tsx": 'import { createLazyFileRoute } from "@tanstack/react-router"; export const Route = createLazyFileRoute("/posts")({});',
    ...route("posts", middleware, "server: { middleware: [log] }"),
    "src/routes/posts.$id.tsx": nested("/posts/$id"),
    "src/routes/posts_.$id.edit.tsx": nested("/posts_/$id/edit"),
    // The brackets keep the underscore in the URL.
    "src/routes/blog[_].tsx": `import { createFileRoute } from "@tanstack/react-router"; ${middleware} export const Route = createFileRoute("/blog_")({ server: { middleware: [log] } });`,
    "src/routes/blog[_].post.tsx": nested("/blog_/post"),
    "src/routes/[_]auth[_].tsx": nested("/_auth_"),
    "src/routes/[_]auth[_].child.tsx": nested("/_auth_/child"),
    "src/routes/[_auth_].whole.tsx": nested("/_auth_/whole"),
    "src/routes/_auth[_].end.tsx": nested("/_auth_/end"),
  });
  const [breakouts, scopes] = [true, false].map((isBreakout) => middlewareScopes(model).filter((relation) => relation.includes("breakout") === isBreakout));
  assert.deepEqual(breakouts!.map((relation) => relation.split(" (")[0]), [
    ...["/apart", "/below", "/later"].map((name) => `${name} -> middleware-breakout:_auth`),
    "/two -> middleware-breakout:_app", "/two -> middleware-breakout:_both", "/variable -> middleware-breakout:_auth",
  ]);
  assert.deepEqual(scopes, [
    "/ -> auth (route-direct)", "/ -> log (route-direct)", "/blog_ -> log (route-direct)", "/blog_/post -> log (route-inherited-layout)", "/dir -> auth (route-inherited-pathless)", "/dir/deep -> auth (route-inherited-pathless)", "/flat -> auth (route-inherited-pathless)",
    "/posts -> log (route-direct)", "/posts -> log (route-direct)", "/posts/$id -> log (route-inherited-layout)", "/team -> log (route-inherited-pathless)",
  ]);
});

test("the middleware of the start instance runs for every request of its package", async (context) => {
  const model = await scanApp(context, {
    "src/start.ts": `import { createCsrfMiddleware, createStart } from "@tanstack/react-start"; import { auth, log } from "./fn/auth";
      const makeCsrf = () => createCsrfMiddleware({ filter: () => true }); const csrf = makeCsrf();
      const instance = createStart(() => ({ requestMiddleware: [log, csrf], functionMiddleware: [auth] })) satisfies object;
      export { instance as startInstance }; export const preview = createStart(() => ({ requestMiddleware: [auth] }));`,
    "src/other/start.ts": `import { createStart } from "@tanstack/react-start"; import { auth } from "../fn/auth";
      export const example = createStart(() => ({ requestMiddleware: [auth] }));`,
    "examples/start.ts": `import { createStart } from "@tanstack/react-start"; import { auth } from "../src/fn/auth";
      export const startInstance = createStart(() => ({ requestMiddleware: [auth] }));`,
    "server/health.ts": 'import { createServerFn } from "@tanstack/react-start"; export const health = createServerFn().handler(async () => 1);',
    ...route("page", "", ""),
  });
  assert.equal(model.nodes.find(({ display_name: name, kind }) => name === "csrf" && kind === "middleware")?.properties.scope, "request");
  const scopes = middlewareScopes(model);
  assert.deepEqual(scopes.filter((relation) => relation.includes("-> csrf")), ["/", "/page", "getPosts", "health"].map((name) => `${name} -> csrf (global-request)`));
  assert.deepEqual(scopes.filter((relation) => !relation.includes("-> csrf")), [
    "/ -> log (global-request)", "/page -> log (global-request)", "getPosts -> auth (global-function)", "getPosts -> log (global-request)", "health -> auth (global-function)", "health -> log (global-request)",
  ]);
  assert.deepEqual(startWarnings(model), []);
});

test("options of the start instance that only running the code tells are reported", async (context) => {
  const model = await scanApp(context, {
    "src/start.ts": `import { createStart } from "@tanstack/react-start"; import { log } from "./fn/auth"; const base = {};
      export const startInstance = createStart(() => ({ ...base, requestMiddleware: [log] }));`,
  });
  assert.deepEqual(middlewareScopes(model), ["/ -> log (global-request)", "getPosts -> log (global-request)"]);
  assert.deepEqual(startWarnings(model).map(([code]) => code), ["web.tanstack_start_instance_unresolved"]);
});

test("a start instance that returns in two places is reported", async (context) => {
  const model = await scanApp(context, {
    "src/start.ts": `import { createStart } from "@tanstack/react-start"; import { auth, log } from "./fn/auth";
      export const startInstance = createStart(() => { if (process.env.DEV) return { requestMiddleware: [auth, log] }; return { requestMiddleware: [log] }; });`,
  });
  assert.deepEqual(middlewareScopes(model), []);
  assert.deepEqual(startWarnings(model).map(([code]) => code), ["web.tanstack_start_instance_unresolved"]);
});

test("the start instance in `src` covers routes in another directory, and that of an example covers none", async (context) => {
  const model = await scanApp(context, {
    "src/routes/__root.tsx": "export {};",
    "app/routes/__root.tsx": appFiles["src/routes/__root.tsx"]!,
    "examples/start.ts": `import { createStart } from "@tanstack/react-start"; import { auth } from "../src/fn/auth";
      export const startInstance = createStart(() => ({ requestMiddleware: [auth] }));`,
    "src/start.ts": `import { createServerFn, createStart } from "@tanstack/react-start"; import { auth, log } from "./fn/auth"; const authedFn = createServerFn().middleware([auth]);
      export const startInstance = createStart(() => ({ requestMiddleware: [log], functionMiddleware: [authedFn] }));`,
  });
  assert.deepEqual([...new Set(middlewareScopes(model))], ["/ -> log (global-request)", "getPosts -> auth (global-function)", "getPosts -> log (global-request)"]);
});

test("a code route takes the middleware of the parent that it declares", async (context) => {
  const model = await scanApp(context, {
    "src/routes/__root.tsx": "export {};",
    "src/router.ts": `import { createRootRoute, createRoute } from "@tanstack/react-router"; import { auth, log } from "./fn/auth";
      const root = createRootRoute();
      const open = createRoute({ getParentRoute: () => root, path: "/open", server: { middleware: [log] } });
      const closed = createRoute({ getParentRoute: () => root, path: "/closed", server: { middleware: [auth] } });
      const child = createRoute({ getParentRoute: () => open, path: "child" });
      export const trees = [root.addChildren([open.addChildren([child]), closed]), closed.addChildren([child])];`,
  });
  assert.deepEqual(middlewareScopes(model).filter((relation) => relation.includes("child")), ["/open/child -> log (route-inherited-layout)"]);
});

test("a start instance that is not a call of createStart is reported", async (context) => {
  const model = await scanApp(context, {
    "src/start.ts": `import { createStart } from "@tanstack/react-start"; import { log } from "./fn/auth"; const wrap = (value) => value;
      export const startInstance = wrap(createStart(() => ({ requestMiddleware: [log] })));`,
  });
  assert.deepEqual(middlewareScopes(model), []);
  assert.deepEqual(startWarnings(model).map(([code, file]) => [code, file]), [["web.tanstack_start_instance_unresolved", "src/start.ts"]]);
});

test("a later list of middleware replaces that of other middleware", async (context) => {
  const model = await scanApp(context, {
    "src/fn/chain.ts": `import { createMiddleware } from "@tanstack/react-start"; import { auth, log } from "./auth";
      const base = createMiddleware().middleware([log]); export const twice = base.middleware([auth]).server(({ next }) => next());`,
  });
  assert.deepEqual(middlewareScopes(model), ["base -> log (middleware)", "twice -> auth (middleware)"]);
});

test("a layout with an ID and a path is no pathless layout, and each unread option is reported", async (context) => {
  const model = await scanApp(context, {
    "src/routes/__root.tsx": "export {};",
    "src/router.ts": `import { createRootRoute, createRoute } from "@tanstack/react-router"; import { auth } from "./fn/auth"; const shared = {};
      const root = createRootRoute();
      const teams = createRoute({ getParentRoute: () => root, id: "team", path: "/teams", server: { middleware: [auth] } });
      const child = createRoute({ getParentRoute: () => teams, path: "child", server: shared });
      const other = createRoute({ getParentRoute: () => root, path: "/other", server: shared });
      export const tree = root.addChildren([teams.addChildren([child]), other]);`,
  });
  assert.deepEqual(middlewareScopes(model).filter((relation) => relation.includes("child")), ["/teams/child -> auth (route-inherited-layout)"]);
  assert.deepEqual(startWarnings(model).map(([code, file]) => [code, file]), Array(2).fill(["web.tanstack_start_server_handlers_unresolved", "src/router.ts"]));
});

test("a handler is the top-level function, not one inside it with the same name", async (context) => {
  const model = await scanApp(context, {
    "src/fn/list.ts": "export async function list() { const list = () => 1; return list(); }",
    ...route("page", 'import { list } from "../fn/list";', "server: { handlers: { GET: list } }"),
  });
  const targets = model.edges.filter(({ kind, condition }) => kind === "handled_by" && JSON.stringify(condition).includes("server-route")).map(({ target }) => target);
  const span = model.nodes.find(({ id }) => id === targets[0])?.properties.source_span as { start_column: number } | undefined;
  assert.equal(targets.length, 1);
  assert.equal(span?.start_column, 1);
});

test("a factory in several lists is read once", async (context) => {
  const lists = Array.from({ length: 40 }, (_, index) => `const list${index + 1} = createServerFn().middleware([list${index}, list${index}]);`).join("\n");
  const model = await scanApp(context, {
    "src/fn/lists.ts": `import { createServerFn } from "@tanstack/react-start"; import { auth, log } from "./auth"; const list0 = createServerFn().middleware([auth]);
      ${lists}
      const other = createServerFn().middleware([list0, log]);
      export const shared = createServerFn().middleware([list40, other]).handler(async () => 1);`,
  });
  assert.deepEqual(middlewareScopes(model), ["shared -> auth (handler-inherited)", "shared -> log (handler-inherited)"]);
  assert.deepEqual(startWarnings(model), []);
});

test("options that a later item can replace are not taken as stated", async (context) => {
  const start = (options: string): Record<string, string> => ({
    "src/start.ts": `import { createStart } from "@tanstack/react-start"; import { auth, log } from "./fn/auth"; const overrides = {}; const key = String();
      export const startInstance = createStart(() => (${options}));`,
  });
  for (const [options, uses, warnings] of [
    ["{ requestMiddleware: [auth], ...overrides }", [], 1],
    ["{ requestMiddleware: [auth], [key]: [] }", [], 1],
    ["{ requestMiddleware: [auth], requestMiddleware: [log] }", ["log"], 0],
    ["{ ...overrides, requestMiddleware: [log], functionMiddleware: [] }", ["log"], 0],
    ["{ requestMiddleware: [log], ...(key ? { defaultSsr: false } : {}), ...(key && { other: 1 }), ...(key ? { third: 1 } : undefined) }", ["log"], 0],
    ["{ requestMiddleware: [log], ...(key ? { requestMiddleware: [] } : {}) }", [], 1],
  ] as const) {
    const model = await scanApp(context, start(options));
    assert.deepEqual(middlewareScopes(model), uses.flatMap((name) => [`/ -> ${name} (global-request)`, `getPosts -> ${name} (global-request)`]), options);
    assert.equal(startWarnings(model).length, warnings, options);
  }

  const imports = 'import { auth } from "../fn/auth"; import { list } from "../fn/list"; const overrides = {}; const key = String();';
  const routes = await scanApp(context, {
    "src/fn/list.ts": "export async function list() { return new Response(); }",
    ...route("spread", imports, "server: { handlers: { GET: list, ...overrides, PUT: list } }"),
    ...route("key", imports, "server: { handlers: { GET: list, [key]: list } }"),
    ...route("inner", imports, "server: { handlers: { GET: { handler: list, middleware: [auth], ...overrides } } }"),
    ...route("getter", imports, "server: { handlers: { GET: { get handler() { return list; } } } }"),
    ...route("beside", imports, "server: { handlers: { POST: list, [\"PATCH\" as const]: list } }, ...(key ? { ssr: false } : {})"),
    ...route("list", imports, "server: { middleware: [auth], ...overrides }"),
    ...route("server", imports, "server: { middleware: [auth], handlers: { GET: list } }, ...overrides"),
  });
  assert.deepEqual(handledMethods(routes), ["/beside PATCH -> list", "/beside POST -> list", "/inner GET -> ?", "/spread PUT -> list"]);
  assert.deepEqual(middlewareScopes(routes), []);
  assert.deepEqual(startWarnings(routes).map(([, file]) => file).sort(), ["inner", "key", "list", "server", "spread"].map((name) => `src/routes/${name}.tsx`));
});

test("only a constant result of createStart is the start instance", async (context) => {
  for (const instance of [
    "export let startInstance = createStart(() => ({ requestMiddleware: [auth] })); startInstance = createStart(() => ({}));",
    "export const startInstance = () => createStart(() => ({ requestMiddleware: [auth] }));",
    "export const startInstance = createStart(() => ({ requestMiddleware: [auth] })).extend();",
  ]) {
    const model = await scanApp(context, { "src/start.ts": `import { createStart } from "@tanstack/react-start"; import { auth } from "./fn/auth"; ${instance}` });
    assert.deepEqual(middlewareScopes(model), [], instance);
    assert.deepEqual(startWarnings(model).map(([code]) => code), ["web.tanstack_start_instance_unresolved"], instance);
  }
});

test("only the createHandlers that the router gives makes handlers", async (context) => {
  const imports = 'import { list } from "../fn/list"; import { createHandlers, custom } from "../fn/custom";';
  const model = await scanApp(context, {
    "src/fn/list.ts": "export async function list() { return new Response(); }",
    "src/fn/custom.ts": "export const createHandlers = (value: unknown) => value; export const custom = { createHandlers };",
    ...route("member", imports, "server: { handlers: () => custom.createHandlers({ GET: list }) }"),
    ...route("imported", imports, "server: { handlers: () => createHandlers({ GET: list }) }"),
    ...route("other", imports, "server: { handlers: ({ create: createHandlers }) => createHandlers({ GET: list }) }"),
    ...route("renamed", imports, "server: { handlers: ({ createHandlers: make }) => make({ GET: list }) }"),
    ...route("body", imports, "server: { handlers: (tools) => { const { createHandlers } = tools; return createHandlers({ GET: list }); } }"),
    ...route("elsewhere", imports, "server: { handlers: (tools) => { const { createHandlers } = custom; return createHandlers({ GET: list }); } }"),
    ...route("context", imports, "server: { handlers: (tools) => tools.createHandlers({ GET: list }) }"),
  });
  assert.deepEqual(handledMethods(model), ["/body GET -> list", "/context GET -> list", "/renamed GET -> list"]);
  assert.deepEqual(startWarnings(model).map(([, file]) => file).sort(), ["elsewhere", "imported", "member", "other"].map((name) => `src/routes/${name}.tsx`));
});

test("a createHandlers that the function replaces does not make handlers", async (context) => {
  const imports = 'import { list } from "../fn/list"; import { custom } from "../fn/custom";';
  const handlers = (name: string, parameter: string, body: string) => route(name, imports, `server: { handlers: (${parameter}) => { ${body} } }`);
  const model = await scanApp(context, {
    "src/fn/list.ts": "export async function list() { return new Response(); }",
    "src/fn/custom.ts": "export const custom: any = {};",
    ...handlers("alias", "tools", "let { createHandlers: make } = tools; make = custom.make; return make({ GET: list });"),
    ...handlers("parameter", "{ createHandlers }", "if (custom.on) createHandlers = custom.make; return createHandlers({ GET: list });"),
    ...handlers("pattern", "{ createHandlers: make }", "({ make } = custom); return make({ GET: list });"),
    ...handlers("item", "{ createHandlers: make }", "[{ first: make = custom.make }] = custom.makers; return make({ GET: list });"),
    ...handlers("loop", "{ createHandlers: make }", "for (make of custom.makers) custom.count = 1; return make({ GET: list });"),
    ...handlers("again", "{ createHandlers: make }", "if (custom.on) { var make = custom.make; } return make({ GET: list });"),
    ...handlers("unpacked", "{ createHandlers: make }", "var { make } = custom; return make({ GET: list });"),
    ...handlers("hoisted", "{ createHandlers: make }", "return make({ GET: list }); function make() { return {}; }"),
    ...handlers("object", "tools", "tools = custom; const { createHandlers } = tools; return createHandlers({ GET: list });"),
    ...handlers("member", "tools", "(tools as any).createHandlers = custom.make; return tools.createHandlers({ GET: list });"),
    ...handlers("present", "tools", "tools!.createHandlers = custom.make; return tools.createHandlers({ GET: list });"),
    ...handlers("key", "tools", "tools[custom.key] = custom.make; return tools.createHandlers({ GET: list });"),
    ...handlers("twice", "tools", "var { createHandlers: make } = tools; if (custom.on) { var make = custom.make; } return make({ GET: list });"),
    ...handlers("single", "tools", "var { createHandlers: make } = tools; custom.run(() => { var make = 1; return make; }); return make({ GET: list });"),
    ...handlers("kept", "tools", "let count = 0; count = 1; let { createHandlers: make } = tools; return make({ GET: list });"),
    ...handlers("inside", "tools", "return tools.createHandlers({ async GET() { const tools = custom; let count = tools; count = 1; return tools; } });"),
    ...handlers("property", "tools", 'custom.tools = tools; (tools as any).count = 1; tools["last"] = 1; ({ tools: custom.last } = custom); return tools.createHandlers({ GET: list });'),
    ...handlers("used", "{ createHandlers: make }", "custom[make] = custom.get(make).last = [make]; ({ last: custom.last = make } = custom); return make({ GET: list });"),
  });
  assert.deepEqual(handledMethods(model), ["/inside GET -> GET", "/kept GET -> list", "/property GET -> list", "/single GET -> list", "/used GET -> list"]);
  assert.deepEqual(
    startWarnings(model).map(([, file]) => file).sort(),
    ["again", "alias", "hoisted", "item", "key", "loop", "member", "object", "parameter", "pattern", "present", "twice", "unpacked"].map((name) => `src/routes/${name}.tsx`),
  );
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
