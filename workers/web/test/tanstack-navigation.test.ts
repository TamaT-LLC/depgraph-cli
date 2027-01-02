import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";
import { resolveNavigationPath } from "../src/tanstack-navigation";
import type { ScanModel } from "../src/types";

type Files = Readonly<Record<string, string>>;

const ROUTER = '"@tanstack/react-router"';

function fileRoute(id: string, options = "", rest = ""): string {
  return `import { createFileRoute, redirect } from ${ROUTER}; export const Route = createFileRoute("${id}")({ ${options} }); ${rest}`;
}

const appFiles: Files = {
  "package.json": JSON.stringify({ name: "app", private: true, dependencies: { "@tanstack/react-router": "1.172.1", react: "19.3.1" } }),
  "src/routes/__root.tsx": `import { createRootRoute } from ${ROUTER}; export const Route = createRootRoute();`,
  "src/routes/login.tsx": fileRoute("/login"),
  "src/routes/posts.tsx": fileRoute("/posts"),
  "src/routes/posts/$id.tsx": fileRoute("/posts/$id"),
  "src/routes/_auth.tsx": fileRoute("/_auth"),
  "src/routes/_auth/team.tsx": fileRoute("/_auth/team"),
  "src/routes/_auth/team/edit.tsx": fileRoute("/_auth/team/edit"),
};

async function scanApp(context: TestContext, files: Files): Promise<ScanModel> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-tanstack-navigation-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, source] of Object.entries({ ...appFiles, ...files })) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return scan(root, await walkFiles(root));
}

/** `source -> URL` of the navigations, with `?` for a target that is not known. */
function navigations(model: ScanModel, kind = "navigates_to"): string[] {
  const nodes = new Map(model.nodes.map((node) => [node.id, node]));
  return model.edges.filter((edge) => edge.kind === kind).map(({ source, target }) => (
    `${nodes.get(source)?.display_name} -> ${nodes.get(target)?.properties.route_pattern ?? "?"}`
  )).sort();
}

const occurrences = (model: ScanModel): unknown[] => model.sites
  .filter(({ kind }) => kind === "navigates_to")
  .map(({ evidence }) => evidence[0]?.properties?.occurrence_kind).sort();

test("reads redirects, and the navigation of routes and route APIs", async (context) => {
  const model = await scanApp(context, {
    "src/nav.tsx": `
      import { getRouteApi, redirect, useNavigate } from ${ROUTER};
      import { Route } from "./routes/posts/$id";
      const api = getRouteApi("/posts/$id");
      export function plain() { throw redirect({ to: "/login", mask: { to: "/posts" } }); }
      export function ofRoute() { return Route.redirect({ to: "/login" }); }
      export function ofApi() { const local = getRouteApi("/login"); throw local.redirect({ to: "/posts" }); }
      export function routeHook() { const go = Route.useNavigate(); go({ to: "/login" }); }
      export function apiHook() { const go = api.useNavigate(); go({ to: "/login" }); }
      export function RouteLink() { return <Route.Link to="/login">x</Route.Link>; }
      export function ApiLink() { return <api.Link to="/login" />; }
    `,
    "src/routes/posts/$id.tsx": fileRoute("/posts/$id", 'beforeLoad: function guard() { throw redirect({ to: "/login" }); }'),
  });
  assert.deepEqual(navigations(model), [
    "ApiLink -> /login", "RouteLink -> /login", "apiHook -> /login", "guard -> /login", "ofApi -> /posts",
    "ofRoute -> /login", "plain -> /login", "routeHook -> /login",
  ]);
  assert.deepEqual(occurrences(model).filter((kind) => kind === "tanstack_redirect").length, 4);
  const environments = model.sites.filter(({ kind }) => kind.endsWith("s_to")).map(({ evidence, condition }) => (
    `${evidence[0]?.properties?.occurrence_kind} ${JSON.stringify(condition).includes('"value":"server"') ? "server" : "browser"}`
  ));
  assert.deepEqual([...new Set(environments)].sort(), ["tanstack_jsx_navigation browser", "tanstack_navigation_call browser", "tanstack_redirect server", "tanstack_redirect_mask server"]);
});

test("a relative target starts from the route or the path that the code states", async (context) => {
  const model = await scanApp(context, {
    "src/nav.tsx": `
      import { getRouteApi, Link, useNavigate } from ${ROUTER};
      import { Route } from "./routes/posts/$id";
      const team = getRouteApi("/_auth/team/edit");
      export function LinkFrom() { return <Link from="/posts/$id" to="..">x</Link>; }
      export function LinkFromRoute() { return <Link from={Route.fullPath} to="..">x</Link>; }
      export function hookFrom() { const go = useNavigate({ from: "/posts" }); go({ to: "./$id" }); go({ from: "/team/edit", to: ".." }); }
      export function routeOrigin() { Route.useNavigate()({ to: "." }); }
      export function empty() { Route.useNavigate()({ to: "" }); }
      export function pathless() { team.useNavigate()({ to: ".." }); }
      export function LinkFromId() { return <Link from={Route.id} to="..">x</Link>; }
      export function byId() { throw team.redirect({ to: ".." }); }
      export function named(id: string) { const go = getRouteApi(id).useNavigate(); go({ to: "/login" as const }); go({ to: ".." }); }
      export function unknown() { const go = useNavigate(); go({ to: ".." }); }
      export function partlyKnown(ok: boolean) { const go = useNavigate(); go({ to: ok ? "/login" : "posts" }); }
      export function otherRoute() { getRouteApi("/elsewhere/page").useNavigate()({ to: "../../login" }); }
      export function hiddenFrom(from: any) { Route.useNavigate()({ from, to: ".." }); }
      export function Browser() { return <Link from="/posts/$id" unsafeRelative="path" to="login" />; }
      export function Masked() { return <Link from="/posts/$id" to="." mask={{ from: "/team/edit", to: ".." }} />; }
    `,
  });
  assert.deepEqual(navigations(model), [
    "Browser -> ?", "LinkFrom -> /posts", "LinkFromId -> ?", "LinkFromRoute -> /posts", "Masked -> /posts/$id", "byId -> ?", "empty -> /posts/$id", "hiddenFrom -> ?", "hookFrom -> /posts/$id", "hookFrom -> /team", "named -> /login", "named -> ?", "otherRoute -> ?", "partlyKnown -> ?", "pathless -> /team", "routeOrigin -> /posts/$id", "unknown -> ?",
  ]);
  assert.deepEqual(navigations(model, "masks_to"), ["Masked -> /team"]);
});

test("a route API with the custom ID of a code route starts from the URL of that route", async (context) => {
  const model = await scanApp(context, {
    "src/main.tsx": `
      import { createRootRoute, createRoute, getRouteApi } from ${ROUTER};
      const rootRoute = createRootRoute();
      const layoutRoute = createRoute({ getParentRoute: () => rootRoute, id: "layout" });
      const listRoute = createRoute({ getParentRoute: () => layoutRoute, path: "/list" });
      const itemRoute = createRoute({ getParentRoute: () => listRoute, path: "$itemId" });
      rootRoute.addChildren([layoutRoute.addChildren([listRoute.addChildren([itemRoute])])]);
      export function up() { getRouteApi("/layout/list/$itemId").useNavigate()({ to: ".." }); }
    `,
  });
  assert.deepEqual(navigations(model), ["up -> /list"]);
});

test("a route ID that two routers of a package use has no known URL", async (context) => {
  const router = (name: string, segment: string): string => `
    const ${name}Root = createRootRoute();
    const ${name}List = createRoute({ getParentRoute: () => ${name}Root, path: "${segment}" });
    const ${name}Layout = createRoute({ getParentRoute: () => ${name}Root, id: "detail", ${name === "a" ? "" : 'path: "/users/$id"'} });
    ${name}Root.addChildren([${name}List, ${name}Layout]);`;
  const model = await scanApp(context, {
    "src/main.tsx": `
      import { createRootRoute, createRoute, getRouteApi } from ${ROUTER};
      ${router("a", "/posts-a")} ${router("b", "/users")}
      export function up() { getRouteApi("/detail").useNavigate()({ to: "../posts" }); }
    `,
  });
  assert.deepEqual(navigations(model), ["up -> ?"]);
});

test("a route ID that a virtual tree uses twice has no known URL", async (context) => {
  const model = await scanApp(context, {
    "vite.config.ts": `import { tanstackRouter } from "@tanstack/router-plugin/vite"; import { layout, rootRoute, route } from "@tanstack/virtual-file-routes";
      export default { plugins: [tanstackRouter({ virtualRouteConfig: rootRoute("__root.tsx", [layout("app", "_auth.tsx", []), route("/_app", "login.tsx")]) })] };`,
    "src/nav.tsx": `import { getRouteApi } from ${ROUTER}; export function up() { getRouteApi("/_app").useNavigate()({ to: "." }); }`,
  });
  assert.deepEqual(navigations(model), ["up -> ?"]);
});

test("follows a link of a workspace package without routes", async (context) => {
  const model = await scanApp(context, {
    "pnpm-workspace.yaml": "packages: [packages/*]",
    "packages/ui/package.json": JSON.stringify({ name: "@app/ui", private: true, exports: "./link.tsx", dependencies: { "@tanstack/react-router": "1.172.1" } }),
    "packages/ui/link.tsx": `import { createLink } from ${ROUTER}; export const AppLink = createLink("a");`,
    "src/nav.tsx": 'import { AppLink } from "../packages/ui/link"; export function App() { return <AppLink to="/login" />; }',
  });
  assert.deepEqual(navigations(model), ["App -> /login"]);
});

test("a physical file below a virtual route with a custom URL has no known URL", async (context) => {
  const model = await scanApp(context, {
    "vite.config.ts": `import { tanstackRouter } from "@tanstack/router-plugin/vite"; import { physical, rootRoute, route } from "@tanstack/virtual-file-routes";
      export default { plugins: [tanstackRouter({ virtualRouteConfig: rootRoute("__root.tsx", [route("/_internal", "login.tsx", [physical("/", "pages")])]) })] };`,
    "src/routes/index.tsx": fileRoute("/"),
    "src/routes/pages/page.tsx": fileRoute("/_internal/page", "", 'export function up() { Route.useNavigate()({ to: ".." }); }'),
  });
  assert.deepEqual(navigations(model), ["up -> ?"]);
});

test("a file route and a code route with one ID have no known URL", async (context) => {
  const model = await scanApp(context, {
    "src/helper.tsx": `import { createRootRoute, createRoute } from ${ROUTER}; const rootRoute = createRootRoute();
      export const userRoute = createRoute({ getParentRoute: () => rootRoute, id: "posts", path: "/users/$id" });`,
    "src/nav.tsx": `import { getRouteApi } from ${ROUTER}; export function up() { getRouteApi("/posts").useNavigate()({ to: "." }); }`,
  });
  assert.deepEqual(navigations(model), ["up -> ?"]);
});

test("a route API of a virtual route starts from the URL that the config states", async (context) => {
  const model = await scanApp(context, {
    "vite.config.ts": `import { tanstackRouter } from "@tanstack/router-plugin/vite"; import { index, rootRoute, route } from "@tanstack/virtual-file-routes";
      export default { plugins: [tanstackRouter({ virtualRouteConfig: rootRoute("__root.tsx", [route("/_internal", "login.tsx", [route("/page", "posts.tsx")])]) })] };`,
    "src/routes/posts.tsx": fileRoute("/_internal/page", "", 'export function ofRoute() { throw Route.redirect({ to: ".." }); }'),
    "src/routes/posts.lazy.tsx": `import { createLazyFileRoute } from ${ROUTER}; export const Route = createLazyFileRoute("/_internal/page")({}); export function ofLazy() { throw Route.redirect({ to: ".." }); }`,
    "src/nav.tsx": `import { getRouteApi } from ${ROUTER}; export function up() { getRouteApi("/_internal/page").useNavigate()({ to: ".." }); }`,
  });
  assert.deepEqual(navigations(model), ["ofLazy -> /_internal", "ofRoute -> /_internal", "up -> /_internal"]);
});

test("resolves a relative target as the router does", () => {
  for (const [origin, target, expected] of [
    ["/posts/$id", "..", "/posts"], ["/posts/$id", ".", "/posts/$id"], ["/posts/", "./new", "/posts/new"], ["/posts", "new", "/posts/new"],
    ["/posts", "../../..", "/"], ["/", "..", "/"], ["/posts", "/login", "/login"], ["/posts/$id", "../", "/posts"], [null, "login", null], ["", "login", null], [null, "/login", "/login"],
  ] as const) assert.equal(resolveNavigationPath(origin, target), expected, `${origin} ${target}`);
});

test("follows a link that createLink makes, also through a component and another file", async (context) => {
  const model = await scanApp(context, {
    "src/ui/link.tsx": `
      import { createLink, type LinkComponent } from ${ROUTER};
      const Created = createLink("a");
      export const AppLink: LinkComponent<"a"> = (props) => <Created preload="intent" {...(props as any)} />;
      export const RestLink = ({ size, ...rest }: any) => { return <Created {...rest} />; };
      export const Other = (props: any) => <a {...props} />;
      export const Tile = ({ to, linkProps }: any) => <div title={to}><Created {...linkProps} /></div>;
      export const AdminLink = ({ to, ...rest }: any) => <Created to={"/admin" + to} {...rest} />;
      export const LoginLink = (props: any) => <Created {...props} to="/login" />;
      export const FixedLink = (props: any) => <Created {...props} from="/posts/$id" />;
      export const OwnFrom = ({ from, ...rest }: any) => <Created title={from} {...rest} />;
      export const Either = (props: any) => props.admin ? <Created from="/team/edit" {...props} /> : <Created from="/posts/$id" {...props} />;
      export const Menu = (props: any) => <ul>{props.items.map((props: any) => <Created {...props} />)}</ul>;
      export const PostLink = (props: any) => <Created from="/posts/$id" {...props} />;
    `,
    "src/ui/index.ts": 'export * from "./link";',
    "src/nav.tsx": `
      import { AdminLink, AppLink, Either, FixedLink, LoginLink, Menu, Other, OwnFrom, PostLink, RestLink, Tile } from "./ui";
      export function App() { return <AppLink to="/login" />; }
      export function Rest() { return <RestLink to="/posts">x</RestLink>; }
      export function Admin() { return <AdminLink to="/posts" />; }
      export function Login() { return <LoginLink to="/posts" />; }
      export function Fixed() { return <FixedLink from="/login" to=".." />; }
      export function Own() { return <OwnFrom from="/posts/$id" to=".." />; }
      export function Both() { return <><Either to=".." /><Either to="/login" /></>; }
      export function List() { return <Menu to="/login" items={[]} />; }
      export function Up() { return <PostLink to=".." />; }
      export function Tiled() { return <Tile to="/login" linkProps={{ to: "/posts" }} />; }
      export function Plain() { return <Other to="/login" />; }
    `,
  });
  assert.deepEqual(navigations(model), ["App -> /login", "Both -> /login", "Both -> ?", "Rest -> /posts", "Up -> /posts", "anonymous function -> /login", "anonymous function -> ?"]);
});

test("reads linkOptions where they are used", async (context) => {
  const model = await scanApp(context, {
    "src/options.ts": `import { linkOptions } from ${ROUTER}; export const shared = linkOptions({ to: "/posts", mask: { to: "/login" } });`,
    "src/nav.tsx": `
      import { Link, linkOptions, redirect, useNavigate } from ${ROUTER};
      import { shared } from "./options";
      const opts = linkOptions({ to: "/login" });
      const dynamic = linkOptions(makeOptions());
      const partly = linkOptions({ ...makeOptions(), replace: true });
      let changing = { to: "/login" };
      changing = { to: "/posts" };
      declare function makeOptions(): any;
      const base = linkOptions({ to: ".." });
      const extended = linkOptions({ ...base, from: "/posts/$id" });
      export function Extended() { return <Link {...extended}>x</Link>; }
      export function Partly() { return <Link {...partly}>x</Link>; }
      export function Changing() { return <Link {...changing}>x</Link>; }
      export function Spread() { return <Link {...opts}>x</Link>; }
      export function Imported() { return <Link {...shared}>x</Link>; }
      export function call() { const go = useNavigate(); go(opts); }
      export function thrown() { throw redirect({ ...opts, replace: true }); }
      export function chosen(ok: boolean) { const go = useNavigate(); go(ok ? { to: "/login" } : { to: "/posts" }); }
      export function Added({ ok }: any) { return <Link to="/login" {...(ok && { to: "/posts" })}>x</Link>; }
      const links = { home: linkOptions({ to: "/login" }), tabs: linkOptions([{ to: "/posts" }]) };
      export function Member() { return <Link {...links.home}>x</Link>; }
      export function Tab() { return <Link {...links.tabs[0]}>x</Link>; }
      export function PropMember(props: any) { return <Link {...props.link}>x</Link>; }
      export function Later() { return <Link {...opts} to="/posts">x</Link>; }
      export function Earlier() { return <Link to="/posts" {...opts}>x</Link>; }
      export function Hidden() { return <Link {...dynamic}>x</Link>; }
      export function Passed(props: any) { return <Link {...props}>x</Link>; }
      export function PassedLast(props: any) { return <Link to="/login" {...props}>x</Link>; }
      export function SamePage() { return <Link search={{ page: 2 }}>x</Link>; }
    `,
  });
  assert.deepEqual(navigations(model), [
    "Added -> ?", "Changing -> ?", "Earlier -> /login", "Extended -> /posts", "Hidden -> ?", "Imported -> /posts", "Later -> /posts", "Member -> ?", "Partly -> ?", "PassedLast -> /login", "Spread -> /login", "Tab -> ?", "call -> /login", "chosen -> ?", "thrown -> /login",
  ]);
  assert.deepEqual(navigations(model, "masks_to"), ["Imported -> /login"]);
});

test("an option that later code can replace has no known target", async (context) => {
  const model = await scanApp(context, {
    "src/options.ts": 'export const shared = { to: "/login" }; export function change(key: "to") { shared[key] = "/posts"; }',
    "src/nav.tsx": `
      import { Link, linkOptions, redirect, useNavigate } from ${ROUTER};
      import { shared } from "./options";
      declare const key: string;
      let search: any = { page: 1 };
      const known = { replace: true };
      const written: any = { to: "/login", mask: { to: "/login" } };
      written.to = "/posts";
      written["mask"] = { to: "/posts" };
      const added: any = {};
      [added.to] = ["/posts"];
      const other: any = { to: "/login" };
      other.replace = true;
      export function After(overrides: { to?: "/posts" }) { const opts = linkOptions({ to: "/login", ...overrides }); return <Link {...opts} />; }
      export function Before(overrides: { to?: "/posts" }) { const opts = linkOptions({ ...overrides, to: "/login" }); return <Link {...opts} />; }
      export function from(overrides: any) { useNavigate()({ to: "..", from: "/posts/$id", ...overrides }); }
      export function computed() { throw redirect({ to: "/login", [key]: "/posts" }); }
      export function changing() { throw redirect({ to: "/login", ...search }); }
      export function readable(ok: boolean) { throw redirect({ to: "/login", ...known, ...(ok && { replace: true }), ...(ok ? { search: {} } : undefined), ...(ok ? known : null), ...(ok ? known : false) }); }
      const anyKey: any = {};
      anyKey[key] = "/posts";
      export function writesAny() { throw redirect({ to: "/login", ...anyKey }); }
      export function writes() { throw redirect(written); }
      export function adds() { throw redirect(added); }
      export function sets() { throw redirect(other); }
      export function imported() { throw redirect(shared); }
      export function local() { const opts: any = { to: "/login" }; opts.to = "/posts"; throw redirect(opts); }
      export function sameName() { const opts = { to: "/login" }; return () => { const opts: any = {}; opts.to = "/posts"; throw redirect(opts); }; }
      export function outer() { const opts = { to: "/login" }; (() => { const opts: any = {}; opts.to = "/posts"; })(); throw redirect(opts); }
    `,
  });
  assert.deepEqual(navigations(model), [
    "After -> ?", "Before -> /login", "adds -> ?", "anonymous function -> ?", "changing -> ?", "computed -> ?", "from -> ?", "imported -> ?",
    "local -> ?", "outer -> /login", "readable -> /login", "sets -> /login", "writes -> ?", "writesAny -> ?",
  ]);
  assert.deepEqual(navigations(model, "masks_to"), ["writes -> ?"]);
});

test("options that the source does not show can add an origin or a target", async (context) => {
  const model = await scanApp(context, {
    "src/nav.tsx": `
      import { getRouteApi, Link, redirect, useNavigate } from ${ROUTER};
      const api = getRouteApi("/posts/$id");
      export function spread(overrides: any) { const go = useNavigate({ from: "/posts/$id" }); go({ ...overrides, to: ".." }); go({ ...overrides, to: "/login" }); }
      export function known() { const go = useNavigate({ from: "/posts/$id" }); go({ ...{ replace: true }, to: ".." }); }
      export function own(overrides: any) { useNavigate()({ ...overrides, from: "/posts/$id", to: ".." }); }
      export function Attributes({ id }: any) { const attrs: any = {}; attrs["data-" + id] = true; return <Link to="/login" {...attrs} />; }
      export function hook(options: any) { useNavigate(options)({ to: ".." }); }
      export function ApiLink(props: any) { return <api.Link {...props} to=".." />; }
      export function masked(overrides: any) { throw redirect({ to: "/login", mask: { ...overrides } }); }
      export function maskOrigin(overrides: any) { useNavigate({ from: "/posts/$id" })({ to: "/login", mask: { ...overrides, to: ".." } }); }
      export function keyed(key: "to") { const opts: any = {}; opts[key] = "/posts"; throw redirect(opts); }
      export function alias(key: "to") { const opts: any = {}; opts[key] = "/posts"; const other = opts; throw redirect(other); }
      export function inside(key: "to", ok: boolean) { const opts: any = {}; opts[key] = "/posts"; throw redirect(ok ? { replace: true, ...opts } : undefined); }
      export function ownBehind(key: string) { const opts: any = {}; opts[key] = 1; const go = useNavigate(); go({ ...opts, from: "/posts/$id", to: ".." }); go({ [key]: 1, from: "/posts/$id", to: "." }); }
      export function computed(key: "to") { throw redirect({ [key]: "/posts" }); }
      export function passed(overrides: any) { throw redirect(overrides); }
    `,
  });
  assert.deepEqual(navigations(model), [
    "ApiLink -> /posts", "Attributes -> /login", "alias -> ?", "computed -> ?", "hook -> ?", "inside -> ?", "keyed -> ?", "known -> /posts", "maskOrigin -> /login", "masked -> /login", "own -> /posts", "ownBehind -> /posts", "ownBehind -> /posts/$id", "spread -> /login", "spread -> ?",
  ]);
  assert.deepEqual(navigations(model, "masks_to"), ["maskOrigin -> ?", "masked -> ?"]);
});

test("a condition leads to known routes only when each branch does", async (context) => {
  const model = await scanApp(context, {
    "src/nav.tsx": `
      import { redirect } from ${ROUTER};
      export function dynamic(ok: boolean, next: string) { throw redirect({ to: ok ? "/login" : next }); }
      export function missing(ok: boolean) { throw redirect({ to: ok ? "/login" : "/elsewhere" }); }
      export function both(ok: boolean) { throw redirect({ to: ok ? "/login" : "/posts" }); }
      export function nested(ok: boolean, isNew: boolean) { throw redirect({ to: ok ? "/login" : (isNew ? "/posts" : "/team") }); }
    `,
  });
  assert.deepEqual(navigations(model), [
    "both -> /login", "both -> /posts", "dynamic -> ?", "missing -> ?", "nested -> /login", "nested -> /posts", "nested -> /team",
  ]);
  const unresolved = model.sites.filter(({ kind, resolution_status: status }) => kind === "navigates_to" && status === "unresolved");
  assert.deepEqual(unresolved.map(({ specifier }) => specifier).sort(), ["/login | /elsewhere", "/login | <dynamic-route>"]);
});

test("a relative target of a route mask starts from an unknown place", async (context) => {
  const model = await scanApp(context, {
    "src/routes/posts/$id.tsx": fileRoute("/posts/$id", "", `import { createRouteMask } from ${ROUTER}; export const up = createRouteMask({ routeTree: {} as any, from: "/posts/$id", to: ".." });`),
  });
  assert.deepEqual(navigations(model, "masks_to"), ["tanstack-router:tanstack-file-route:/posts/$id -> ?"]);
});

test("a route mask starts from the route itself, not from others with its URL", async (context) => {
  const route = (factory: string, id: string): string => `import { ${factory} } from ${ROUTER}; export const Route = ${factory}("${id}")({});`;
  const model = await scanApp(context, {
    "src/routes/posts/$id.lazy.tsx": route("createLazyFileRoute", "/posts/$id"),
    "src/routes/index.tsx": route("createFileRoute", "/"),
    "src/routes/news.lazy.tsx": route("createLazyFileRoute", "/news"),
    "src/routes/news/index.tsx": route("createFileRoute", "/news/"),
    "src/routes/shop/_layout.tsx": route("createFileRoute", "/shop/_layout"),
    "src/routes/shop/_layout/index.tsx": route("createFileRoute", "/shop/_layout/"),
    "src/router.tsx": `
      import { createRouteMask, createRouter } from ${ROUTER};
      const masks = [
        createRouteMask({ from: "/posts/$id", to: "/posts" }), createRouteMask({ from: "/", to: "/posts" }), createRouteMask({ from: "/news", to: "/posts" }),
        createRouteMask({ from: "/shop", to: "/posts" }),
      ];
      export const router = createRouter({ routeMasks: masks, basepath: "/app" });
    `,
  });
  assert.deepEqual(navigations(model, "masks_to").map((edge) => edge.replace("tanstack-router:", "")).sort(), [
    "tanstack-file-route:/app -> /app/posts", "tanstack-file-route:/app/posts/$id -> /app/posts", "tanstack-lazy-file-route:/app/news -> /app/posts",
  ]);
  // Only a layout has that URL.
  assert.equal(maskDiagnostics(model).length, 1);
});

const maskDiagnostics = (model: ScanModel): string[] => model.diagnostics
  .filter(({ code }) => code === "web.tanstack_route_mask_unresolved").map(({ path: file, message }) => `${file}: ${message}`);

test("a route mask starts from the route that it names, in another file and beside other routes", async (context) => {
  const mask = (from: string, to = '"/posts"'): string => `createRouteMask({ routeTree, from: ${from}, to: ${to} })`;
  const files = await scanApp(context, {
    "src/router.tsx": `
      import { createRouteMask, createRouter } from ${ROUTER};
      import { routeTree } from "./routeTree.gen";
      export const router = createRouter({ routeTree, routeMasks: [${mask('"/posts/$id"')}] });
    `,
  });
  assert.deepEqual(navigations(files, "masks_to"), ["tanstack-router:tanstack-file-route:/posts/$id -> /posts"]);
  assert.deepEqual(maskDiagnostics(files), []);

  const code = await scanApp(context, {
    "src/router.tsx": `
      import { createRootRoute, createRoute, createRouteMask, createRouter } from ${ROUTER};
      const rootRoute = createRootRoute();
      const photo = createRoute({ getParentRoute: () => rootRoute, path: "/photos/$id" });
      const modal = createRoute({ getParentRoute: () => rootRoute, path: "/photos/$id/modal" });
      const routeTree = rootRoute.addChildren([photo, modal]);
      export const router = createRouter({ routeTree, routeMasks: [${mask('"/photos/$id/modal"', '"/photos/$id"')}] });
    `,
  });
  assert.deepEqual(navigations(code, "masks_to"), ["tanstack-router:tanstack-code-route:/photos/$id/modal -> /photos/$id"]);
});

test("a route mask without one known source is reported", async (context) => {
  const model = await scanApp(context, {
    "src/router.tsx": `
      import { createRootRoute, createRouteMask } from ${ROUTER};
      const other = createRootRoute();
      export const masks = (from: string, options: any) => [
        createRouteMask({ from: "/missing", to: "/posts" }), createRouteMask({ from, to: "/posts" }), createRouteMask(options),
      ];
    `,
  });
  assert.deepEqual(navigations(model, "masks_to"), []);
  assert.deepEqual(maskDiagnostics(model).map((message) => message.replace(/ does not .*/u, "")), [
    "src/router.tsx: TanStack Router createRouteMask from <dynamic-route>", "src/router.tsx: TanStack Router createRouteMask from /missing",
  ]);
});

test("reads options that many objects and components share only once", { timeout: 60_000 }, async (context) => {
  const levels = Array.from({ length: 40 }, (_, index) => index + 1);
  const model = await scanApp(context, {
    "src/nav.tsx": `
      import { Link, linkOptions, redirect } from ${ROUTER};
      const a0 = { to: "/login" };
      ${levels.map((level) => `const a${level} = { ...a${level - 1}, ...a${level - 1} };`).join("\n")}
      const b0 = linkOptions({ replace: true });
      ${levels.map((level) => `const b${level} = linkOptions({ ...b${level - 1}, ...b${level - 1} });`).join("\n")}
      export function shared() { throw redirect(a40); }
      export function readable() { throw redirect({ to: "/posts", ...b40 }); }
      export function Local() {
        const L0 = (props: any) => <Link {...props} />;
        ${levels.map((level) => `const L${level} = (props: any) => <><L${level - 1} {...props} /><L${level - 1} {...props} /></>;`).join("\n")}
        return <L40 to="/login" />;
      }
    `,
  });
  assert.deepEqual(navigations(model), ["Local -> /login", "readable -> /posts", "shared -> /login"]);
});

test("a variable navigates only in the function that has it", async (context) => {
  const model = await scanApp(context, {
    "src/nav.tsx": `
      import { useNavigate } from ${ROUTER};
      export function first() { const go = useNavigate(); return () => go({ to: "/login" }); }
      export function second(go: (options: { to: string }) => void) { go({ to: "/posts" }); }
      export function third() { const go = (options: { to: string }) => options; return go({ to: "/posts" }); }
      const tab = { to: "/login" };
      const lastOf = ([, value]: [string, string]) => value;
      lastOf(["a", "b"]);
      export function loop(tabs: Array<typeof tab>) { const go = useNavigate(); for (const tab of tabs) go(tab); }
      export function choice(kind: string) { const go = useNavigate(); switch (kind) { case "a": const tab = { to: "/posts" }; go(tab); } }
    `,
    "src/other.ts": 'export function other(page: any) { page.navigate({ to: "/login" }); }',
  });
  assert.deepEqual(navigations(model), ["anonymous function -> /login", "choice -> /posts"]);
});

test("components that render each other are links in any order", async (context) => {
  const model = await scanApp(context, {
    "src/nav.tsx": `
      import { Link } from ${ROUTER};
      const A = (props: any) => <><B {...props} /><Link {...props} /></>;
      const B = (props: any) => <A {...props} />;
      export function First() { return <A to="/login" />; }
      export function Second() { return <B to="/posts" />; }
    `,
  });
  assert.deepEqual(navigations(model), ["First -> /login", "Second -> /posts"]);
});

test("a name that leads back to itself ends", async (context) => {
  const model = await scanApp(context, {
    "src/a.tsx": `import { Link } from ${ROUTER}; import { b } from "./b"; export const a = { ...b }; export function A() { return <Link {...a} />; }`,
    "src/b.tsx": `import { Link, linkOptions } from ${ROUTER}; import { a } from "./a"; export const b = { ...a };
      export function B() { const Loop = Loop.Link; const c = d; const d = c; const e = linkOptions(c); const Round = () => <Link {...e} />; const again = again(again); const r = r.redirect({ to: "/login" }); again({ to: "/login" }); return <Loop to="/login" />; }`,
  });
  assert.deepEqual(navigations(model), ["anonymous function -> ?"]);
  assert.deepEqual(model.diagnostics.filter(({ code }) => code.includes("discarded")), []);
});
