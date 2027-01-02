import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";

/** An app that uses both Router and Start, as it is for React. */
const REACT_APP: Readonly<Record<string, string>> = {
  "package.json": JSON.stringify({ name: "app", private: true, dependencies: { "@tanstack/react-router": "1.172.1", "@tanstack/react-start": "1.170.3" } }),
  "vite.config.ts": 'import { tanstackStart } from "@tanstack/react-start/plugin/vite"; export default { plugins: [tanstackStart()] };',
  "src/posts.ts": `
    import { createMiddleware, createServerFn } from "@tanstack/react-start";
    const log = createMiddleware().server(({ next }) => next());
    export const getPosts = createServerFn().middleware([log]).handler(async () => ["a"]);
  `,
  "src/routes/__root.tsx": 'import { createRootRoute, Outlet } from "@tanstack/react-router"; export const Route = createRootRoute({ component: Outlet });',
  "src/routes/index.tsx": `
    import { createFileRoute, Link } from "@tanstack/react-router";
    import { getPosts } from "../posts";
    export const Route = createFileRoute("/")({ loader: () => getPosts(), component: Home });
    function Home() { return <Link to="/about">About</Link>; }
  `,
  "src/routes/about.tsx": 'import { createFileRoute, redirect } from "@tanstack/react-router"; export const Route = createFileRoute("/about")({ beforeLoad: () => { throw redirect({ to: "/" }); } });',
  "src/router.tsx": `
    import { createRouteMask, createRouter } from "@tanstack/react-router";
    import { routeTree } from "./routeTree.gen";
    export const getRouter = () => createRouter({ routeTree, basepath: "/app", routeMasks: [createRouteMask({ routeTree, from: "/about", to: "/" })] });
  `,
};
const FRAMEWORK_EDGES = ["handled_by", "loads", "masks_to", "navigates_to", "parent_route", "renders", "route_entry", "rpc_call"];

/** What the scan says about the frameworks of an app. */
async function frameworkFacts(context: TestContext, library: string): Promise<{ edges: string[]; codes: string[] }> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-tanstack-packages-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, source] of Object.entries(REACT_APP)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source.replaceAll("@tanstack/react-", `@tanstack/${library}-`));
  }
  const model = await scan(root, await walkFiles(root));
  const names = new Map(model.nodes.map(({ id, display_name: name }) => [id, name.replace(`@tanstack/${library}-`, "@tanstack/react-")]));
  return {
    edges: model.edges.map(({ kind, source, target }) => `${kind} ${names.get(source)} -> ${names.get(target)}`).sort(),
    codes: model.diagnostics.map(({ code }) => code).filter((code) => code !== "web.best_effort_framework_version").sort(),
  };
}

test("an app with the packages for Solid or Vue has the relations of the same app for React", async (context) => {
  const react = await frameworkFacts(context, "react");
  const kinds = new Set(react.edges.map((edge) => edge.split(" ")[0]!));
  assert.deepEqual(FRAMEWORK_EDGES.filter((kind) => !kinds.has(kind)), []);
  for (const library of ["solid", "vue"]) assert.deepEqual(await frameworkFacts(context, library), react, library);
});
