import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { type TanStackRouterBuildObservation, validateTanStackRouterBuildObservation } from "../src/tanstack-router-build-observer";
import { type TanStackStartBuildObservation, validateTanStackStartBuildObservation } from "../src/tanstack-start-build-observer";

const run = promisify(execFile);

/** Builds a project with the real Vite and TanStack packages, and returns what the bundled observer wrote. */
async function observeBuild<Observation>(adapter: "tanstack-router" | "tanstack-start", files: Record<string, string>): Promise<Observation> {
  const root = await mkdtemp(path.join(tmpdir(), `depgraph-${adapter}-vite-`));
  try {
    const project = path.join(root, "project");
    const output = path.join(root, "output");
    await mkdir(output);
    for (const [name, contents] of Object.entries({ "package.json": '{"type":"module"}', ...files })) {
      await mkdir(path.dirname(path.join(project, name)), { recursive: true });
      await writeFile(path.join(project, name), contents);
    }
    await symlink(path.resolve("node_modules"), path.join(project, "node_modules"), "junction");
    await run(process.execPath, ["build.mjs"], {
      cwd: project,
      env: {
        ...process.env,
        DEPGRAPH_OBSERVER: pathToFileURL(path.resolve(`dist/${adapter}-build-observer.mjs`)).href,
        DEPGRAPH_OUTPUT_DIR: output,
        DEPGRAPH_TANSTACK_ROUTER_VERSION: "1.172.1",
        DEPGRAPH_TANSTACK_START_VERSION: "1.170.3",
      },
    });
    return JSON.parse(await readFile(path.join(output, `${adapter}-build-observation.json`), "utf8"));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

describe("a build with the real Vite 8", { concurrency: true }, () => {
test("observes a build of TanStack Start with Vite 8", async () => {
  const observation = await observeBuild<TanStackStartBuildObservation>("tanstack-start", {
    "build.mjs": `
      import { createBuilder } from "vite";
      import { tanstackStart } from "@tanstack/react-start/plugin/vite";
      const observer = await import(process.env.DEPGRAPH_OBSERVER);
      const builder = await createBuilder({ configFile: false, logLevel: "error", plugins: [tanstackStart(), observer.default()] });
      await builder.buildApp();
    `,
    "src/router.tsx": `
      import { createRouter } from "@tanstack/react-router";
      import { routeTree } from "./routeTree.gen";
      export const getRouter = () => createRouter({ routeTree });
    `,
    "src/posts.ts": `
      import { createServerFn } from "@tanstack/react-start";
      export const getPosts = createServerFn().handler(async () => ["a"]);
    `,
    "src/routes/__root.tsx": `
      import { createRootRoute, HeadContent, Outlet, Scripts } from "@tanstack/react-router";
      export const Route = createRootRoute({
        component: () => <html><head><HeadContent /></head><body><Outlet /><Scripts /></body></html>,
      });
    `,
    "src/routes/index.tsx": `
      import { createFileRoute } from "@tanstack/react-router";
      import { getPosts } from "../posts";
      export const Route = createFileRoute("/")({ loader: () => getPosts(), component: () => <p>home</p> });
    `,
  });
  validateTanStackStartBuildObservation(observation);
  assert.deepEqual(observation.builds.map((build) => build.vite_environment), ["client", "ssr"]);
  assert.deepEqual(observation.server_functions.map((fn) => fn.export_name), ["getPosts"]);
  const server = observation.builds.find((build) => build.vite_environment === "ssr");
  assert.ok(server?.modules.some((module) => module.module_kind === "external"));
});

test("observes a build of TanStack Router with Vite 8, given the plugins as the project lists them", async () => {
  const observation = await observeBuild<TanStackRouterBuildObservation>("tanstack-router", {
    "build.mjs": `
      import { build } from "vite";
      import { tanstackRouter } from "@tanstack/router-plugin/vite";
      const serverOnly = { name: "project:server-only", apply: "serve" };
      const existingVitePlugins = [false, tanstackRouter({ target: "react", autoCodeSplitting: true }), serverOnly];
      const observer = await import(process.env.DEPGRAPH_OBSERVER);
      const options = { configFile: false, logLevel: "error" };
      // The first build writes src/routeTree.gen.ts, which a project has under version control.
      await build({ ...options, plugins: existingVitePlugins });
      await build({ ...options, plugins: [...existingVitePlugins, observer.default({ existingVitePlugins })] });
    `,
    "index.html": '<div id="app"></div><script type="module" src="/src/main.tsx"></script>',
    "src/main.tsx": `
      import { createRoot } from "react-dom/client";
      import { RouterProvider, createRouter } from "@tanstack/react-router";
      import { routeTree } from "./routeTree.gen";
      createRoot(document.getElementById("app")!).render(<RouterProvider router={createRouter({ routeTree })} />);
    `,
    "src/routes/__root.tsx": `
      import { createRootRoute, Outlet } from "@tanstack/react-router";
      export const Route = createRootRoute({ component: Outlet });
    `,
    "src/routes/index.tsx": `
      import { createFileRoute } from "@tanstack/react-router";
      export const Route = createFileRoute("/")({ component: () => <p>home</p> });
    `,
  });
  validateTanStackRouterBuildObservation(observation);
  assert.deepEqual(observation.routes.map((route) => route.full_path), ["/", "/"]);
  assert.ok(observation.builds.flatMap((build) => build.modules).some((module) => module.module_kind === "virtual"));
});
});
