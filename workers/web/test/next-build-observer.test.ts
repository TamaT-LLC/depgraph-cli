import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import {
  NEXT_BUILD_OBSERVER,
  NEXT_BUILD_OBSERVER_CAPABILITY,
  NEXT_BUILD_OBSERVER_VERSION,
  NextBuildObserverError,
  buildNextObservedGraph,
  collectNextBuildObservation,
  composeNextBuildObserver,
  detectNextAdapterCapability,
  nextBuildProtocolEvents,
  nextBuildFailureDiagnostic,
  preflightNextBuildObserver,
  type NextAdapterBuildContext,
  type NextBuildObservation,
  type NextBuildProvenance,
} from "../src/next-build-observer";
import { stableId } from "../src/ids";
import { canonicalizeCondition, type GraphEdge, type GraphNode, type JsonValue } from "../src/types";

const digest = (character: string): string => character.repeat(64);
const pathDigest = (value: string): string => createHash("sha256").update(value).digest("hex");
const execute = promisify(execFile);

async function nextBuildFixture<T>(name: string): Promise<T> {
  return JSON.parse(
    await readFile(new URL(`fixtures/next-build/${name}.json`, import.meta.url), "utf8"),
  ) as T;
}

function buildContext(overrides: Partial<NextAdapterBuildContext> = {}): NextAdapterBuildContext {
  return {
    nextVersion: "16.2.9",
    buildId: "private-build-id",
    projectDir: "/repo/apps/site",
    repoRoot: "/repo",
    distDir: "/repo/apps/site/.next",
    config: {
      output: "standalone",
      basePath: "/docs",
      trailingSlash: true,
      reactStrictMode: true,
      adapterPath: "/trusted/depgraph-next-adapter.mjs",
      env: { PRIVATE_TOKEN: "must-not-be-persisted" },
      webpack() { throw new Error("config function must not be inspected"); },
    },
    routing: {
      beforeMiddleware: [],
      beforeFiles: [{
        source: "/legacy", sourceRegex: "^/legacy$", destination: "/docs", status: 307,
        headers: { authorization: "must-not-be-persisted" },
      }],
      afterFiles: [],
      dynamicRoutes: [],
      onMatch: [],
      fallback: [],
      shouldNormalizeNextData: false,
      rsc: { header: "must-not-be-persisted" },
    },
    outputs: {
      pages: [],
      pagesApi: [],
      appPages: [{
        id: "private-output-id",
        type: "APP_PAGE",
        pathname: "/docs/products/[id]",
        sourcePage: "/products/[id]",
        filePath: "/repo/apps/site/.next/server/app/products/[id]/page.js",
        runtime: "nodejs",
        assets: {
          "apps/site/.next/server/chunks/shared.js": "/repo/apps/site/.next/server/chunks/shared.js",
        },
        wasmAssets: {},
        config: {
          maxDuration: 15,
          preferredRegion: ["iad1", "hnd1"],
          env: { API_SECRET: "must-not-be-persisted" },
        },
      }],
      appRoutes: [],
      prerenders: [],
      staticFiles: [],
    },
    ...overrides,
  };
}

async function observation(): Promise<NextBuildObservation> {
  return collectNextBuildObservation(buildContext(), (_absolutePath, logicalPath) => (
    logicalPath.endsWith("shared.js") ? digest("b") : digest("a")
  ));
}

const provenance: NextBuildProvenance = {
  build_run_id: "next-build-run-1",
  profile_id: "web:next:production",
  command_plan_digest: digest("c"),
  toolchain_executable_digest: digest("d"),
  environment_key_set_digest: digest("e"),
  validated_output_digest: digest("f"),
};

function baseRoute(idSuffix = "one", runtime: string = "nodejs"): GraphNode {
  const identity: Record<string, JsonValue> = {
    framework: "next",
    package_locator: "npm:workspace:site@1.0.0#apps/site",
    route_kind: "next-app-page",
    environment: "server",
    router_instance: "next:npm:workspace:site@1.0.0#apps/site:app",
    route_pattern: "/docs/products/[id]",
    discriminator: idSuffix,
  };
  const id = stableId("route", identity);
  return {
    id,
    kind: "route",
    locator: `route://next/${id}`,
    display_name: "/docs/products/[id]",
    properties: {
      framework: "next",
      route_pattern: "/docs/products/[id]",
      source_path: "apps/site/src/app/products/[id]/page.tsx",
      runtime,
      canonical_identity: identity,
    },
  };
}

function sourceRoute(): GraphNode {
  return {
    id: "route:source-next-products",
    kind: "route",
    locator: "route://next/site/docs/products/[id]",
    display_name: "next:/docs/products/[id]",
    properties: {
      framework: "next",
      pattern: "/docs/products/[id]",
      router_instance: "package:site",
      package_id: "package:site",
      environment: "server",
    },
  };
}

function pageComponent(): GraphNode {
  return {
    id: "component:next-products-page",
    kind: "component",
    locator: "component://next/products-page",
    display_name: "ProductsPage",
    properties: {
      framework: "next",
      component_kind: "next-app-page",
      source_path: "apps/site/src/app/products/[id]/page.tsx",
      environment: "server",
    },
  };
}

function renderEdge(route: GraphNode, component: GraphNode): GraphEdge {
  return {
    id: "edge:next-products-render",
    source: route.id,
    target: component.id,
    kind: "renders",
    site_id: "site:next-products-render",
    phase: "semantic",
    environment: "server",
    profile_id: "profile:safe",
    condition: canonicalizeCondition({ op: "all", conditions: [] }),
    resolution_status: "resolved",
    precision: "exact",
    generated: false,
    evidence: [],
  };
}

test("Next Adapter API capability is pinned to stable Next 16.2.x and later 16.x", () => {
  assert.deepEqual(detectNextAdapterCapability("16.2.0"), {
    capability: "next-adapter-api-16.2-v1",
    nextVersion: "16.2.0",
    existingAdapter: "absent",
  });
  assert.equal(detectNextAdapterCapability("16.9.3").capability, NEXT_BUILD_OBSERVER_CAPABILITY);
  for (const version of ["16.1.9", "16.2.0-canary.1", "17.0.0", "latest", "16.2"]) {
    assert.throws(
      () => detectNextAdapterCapability(version),
      (error: unknown) => error instanceof NextBuildObserverError
        && error.code === "web.next_build_version_unsupported",
      version,
    );
  }
});

test("preflight chains an existing adapter without replacement and preserves hook ordering", async () => {
  const calls: string[] = [];
  let captured: NextBuildObservation | null = null;
  const preflight = await preflightNextBuildObserver({
    nextVersion: "16.2.9",
    configuredAdapterPath: "existing-platform-adapter",
    observerAdapterPath: "depgraph-next-adapter",
    loadExistingAdapter: async (specifier) => {
      assert.equal(specifier, "existing-platform-adapter");
      calls.push("load");
      return {
        default: {
          name: "platform",
          modifyConfig(config: Record<string, unknown>) {
            calls.push("existing:modify");
            return { ...config, trailingSlash: true };
          },
          onBuildComplete() {
            calls.push("existing:complete");
          },
        },
      };
    },
    sink: {
      write(value) {
        calls.push("observer:write");
        captured = value;
      },
    },
    readArtifact: () => digest("a"),
  });
  assert.equal(preflight.capability.existingAdapter, "chainable");
  assert.equal(preflight.adapter.name, `${NEXT_BUILD_OBSERVER}+platform`);
  const context = buildContext();
  const modified = await preflight.adapter.modifyConfig!(context.config, {
    phase: "phase-production-build",
    nextVersion: "16.2.9",
  });
  assert.equal(modified.trailingSlash, true);
  await preflight.adapter.onBuildComplete!({ ...context, config: modified });
  assert.deepEqual(calls, ["load", "existing:modify", "existing:complete", "observer:write"]);
  assert.ok(captured !== null);
});

test("chain preflight fails closed before a caller can start the project build", async () => {
  let buildStarted = false;
  await assert.rejects(
    async () => {
      await preflightNextBuildObserver({
        nextVersion: "16.2.9",
        configuredAdapterPath: "existing-platform-adapter",
        observerAdapterPath: "depgraph-next-adapter",
        loadExistingAdapter: async () => ({ name: "invalid", onBuildComplete: "not-a-function" }),
        sink: { write() {} },
      });
      buildStarted = true;
    },
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_existing_adapter_invalid",
  );
  assert.equal(buildStarted, false);

  await assert.rejects(
    preflightNextBuildObserver({
      nextVersion: "16.2.9",
      configuredAdapterPath: "existing-platform-adapter",
      observerAdapterPath: "depgraph-next-adapter",
      sink: { write() {} },
    }),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_existing_adapter_chain_unavailable",
  );

  await assert.rejects(
    preflightNextBuildObserver({
      nextVersion: "16.2.9",
      configuredAdapterPath: "hostile-platform-adapter",
      observerAdapterPath: "depgraph-next-adapter",
      loadExistingAdapter: async () => new Proxy({}, {
        get(_target, property) {
          if (property === "then") return undefined;
          throw new Error("PRIVATE_TOKEN=raw-secret");
        },
      }),
      sink: { write() {} },
    }),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_existing_adapter_invalid"
      && !error.message.includes("raw-secret"),
  );
});

test("adapter and observer crashes are normalized without preserving raw error text", async () => {
  const context = buildContext();
  const existingCrash = composeNextBuildObserver({
    name: "platform",
    onBuildComplete() { throw new Error("PRIVATE_TOKEN=raw-secret"); },
  }, { write() {} }, () => digest("a"));
  await assert.rejects(
    async () => existingCrash.onBuildComplete!(context),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.message === "web.next_build_existing_adapter_complete_failed"
      && !error.message.includes("raw-secret"),
  );

  const sinkCrash = composeNextBuildObserver(null, {
    write() { throw new Error("SESSION_COOKIE=raw-secret"); },
  }, () => digest("a"));
  await assert.rejects(
    async () => sinkCrash.onBuildComplete!(context),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.message === "web.next_build_observer_sink_failed"
      && !error.message.includes("raw-secret"),
  );

  const diagnostic = nextBuildFailureDiagnostic(
    new Error("SESSION_COOKIE=raw-secret"),
    provenance.profile_id,
  );
  assert.equal(diagnostic.code, "web.next_build_observer_failed");
  assert.equal(JSON.stringify(diagnostic).includes("raw-secret"), false);
  const unsupported = nextBuildFailureDiagnostic(
    new NextBuildObserverError("web.next_build_version_unsupported"),
    provenance.profile_id,
  );
  assert.equal(unsupported.code, "web.next_build_version_unsupported");
});

test("observer keeps only allowlisted final config, route, runtime, output, and asset metadata", async () => {
  const observed = await observation();
  assert.equal(observed.schema_version, "next-build-observation-v2");
  assert.equal(observed.next_version, "16.2.9");
  assert.equal(observed.manifests.contract_version, "next-adapter-manifests-v1");
  assert.equal(observed.config.output, "standalone");
  assert.equal(observed.config.environment_key_count, 1);
  assert.equal(observed.routing[0]?.phase, "beforeFiles");
  assert.deepEqual(observed.routing[0], {
    phase: "beforeFiles",
    source: "/legacy",
    source_regex_digest: "ef35ea91a1ad1227dafb8d0e04809cba01c3260b4e15d7487e8072a9dbf6b717",
    destination: "/docs",
    canonical_route_pattern: null,
    variant: "route",
    source_present: true,
    destination_present: true,
    status: 307,
    priority: false,
    header_count: 1,
    predicate_count: 0,
  });
  assert.equal(observed.outputs[0]?.runtime, "nodejs");
  assert.equal(observed.outputs[0]?.logical_artifact_path, "apps/site/.next/server/app/products/[id]/page.js");
  assert.equal(observed.outputs[0]?.assets[0]?.logical_path, "apps/site/.next/server/chunks/shared.js");
  assert.equal(observed.outputs[0]?.assets[0]?.role, "server_chunk");
  assert.equal(observed.outputs[0]?.boundary, "server");
  assert.equal(observed.outputs[0]?.config.environment_key_count, 1);
  const encoded = JSON.stringify(observed);
  for (const forbidden of [
    "private-build-id", "private-output-id", "must-not-be-persisted", "PRIVATE_TOKEN",
    "API_SECRET", "authorization", "/repo/", "sourceRegex", "webpack",
  ]) {
    assert.equal(encoded.includes(forbidden), false, forbidden);
  }
});

test("prerenders without a fallback artifact use deterministic synthetic metadata", async () => {
  const context = buildContext();
  context.outputs.prerenders = [{
    id: "private-prerender-output-id",
    type: "PRERENDER",
    pathname: "/docs/prerendered",
    parentOutputId: "private-output-id",
    groupId: 1,
    config: {},
  }];
  const artifactReads: string[] = [];
  const observed = await collectNextBuildObservation(context, (_absolutePath, logicalPath) => {
    artifactReads.push(logicalPath);
    return digest("a");
  });

  assert.equal(artifactReads.some((logicalPath) => logicalPath.startsWith(".next/observed/")), false);
  const prerender = observed.outputs.find((output) => output.type === "PRERENDER");
  assert.ok(prerender !== undefined);
  assert.match(prerender.logical_artifact_path, /^\.next\/observed\/[a-f0-9]{64}\.metadata$/u);
  assert.match(prerender.artifact_digest, /^[a-f0-9]{64}$/u);
  assert.match(prerender.parent_output_identity_digest ?? "", /^[a-f0-9]{64}$/u);
  assert.equal(JSON.stringify(observed).includes("private-prerender-output-id"), false);
});

test("dynamicRoutes destinations keep the pathname when Next includes a named capture query", async () => {
  const context = buildContext();
  context.routing.dynamicRoutes = [
    {
      source: "/blogs/[id]",
      sourceRegex: "^/blogs/([^/]+?)(?:/)?$",
      destination: "/blogs/[id]?nxtPid=$nxtPid",
    },
    {
      source: "/blogs/[id].rsc",
      sourceRegex: "^/blogs/([^/]+?)\\.rsc(?:/)?$",
      destination: "/blogs/[id]$rscSuffix?nxtPid=$nxtPid",
    },
  ];
  const observed = await collectNextBuildObservation(context, () => digest("a"));
  const destinations = observed.routing
    .filter((entry) => entry.phase === "dynamicRoutes")
    .map((entry) => entry.destination)
    .sort();
  assert.deepEqual(destinations, ["/blogs/[id]", "/blogs/[id]$rscSuffix"]);
  assert.equal(JSON.stringify(observed).includes("nxtPid"), false);
  assert.equal(JSON.stringify(observed).includes("?"), false);
  const dynamicEntries = observed.routing.filter((entry) => entry.phase === "dynamicRoutes");
  const rsc = dynamicEntries.find((entry) => entry.variant === "rsc");
  assert.equal(rsc?.canonical_route_pattern, "/blogs/[id]");
  const route = dynamicEntries.find((entry) => entry.variant === "route");
  assert.equal(route?.destination_present, true);
  assert.equal(route?.canonical_route_pattern, "/blogs/[id]");
  const graph = buildNextObservedGraph({ observation: observed, provenance, baseNodes: [] });
  assert.ok(graph.nodes.some((node) => (
    node.kind === "route" && node.properties.route_pattern === "/blogs/[id]"
  )));
});

test("unsafe artifact paths and unsupported output contracts fail without a partial observation", async () => {
  const escaped = buildContext();
  (escaped.outputs.appPages as Array<Record<string, unknown>>)[0]!.filePath = "/outside/page.js";
  await assert.rejects(
    collectNextBuildObservation(escaped, () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_artifact_path_unsafe"
      && error.detail?.reason === "not_contained"
      && error.detail?.contained === undefined
      && JSON.stringify(error).includes("/outside/page.js") === false,
  );

  const unsupported = buildContext({ nextVersion: "17.0.0" });
  await assert.rejects(
    collectNextBuildObservation(unsupported, () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_version_unsupported",
  );

  const mismatchedAsset = buildContext();
  (mismatchedAsset.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "C:\\private\\secret.js": "/repo/apps/site/.next/server/chunks/shared.js",
  };
  await assert.rejects(
    collectNextBuildObservation(mismatchedAsset, () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_artifact_path_unsafe"
      && error.detail?.reason === "hint_mismatch"
      && JSON.stringify(error).includes("private\\secret.js") === false
      && JSON.stringify(error).includes("C:") === false,
  );

  const leakedHint = nextBuildFailureDiagnostic(
    new NextBuildObserverError("web.next_build_artifact_path_unsafe", {
      reason: "hint_mismatch",
      contained: "apps/site/.next/server/app/page.js",
      hinted: "token=raw-secret",
    }),
    provenance.profile_id,
  );
  assert.equal(leakedHint.properties?.reason, "hint_mismatch");
  assert.equal(leakedHint.properties?.contained, "apps/site/.next/server/app/page.js");
  assert.equal(leakedHint.properties?.hinted, undefined);
  assert.equal(JSON.stringify(leakedHint).includes("raw-secret"), false);

  const queryOnlyDestination = buildContext();
  queryOnlyDestination.routing.dynamicRoutes = [{
    source: "/blogs/[id]",
    sourceRegex: "^/blogs/([^/]+?)(?:/)?$",
    destination: "?nxtPid=$nxtPid",
  }];
  await assert.rejects(
    collectNextBuildObservation(queryOnlyDestination, () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_manifest_invalid",
  );
});

test("package export aliases may differ from the contained file path inside the same module", async () => {
  const context = buildContext();
  (context.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "node_modules/next/setup-node-env.js":
      "/repo/node_modules/next/dist/build/adapter/setup-node-env.external.js",
  };
  const observed = await collectNextBuildObservation(context, () => digest("c"));
  assert.equal(
    observed.outputs[0]?.assets[0]?.logical_path,
    "node_modules/next/dist/build/adapter/setup-node-env.external.js",
  );
  assert.equal(JSON.stringify(observed).includes("setup-node-env.js\""), false);

  const scoped = buildContext();
  (scoped.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "node_modules/@vercel/og/index.node.js":
      "/repo/node_modules/@vercel/og/dist/index.node.js",
  };
  const scopedObserved = await collectNextBuildObservation(scoped, () => digest("c"));
  assert.equal(
    scopedObserved.outputs[0]?.assets[0]?.logical_path,
    "node_modules/@vercel/og/dist/index.node.js",
  );

  // pnpm's isolated layout stores the real file under
  // node_modules/.pnpm/<pkg>@<version>/node_modules/<pkg>; the innermost
  // package boundary is what must match the exports alias.
  const pnpmLayout = buildContext();
  (pnpmLayout.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "node_modules/next/setup-node-env.js":
      "/repo/node_modules/.pnpm/next@16.2.3/node_modules/next/dist/build/adapter/setup-node-env.external.js",
  };
  const pnpmObserved = await collectNextBuildObservation(pnpmLayout, () => digest("c"));
  assert.equal(
    pnpmObserved.outputs[0]?.assets[0]?.logical_path,
    "node_modules/.pnpm/next@16.2.3/node_modules/next/dist/build/adapter/setup-node-env.external.js",
  );

  // Nested installations of the package resolve against the innermost
  // node_modules boundary on both sides.
  const nestedInstall = buildContext();
  (nestedInstall.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "node_modules/app/node_modules/next/setup-node-env.js":
      "/repo/node_modules/app/node_modules/next/dist/build/adapter/setup-node-env.external.js",
  };
  const nestedObserved = await collectNextBuildObservation(nestedInstall, () => digest("c"));
  assert.equal(
    nestedObserved.outputs[0]?.assets[0]?.logical_path,
    "node_modules/app/node_modules/next/dist/build/adapter/setup-node-env.external.js",
  );

  const crossedPackage = buildContext();
  (crossedPackage.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "node_modules/next/setup-node-env.js": "/repo/node_modules/react/index.js",
  };
  await assert.rejects(
    collectNextBuildObservation(crossedPackage, () => digest("c")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_artifact_path_unsafe",
  );

  // A hint naming the outer package must not alias a file that belongs to a
  // package nested inside it: the innermost boundary decides the package.
  const outerHintForNestedFile = buildContext();
  (outerHintForNestedFile.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "node_modules/app/index.js":
      "/repo/node_modules/app/node_modules/next/dist/build/adapter/setup-node-env.external.js",
  };
  await assert.rejects(
    collectNextBuildObservation(outerHintForNestedFile, () => digest("c")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_artifact_path_unsafe",
  );

  // Scoped packages keep their two-segment name across nesting: an alias for
  // one scoped package cannot name a different package in the same scope.
  const scopedMismatch = buildContext();
  (scopedMismatch.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "node_modules/@vercel/og/index.node.js":
      "/repo/node_modules/@vercel/analytics/dist/index.node.js",
  };
  await assert.rejects(
    collectNextBuildObservation(scopedMismatch, () => digest("c")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_artifact_path_unsafe",
  );

  const outsideNodeModules = buildContext();
  (outsideNodeModules.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "apps/site/aliased.js": "/repo/apps/site/.next/server/chunks/shared.js",
  };
  await assert.rejects(
    collectNextBuildObservation(outsideNodeModules, () => digest("c")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_artifact_path_unsafe",
  );
});

test("observed outputs correlate to canonical safe routes and become deterministic build evidence", async () => {
  const observed = await observation();
  const route = baseRoute();
  const first = buildNextObservedGraph({ observation: observed, provenance, baseNodes: [route] });
  const second = buildNextObservedGraph({ observation: observed, provenance, baseNodes: [route] });
  assert.deepEqual(first, second);
  assert.ok(first.nodes.some((node) => node.id === route.id));
  assert.ok(first.nodes.some((node) => node.kind === "file" && node.properties.artifact_kind === "APP_PAGE"));
  assert.ok(first.nodes.some((node) => node.kind === "file" && node.properties.artifact_kind === "asset"));
  assert.ok(first.edges.some((edge) => edge.source === route.id && edge.kind === "emits"));
  assert.ok(first.edges.some((edge) => edge.kind === "loads"));
  assert.ok(first.edges.some((edge) => edge.kind === "routes_in_phase"));
  assert.ok(first.edges.every((edge) => edge.phase === "build" && edge.precision === "observed"));
  assert.ok(first.sites.every((site) => site.precision === "observed"));
  assert.ok(first.sites.every((site) => site.evidence[0]?.kind === "build"));
  assert.ok(first.sites.every((site) => site.evidence[0]?.properties?.build_run_id === provenance.build_run_id));
  assert.equal(first.diagnostics.length, 0);

  const semanticPreferred = buildNextObservedGraph({
    observation: observed,
    provenance,
    baseNodes: [sourceRoute(), route, pageComponent()],
    baseEdges: [renderEdge(route, pageComponent())],
  });
  assert.ok(semanticPreferred.edges.some((edge) => edge.kind === "emits" && edge.source === route.id));
  assert.ok(semanticPreferred.edges.some((edge) => edge.kind === "emits" && edge.source === pageComponent().id));
  assert.equal(semanticPreferred.diagnostics.some((item) => item.code === "web.next_build_route_conflict"), false);

  const sourceFallback = buildNextObservedGraph({
    observation: observed,
    provenance,
    baseNodes: [sourceRoute()],
  });
  assert.ok(sourceFallback.edges.some((edge) => edge.kind === "emits" && edge.source === sourceRoute().id));
  assert.equal(sourceFallback.diagnostics.some((item) => item.code === "web.next_build_route_static_missing"), false);

  const sourcePageContext = buildContext();
  (sourcePageContext.outputs.appPages as Array<Record<string, unknown>>)[0]!.pathname =
    "/docs/rendered-products/[id]";
  const sourcePageObservation = await collectNextBuildObservation(
    sourcePageContext,
    (_absolutePath, logicalPath) => logicalPath.endsWith("shared.js") ? digest("b") : digest("a"),
  );
  const sourcePageFallback = buildNextObservedGraph({
    observation: sourcePageObservation,
    provenance,
    baseNodes: [route],
  });
  assert.ok(sourcePageFallback.edges.some((edge) => edge.kind === "emits" && edge.source === route.id));
  assert.equal(sourcePageFallback.diagnostics.some((item) => item.code === "web.next_build_route_static_missing"), false);

  const events = nextBuildProtocolEvents("/repo", first, provenance, "revision-1");
  assert.equal(events[0]?.event, "scan_started");
  assert.equal(events.at(-1)?.event, "scan_completed");
  const declared = events.find((value) => value.event === "profile_declared") as Record<string, unknown>;
  assert.equal((declared.profile as Record<string, unknown>).toolchain, "next 16.2.9");
  assert.equal((events.at(-1) as Record<string, unknown>).coverage instanceof Object, true);
  assert.equal(JSON.stringify(events).includes("must-not-be-persisted"), false);
});

test("static ambiguity and runtime drift retain observed evidence with bounded diagnostics", async () => {
  const observed = await observation();
  const conflict = buildNextObservedGraph({
    observation: observed,
    provenance,
    baseNodes: [baseRoute("one"), baseRoute("two")],
  });
  assert.ok(conflict.diagnostics.some((item) => item.code === "web.next_build_route_conflict"));
  assert.ok(conflict.nodes.some((node) => node.kind === "route" && node.properties.observed_only === true));

  const drift = buildNextObservedGraph({
    observation: observed,
    provenance,
    baseNodes: [baseRoute("one", "edge")],
  });
  const runtime = drift.diagnostics.find((item) => item.code === "web.next_build_runtime_drift");
  assert.deepEqual(runtime?.properties, {
    capability: NEXT_BUILD_OBSERVER_CAPABILITY,
    contract_version: "framework-build-graph-v1",
    declared_runtime: "edge",
    framework: "next",
    observed_runtime: "nodejs",
    route_id: baseRoute("one", "edge").id,
  });
  assert.equal(JSON.stringify(drift).includes("private-build-id"), false);
});

test("Next manifests unify route variants and expose build-only routes, chunks, and boundaries deterministically", async () => {
  const fixture = await nextBuildFixture<Pick<NextAdapterBuildContext, "routing" | "outputs">>("complete");
  const stableArtifactDigest = (logicalPath: string): string => pathDigest(
    logicalPath.replace(/\/(?:private-build-id|relocated-build-id)\//gu, "/<build-id>/"),
  );
  const observed = await collectNextBuildObservation(
    buildContext(fixture),
    (_absolutePath, logicalPath) => stableArtifactDigest(logicalPath),
  );
  assert.equal(observed.manifests.route_entry_count, 3);
  assert.equal(observed.manifests.output_entry_count, 8);
  assert.match(observed.manifests.route_manifest_digest, /^[a-f0-9]{64}$/u);
  assert.match(observed.manifests.build_manifest_digest, /^[a-f0-9]{64}$/u);
  assert.deepEqual(
    observed.outputs
      .filter((output) => output.type === "APP_PAGE")
      .map((output) => [output.variant, output.canonical_route_pattern]),
    [["route", "/docs/products/[id]"], ["rsc", "/docs/products/[id]"]],
  );
  assert.ok(observed.outputs.some((output) => (
    output.metadata_kind === "robots" && output.boundary === "edge"
  )));
  assert.ok(observed.outputs.some((output) => (
    output.variant === "client_chunk" && output.canonical_route_pattern === null
  )));
  assert.ok(observed.outputs.some((output) => (
    output.metadata_kind === "favicon" && output.variant === "static_route"
  )));
  assert.ok(observed.outputs.some((output) => (
    output.pathname.includes("<build-id>") && output.logical_artifact_path.includes("<build-id>")
  )));
  assert.equal(observed.routing.every((route) => route.canonical_route_pattern === "/docs/products/[id]"), true);
  const encoded = JSON.stringify(observed);
  for (const forbidden of [
    "private-build-id", "app-products", "client-chunk-private-id", "middleware_app/robots/route", "/repo/",
  ]) {
    assert.equal(encoded.includes(forbidden), false, forbidden);
  }

  const route = baseRoute();
  const graph = buildNextObservedGraph({
    observation: observed,
    provenance,
    baseNodes: [route],
  });
  const routePatterns = graph.nodes
    .filter((node) => node.kind === "route")
    .map((node) => node.properties.route_pattern)
    .filter((value): value is string => typeof value === "string");
  assert.equal(routePatterns.filter((pattern) => pattern === "/docs/products/[id]").length, 1);
  assert.equal(routePatterns.some((pattern) => pattern.includes(".rsc") || pattern.includes("/_next/static/")), false);
  assert.ok(graph.nodes.some((node) => node.kind === "route" && node.properties.metadata_kind === "robots"));
  assert.ok(graph.nodes.some((node) => node.kind === "route" && node.properties.metadata_kind === "favicon"));
  assert.ok(graph.nodes.some((node) => (
    node.kind === "file" && node.properties.asset_role === "client_chunk"
  )));
  assert.ok(graph.edges.some((edge) => edge.kind === "loads" && edge.environment === "browser"));
  assert.ok(graph.edges.some((edge) => edge.kind === "parent_route" && edge.target === route.id));
  assert.ok(graph.edges.some((edge) => (
    edge.kind === "routes_in_phase" && edge.source === route.id
  )));

  const relocatedFixture = JSON.parse(
    JSON.stringify(fixture)
      .replaceAll("/repo/", "/checkout/")
      .replaceAll("private-build-id", "relocated-build-id"),
  ) as Pick<NextAdapterBuildContext, "routing" | "outputs">;
  const relocated = await collectNextBuildObservation(
    buildContext({
      ...relocatedFixture,
      buildId: "relocated-build-id",
      projectDir: "/checkout/apps/site",
      repoRoot: "/checkout",
      distDir: "/checkout/apps/site/.next",
    }),
    (_absolutePath, logicalPath) => stableArtifactDigest(logicalPath),
  );
  assert.deepEqual(relocated, observed);
  assert.deepEqual(
    buildNextObservedGraph({ observation: relocated, provenance, baseNodes: [route] }),
    graph,
  );

  const repeated = buildNextObservedGraph({
    observation: relocated,
    provenance: { ...provenance, build_run_id: "next-build-run-repeat" },
    baseNodes: graph.nodes,
    baseEdges: graph.edges,
    baseDiagnosticIds: graph.diagnostics.map((diagnostic) => diagnostic.id),
  });
  assert.deepEqual(repeated.nodes, graph.nodes);
  assert.deepEqual(repeated.sites, []);
  assert.deepEqual(repeated.edges, []);
  assert.deepEqual(repeated.diagnostics, []);

  const tampered = structuredClone(observed);
  tampered.outputs[0]!.variant = "data";
  assert.throws(
    () => buildNextObservedGraph({ observation: tampered, provenance, baseNodes: [route] }),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_observation_contract_invalid",
  );
});

test("unsupported, missing-manifest, and partial build fixtures fail closed with bounded reasons", async () => {
  const unsupported = await nextBuildFixture<Partial<NextAdapterBuildContext>>("unsupported-version");
  await assert.rejects(
    collectNextBuildObservation(buildContext(unsupported), () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_version_unsupported",
  );

  const missing = await nextBuildFixture<Pick<NextAdapterBuildContext, "outputs">>("missing-manifest");
  await assert.rejects(
    collectNextBuildObservation(buildContext(missing), () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_manifest_missing",
  );

  const partial = await nextBuildFixture<Pick<NextAdapterBuildContext, "outputs">>("partial-build");
  await assert.rejects(
    collectNextBuildObservation(buildContext(partial), () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_partial_build",
  );
});

test("same-source conditional routing entries remain distinct while exact duplicates deduplicate", async () => {
  const context = buildContext();
  const first = (context.routing.beforeFiles as Array<Record<string, unknown>>)[0]!;
  const second = { ...first, destination: "/docs/conditional", has: [{ type: "header" }] };
  context.routing.beforeFiles = [first, second, { ...first }];
  const observed = await collectNextBuildObservation(context, () => digest("a"));

  const graph = buildNextObservedGraph({ observation: observed, provenance, baseNodes: [] });
  const routes = graph.nodes.filter((node) => (
    node.kind === "route" && node.properties.routing_phase === "beforeFiles"
  ));
  assert.equal(routes.length, 2);
  assert.equal(new Set(routes.map((node) => node.id)).size, 2);
  assert.deepEqual(
    routes.map((node) => node.properties.destination).sort(),
    ["/docs", "/docs/conditional"],
  );
  assert.equal(graph.edges.filter((edge) => edge.kind === "routes_in_phase").length, 2);
});

test("routing patterns and external destinations of the Next config are observed", async () => {
  const context = buildContext();
  const entries = [
    ["/blog/:path*", "https://user:must-not-be-persisted@Example.com:8443/blog/:path*?token=must-not-be-persisted"],
    ["/tenant/:name", "https://:name.example.com/"],
    ["/region/:name", "https://:tenantId(\\D[^/]+(?:a|b)).example.com/x"],
    ["/at", "https://example.com/@user"],
    ["/password-4", "https://user:must@not-be/persisted@example.com/x"],
    ["/password-5", "https://user:2024/must-not-be-persisted@example.com/x"],
    ["/relative", "//user:must-not-be-persisted@example.com/private"],
    ["/password-1", "https://user:must-not@be-persisted@example.com/x"],
    ["/password-2", "https://user:must-not-be-persisted/x@example.com/x"],
    ["/password-3", "https://user:must-not-be-persisted#x@example.com"],
    ["/post/:slug(\\d{1,})", "/news/$1"],
    ["/docs/:path?", "/?path=$1"],
    ["/:path((?!another-page$).*)", undefined],
  ] as const;
  context.routing.beforeFiles = entries.map(([source, destination]) => ({ source, sourceRegex: "^/x$", ...(destination === undefined ? {} : { destination }) }));
  const observed = await collectNextBuildObservation(context, () => digest("a"));
  assert.deepEqual(new Map(observed.routing.map(({ source, destination }) => [source, destination])), new Map<string, string | null>([
    ["/blog/:path*", "https://example.com:8443"],
    ["/tenant/:name", "https://:name.example.com"],
    ["/region/:name", "https://:tenantId(\\D[^/]+(?:a|b)).example.com"],
    ["/at", "https://example.com"],
    ["/password-4", "https://<redacted>"],
    ["/password-5", "https://<redacted>"],
    ["/relative", "//example.com"],
    ["/password-1", "https://example.com"],
    ["/password-2", "https://<redacted>"],
    ["/password-3", "https://<redacted>"],
    ["/post/:slug(\\d{1,})", "/news/$1"],
    ["/docs/:path?", "/"],
    ["/:path((?!another-page$).*)", null],
  ]));
  assert.equal(JSON.stringify(observed).includes("must-not-be-persisted"), false);
  const { nodes } = buildNextObservedGraph({ observation: observed, baseNodes: [], provenance });
  assert.equal(nodes.filter(({ properties }) => properties.routing_phase === "beforeFiles" && properties.route_pattern !== undefined).length, entries.length);
});

test("a prerendered path with spaces is observed in its encoded form", async () => {
  const context = buildContext();
  const [page] = context.outputs.appPages as Array<Record<string, unknown>>;
  Object.assign(page!, { pathname: "/docs/my page", sourcePage: "/my page/page" });
  const observed = await collectNextBuildObservation(context, () => digest("a"));
  assert.deepEqual(observed.outputs.map(({ pathname, source_page }) => [pathname, source_page]), [["/docs/my%20page", "/my page/page"]]);
  const source = baseRoute();
  const route = { ...source, properties: { ...source.properties, route_pattern: "/docs/my page" } };
  const { diagnostics, edges } = buildNextObservedGraph({ observation: observed, baseNodes: [route], provenance });
  assert.equal(edges.filter((edge) => edge.kind === "emits" && edge.source === route.id).length, 1);
  assert.deepEqual(diagnostics.map(({ code }) => code), []);
});

test("observer failures carry bounded pathname-only detail for the failing value", async () => {
  const invalidDestination = buildContext();
  invalidDestination.routing.dynamicRoutes = [{
    source: "/blogs/[id]",
    sourceRegex: "^/blogs/(?<nxtPid>[^/]+?)(?:/)?$",
    destination: "/blogs/[id]\\bad?token=must-not-be-persisted",
  }];
  await assert.rejects(
    collectNextBuildObservation(invalidDestination, () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_manifest_invalid"
      && error.detail?.phase === "dynamicRoutes"
      && error.detail?.source === "/blogs/[id]"
      && error.detail?.destination === undefined
      && !error.message.includes("must-not-be-persisted"),
  );

  const credentialHint = buildContext();
  (credentialHint.outputs.appPages as Array<Record<string, unknown>>)[0]!.assets = {
    "node_modules/next/setup-node-env.js?token=hunter2": "/repo/node_modules/other/dist/impostor.js",
  };
  await assert.rejects(
    collectNextBuildObservation(credentialHint, () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_artifact_path_unsafe"
      && error.detail?.reason === "hint_mismatch"
      && error.detail?.hinted === "node_modules/next/setup-node-env.js?<redacted-query>"
      && !error.message.includes("hunter2"),
  );

  const unsafePathname = buildContext();
  (unsafePathname.outputs.appPages as Array<Record<string, unknown>>)[0]!.pathname =
    "/dashboard?token=must-not-be-persisted";
  await assert.rejects(
    collectNextBuildObservation(unsafePathname, () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_output_pathname_unsafe"
      && error.detail?.type === "APP_PAGE"
      && error.detail?.pathname === "/dashboard?<redacted-query>"
      && !error.message.includes("must-not-be-persisted"),
  );

  const fragmentPathname = buildContext();
  (fragmentPathname.outputs.appPages as Array<Record<string, unknown>>)[0]!.pathname =
    "/dashboard#must-not-be-persisted";
  await assert.rejects(
    collectNextBuildObservation(fragmentPathname, () => digest("a")),
    (error: unknown) => error instanceof NextBuildObserverError
      && error.code === "web.next_build_output_pathname_unsafe"
      && error.detail?.pathname === "/dashboard?<redacted-query>"
      && !error.message.includes("must-not-be-persisted"),
  );
});

test("observer identity remains aligned across build evidence and adapter metadata", () => {
  assert.equal(NEXT_BUILD_OBSERVER, "next-adapter-observer");
  assert.equal(NEXT_BUILD_OBSERVER_VERSION, "0.2.0");
});

test("bundled Next adapter writes one confined sanitized observation artifact", async (context) => {
  const temporary = await mkdtemp(path.join(tmpdir(), "depgraph-next-observer-"));
  context.after(async () => rm(temporary, { recursive: true, force: true }));
  const repository = path.join(temporary, "repo");
  const outputRoot = path.join(temporary, "observer-output");
  const artifact = path.join(repository, ".next", "server", "app", "page.js");
  await mkdir(path.dirname(artifact), { recursive: true });
  await mkdir(outputRoot, { recursive: true });
  await writeFile(path.join(repository, "package.json"), "{\"private\":true}\n", "utf8");
  await writeFile(artifact, "export default 'PRIVATE_TOKEN is artifact content only';\n", "utf8");
  const adapterUrl = pathToFileURL(fileURLToPath(new URL("../dist/next-build-adapter.mjs", import.meta.url))).href;
  const script = `
    const adapter = (await import(${JSON.stringify(adapterUrl)})).default;
    const config = await adapter.modifyConfig({ basePath: "", env: { PRIVATE_TOKEN: "raw-secret" } }, {
      phase: "phase-production-build", nextVersion: "16.2.9"
    });
    await adapter.onBuildComplete({
      nextVersion: "16.2.9", buildId: "private-build-id",
      projectDir: ${JSON.stringify(repository)}, repoRoot: ${JSON.stringify(repository)},
      distDir: ${JSON.stringify(path.join(repository, ".next"))}, config,
      routing: {
        beforeMiddleware: [], beforeFiles: [], afterFiles: [], dynamicRoutes: [], onMatch: [], fallback: [],
        shouldNormalizeNextData: false, rsc: {}
      },
      outputs: {
        pages: [], pagesApi: [], appPages: [{
          id: "private-output-id", type: "APP_PAGE", pathname: "/", sourcePage: "/",
          runtime: "nodejs", filePath: ${JSON.stringify(artifact)}, assets: {}, wasmAssets: {}, config: {}
        }], appRoutes: [], prerenders: [], staticFiles: []
      }
    });
  `;
  await execute(process.execPath, ["--input-type=module", "--eval", script], {
    cwd: repository,
    env: {
      DEPGRAPH_OUTPUT_DIR: outputRoot,
      ...(process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
    },
    timeout: 10_000,
  });
  const encoded = await readFile(path.join(outputRoot, "next-build-observation.json"), "utf8");
  const observed = JSON.parse(encoded) as NextBuildObservation;
  assert.equal(observed.observer, NEXT_BUILD_OBSERVER);
  assert.equal(observed.outputs[0]?.logical_artifact_path, ".next/server/app/page.js");
  assert.match(observed.outputs[0]?.artifact_digest ?? "", /^[a-f0-9]{64}$/u);
  for (const forbidden of ["raw-secret", "PRIVATE_TOKEN", "private-build-id", "private-output-id", temporary]) {
    assert.equal(encoded.includes(forbidden), false, forbidden);
  }
});
