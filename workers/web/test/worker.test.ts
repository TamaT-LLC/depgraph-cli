import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, cp, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { test } from "node:test";

const execute = promisify(execFile);
const fixture = fileURLToPath(new URL("./fixtures/polyglot", import.meta.url));
const frameworkCompleteFixture = fileURLToPath(new URL("./fixtures/framework-complete", import.meta.url));
const managerFixtures = fileURLToPath(new URL("./fixtures/managers", import.meta.url));
const worker = fileURLToPath(new URL("../dist/worker.mjs", import.meta.url));

async function run(
  scanId: string,
  root = fixture,
  profileConfig?: Record<string, unknown>,
): Promise<{ events: Array<Record<string, any>>; stderr: string }> {
  const result = await execute(process.execPath, [worker, "--root", root, "--scan-id", scanId], {
    maxBuffer: 16 * 1024 * 1024,
    env: profileConfig ? { ...process.env, DEPGRAPH_PROFILE_CONFIG: JSON.stringify(profileConfig) } : process.env,
  });
  return {
    events: result.stdout.trim().split("\n").filter(Boolean).map((line) => JSON.parse(line) as Record<string, any>),
    stderr: result.stderr,
  };
}

test("generated routes sharing a fullPath retain every occurrence without duplicate sites", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-route-occurrences-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src"));
  await writeFile(path.join(root, "package.json"), JSON.stringify({
    name: "route-occurrences", dependencies: { "@tanstack/react-router": "1.0.0" },
  }));
  const generatedFile = path.join(root, "src", "routeTree.gen.ts");
  const source = "export interface Routes {\n  layout: { fullPath: '/' };\n  index: { fullPath: '/' };\n}\n";
  await writeFile(generatedFile, source);
  const first = await run("duplicate-routes", root);
  const second = await run("duplicate-routes-repeat", root);
  const sites = (result: typeof first) => result.events
    .filter((event) => event.event === "dependency_site")
    .map((event) => event.site).filter((site) => site.kind === "route_entry"
      && site.evidence[0]?.extractor === "tanstack-generated-route-tree");
  assert.equal(first.events.at(-1)?.event, "scan_completed");
  assert.equal(first.events.at(-1)?.coverage.dependency_sites,
    first.events.filter((event) => event.event === "dependency_site").length);
  assert.equal(sites(first).length, 1);
  assert.deepEqual(sites(first)[0].evidence.map((item: { start_line: number }) => item.start_line).sort(), [2, 3]);
  assert.deepEqual(sites(first), sites(second));
  await writeFile(generatedFile, source.replace("  index: { fullPath: '/' };\n", ""));
  const single = await run("single-route", root);
  assert.equal(sites(single).length, 1);
  assert.equal(sites(single)[0].id, sites(first)[0].id);
  assert.equal(sites(single)[0].evidence.length, 1);
});

test("route nodes shared by several files record the defining file as source_path", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-route-source-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "next", "app"), { recursive: true });
  await mkdir(path.join(root, "router", "src", "routes"), { recursive: true });
  await writeFile(path.join(root, "package.json"), JSON.stringify({ name: "route-source", private: true, workspaces: ["next", "router"] }));
  await writeFile(path.join(root, "next", "package.json"), JSON.stringify({ name: "next-app", dependencies: { next: "16.0.0" } }));
  // Layout, loading and page all map to "/"; the page defines the route.
  for (const file of ["layout.tsx", "loading.tsx", "page.tsx"]) {
    await writeFile(path.join(root, "next", "app", file), "export default function View() { return null; }\n");
  }
  await writeFile(path.join(root, "router", "package.json"), JSON.stringify({ name: "router-app", dependencies: { "@tanstack/react-router": "1.0.0" } }));
  // The file route and the generated route tree both describe "/about"; the
  // generated tree only restates the route the file defines.
  await writeFile(path.join(root, "router", "src", "routes", "about.tsx"), "export const Route = declare();\n");
  await writeFile(path.join(root, "router", "src", "routeTree.gen.ts"), "export interface Routes {\n  about: { fullPath: '/about' };\n}\n");
  const result = await run("route-source", root);
  assert.equal(result.events.at(-1)?.event, "scan_completed");
  const routes = result.events
    .filter((event) => event.event === "node_upsert" && event.node.kind === "route" && typeof event.node.properties.pattern === "string")
    .map((event) => event.node);
  const sourceOf = (framework: string, pattern: string) => routes
    .filter((node) => node.properties.framework === framework && node.properties.pattern === pattern)
    .map((node) => node.properties.source_path);
  assert.deepEqual(sourceOf("next", "/"), ["next/app/page.tsx"]);
  assert.deepEqual(sourceOf("tanstack-router", "/about"), ["router/src/routes/about.tsx"]);
});

test("worker emits deterministic protocol graph without executing project code", async () => {
  const markers = [
    new URL("./fixtures/polyglot/apps/next-app/NEXT_CONFIG_EXECUTED", import.meta.url),
    new URL("./fixtures/polyglot/apps/astro-app/ASTRO_CONFIG_EXECUTED", import.meta.url),
  ];
  await Promise.all(markers.map((marker) => rm(marker, { force: true })));
  const first = await run("scan-one");
  const second = await run("scan-two");

  assert.equal(first.events[0]?.event, "scan_started");
  assert.equal(first.events[0]?.project_code_executed, false);
  assert.equal(first.events.at(-1)?.event, "scan_completed");
  assert.ok(first.events.every((event, index) => event.protocol_version === "1.0" && event.adapter === "web" && event.seq === index + 1));
  assert.match(first.stderr, /project code executed=false/u);

  const profile = first.events.find((event) => event.event === "profile_declared")?.profile;
  assert.equal(profile?.toolchain, "typescript 7.0.2");
  assert.deepEqual(
    Object.fromEntries([
      "typescript_compiler_source",
      "typescript_compiler_version",
      "typescript_compiler_selection",
      "typescript_compiler_fallback",
      "typescript_analysis_mode",
      "typescript_project_local_policy",
      "typescript_project_local_loaded",
      "typescript_typechecker_status",
      "typescript_definition_graph_status",
      "typescript_project_model_status",
      "typescript_project_config",
      "typescript_module_resolution",
      "typescript_standard_library_source",
      "typescript_standard_library_integrity",
      "typescript_release_gate",
      "typescript_semantic_graph_emission",
      "web_framework_semantic_capability",
      "web_framework_semantic_status",
      "web_framework_semantic_extractor_version",
      "web_framework_completeness_capability",
      "web_framework_completeness_status",
      "project_code_executed",
    ].map((key) => [key, profile?.properties[key]])),
    {
      typescript_compiler_source: "bundled",
      typescript_compiler_version: "7.0.2",
      typescript_compiler_selection: "bundled-only",
      typescript_compiler_fallback: "fail-closed",
      typescript_analysis_mode: "semantic-import-type-call-graph",
      typescript_project_local_policy: "metadata-only",
      typescript_project_local_loaded: "false",
      typescript_typechecker_status: "definition-import-type-call-graph-emitted",
      typescript_definition_graph_status: "ready",
      typescript_project_model_status: "ready",
      typescript_project_config: "worker-neutral-allowlist",
      typescript_module_resolution: "inventory-and-confined-declarations",
      typescript_standard_library_source: "bundled",
      typescript_standard_library_integrity: "build-produced-pending-core-attestation",
      typescript_release_gate: "release-gate-pending",
      typescript_semantic_graph_emission: "definition-import-type-call-graph-v2",
      web_framework_semantic_capability: "framework-semantic-graph-v1",
      web_framework_semantic_status: "emitted",
      web_framework_semantic_extractor_version: "0.1.0",
      web_framework_completeness_capability: "framework-semantic-completeness-v1",
      web_framework_completeness_status: "incomplete",
      project_code_executed: "false",
    },
  );
  assert.equal(profile?.properties.typescript_static_config_files, "2");
  assert.equal(profile?.properties.typescript_path_mappings, "3");

  const nodes = first.events.filter((event) => event.event === "node_upsert").map((event) => event.node);
  const sites = first.events.filter((event) => event.event === "dependency_site").map((event) => event.site);
  const edges = first.events.filter((event) => event.event === "edge_upsert").map((event) => event.edge);
  const diagnostics = first.events.filter((event) => event.event === "diagnostic").map((event) => event.diagnostic);
  assert.ok(diagnostics.filter((diagnostic) => (
    diagnostic.code === "web.typescript_semantic_scaffold_diagnostic"
    && /TS2307.*@shared\/index/u.test(diagnostic.message)
  )).every((diagnostic) => diagnostic.severity === "info"));
  const completedFiles = first.events.filter((event) => event.event === "file_completed");
  const completed = first.events.at(-1)?.coverage;
  assert.ok(nodes.some((node) => node.kind === "workspace"));
  assert.ok(nodes.some((node) => node.kind === "unknown_target"));
  assert.ok(nodes.some((node) => (
    node.kind === "file"
    && typeof node.properties.package_locator === "string"
    && /^sha256:[0-9a-f]{64}$/u.test(node.properties.content_hash)
    && /^sha256:[0-9a-f]{64}$/u.test(node.properties.analysis_hash)
  )));
  assert.ok(nodes.some((node) => node.kind === "route" && node.locator.includes("next") && node.locator.endsWith("/shop/products/$id")));
  assert.ok(nodes.some((node) => node.kind === "route" && node.locator.includes("astro") && node.locator.endsWith("/docs/blog/$slug")));
  assert.ok(nodes.some((node) => node.kind === "route" && node.locator.includes("tanstack-router") && node.locator.endsWith("/router/posts/$postId")));
  assert.ok(nodes.some((node) => node.kind === "route" && node.locator.includes("tanstack-start") && node.locator.endsWith("/account/$accountId")));
  assert.ok(nodes.some((node) => node.kind === "route" && node.locator.endsWith("/shop/icon.png")));
  assert.ok(nodes.some((node) => node.kind === "route" && node.locator.endsWith("/shop/robots.txt")));
  assert.ok(nodes.some((node) => node.kind === "route" && node.locator.endsWith("/shop/photo/$slug*")));
  assert.ok(nodes.some((node) => node.kind === "route" && node.locator.endsWith("/shop/docs/$parts*?")));
  // Issue #597: core health reads a route's location and Git churn from
  // source_path, so every structural route records its repository-relative
  // defining file, for each framework that shares the structural route node.
  const structuralRoutes = nodes.filter((node) => node.kind === "route" && typeof node.properties.pattern === "string");
  const filePaths = new Set(nodes.filter((node) => node.kind === "file").map((node) => node.properties.path));
  assert.deepEqual(
    [...new Set(structuralRoutes.map((node) => node.properties.framework))].sort(),
    ["astro", "next", "tanstack-router", "tanstack-start"],
  );
  for (const route of structuralRoutes) {
    assert.ok(filePaths.has(route.properties.source_path), `${route.locator} source_path=${route.properties.source_path}`);
  }
  const structuralSource = (framework: string, pattern: string) => structuralRoutes
    .filter((node) => node.properties.framework === framework && node.properties.pattern === pattern)
    .map((node) => node.properties.source_path)
    .sort();
  assert.deepEqual(structuralSource("next", "/shop/products/$id"), ["apps/next-app/src/app/(shop)/products/[id]/page.tsx"]);
  assert.deepEqual(structuralSource("next", "/shop/about"), ["apps/next-app/src/pages/about.tsx"]);
  assert.deepEqual(structuralSource("astro", "/docs/blog/$slug"), ["apps/astro-app/src/pages/blog/[slug].astro"]);
  assert.deepEqual(structuralSource("astro", "/docs/api/status"), ["apps/astro-app/src/pages/api/status.ts"]);
  assert.deepEqual(structuralSource("tanstack-router", "/router/posts"), ["apps/router/src/routes/posts.lazy.tsx"]);
  assert.ok(structuralSource("tanstack-router", "/router/posts/$postId").includes("apps/router/src/routes/posts.$postId.tsx"));
  assert.ok(structuralSource("tanstack-start", "/account/$accountId").includes("apps/start/src/routes/_authenticated.account.$accountId.tsx"));
  assert.deepEqual(structuralSource("tanstack-start", "/"), ["apps/start/src/routes/_authenticated.tsx", "apps/start/src/routes/index.tsx"]);
  assert.deepEqual([...new Set(sites.map((site) => site.resolution_status))].sort(), ["candidates", "external", "resolved", "unresolved"]);
  assert.ok(sites.some((site) => site.kind === "type_import"));
  const sharedSemanticImport = sites.find((site) => (
    site.kind === "web_import"
    && site.specifier === "@shared/index"
    && site.evidence[0]?.kind === "semantic"
    && site.evidence[0]?.properties.occurrence_kind === "named_import"
  ));
  assert.equal(sharedSemanticImport?.resolution_status, "resolved");
  assert.equal(sharedSemanticImport?.precision, "exact");
  assert.equal(sharedSemanticImport?.target_ids.length, 1);
  const conditionalExport = sites.find((site) => site.specifier === "@fixture/shared" && site.kind === "import");
  assert.equal(conditionalExport?.resolution_status, "candidates");
  assert.match(conditionalExport?.reason ?? "", /package_exports_conditions=browser,node/u);
  assert.doesNotMatch(JSON.stringify(conditionalExport?.condition), /package\.exports\.condition/u);
  const conditionalEdges = edges.filter((edge) => edge.site_id === conditionalExport?.id);
  const nodeById = new Map(nodes.map((node) => [node.id, node]));
  for (const site of sites) {
    if (site.resolution_status === "resolved") assert.equal(site.target_ids.length, 1, site.id);
    if (site.resolution_status === "external") {
      assert.equal(site.target_ids.length, 1, site.id);
      assert.equal(nodeById.get(site.target_ids[0])?.kind, "external_system", site.id);
    }
    if (site.resolution_status === "candidates") assert.ok(site.target_ids.length >= 1, site.id);
    if (site.resolution_status === "unresolved") {
      assert.equal(site.target_ids.length, 1, site.id);
      assert.equal(nodeById.get(site.target_ids[0])?.kind, "unknown_target", site.id);
    }
    assert.ok(edges.filter((edge) => edge.site_id === site.id).every((edge) => (
      edge.resolution_status === site.resolution_status
    )), site.id);
  }
  const routeSites = sites.filter((site) => site.kind === "route_entry");
  const routeSource = (site: Record<string, any>) => nodeById.get(site.source)?.display_name;
  for (const special of ["forbidden.tsx", "unauthorized.tsx", "global-not-found.tsx"]) {
    assert.ok(routeSites.some((site) => site.specifier === "/shop" && routeSource(site)?.endsWith(`/src/app/${special}`)));
  }
  assert.ok(routeSites.some((site) => site.specifier === "/shop/manifest.json" && routeSource(site)?.endsWith("/src/app/manifest.json")));
  assert.ok(!routeSites.some((site) => routeSource(site)?.includes("/src/app/_components/")));
  assert.ok(!nodes.some((node) => node.kind === "route" && ["/-components", "/-private/page"].includes(node.properties.pattern)));
  const browserEdge = conditionalEdges.find((edge) => nodeById.get(edge.target)?.display_name?.endsWith("/src/browser.ts"));
  const serverEdge = conditionalEdges.find((edge) => nodeById.get(edge.target)?.display_name?.endsWith("/src/server.ts"));
  assert.match(JSON.stringify(browserEdge?.condition), /"key":"environment","value":"browser"/u);
  assert.match(JSON.stringify(serverEdge?.condition), /"key":"environment","value":"server"/u);
  assert.notDeepEqual(browserEdge?.condition, serverEdge?.condition);
  assert.ok(sites.some((site) => site.kind === "dynamic_import" && site.reason === "computed_specifier"));
  assert.ok(sites.every((site) => site.evidence.length > 0 && site.evidence[0].start_line > 0));
  assert.ok(sites.some((site) => site.evidence.some((item: any) => item.extractor === "astro-compiler-frontmatter" && item.extractor_version === "4.0.0")));
  assert.ok(diagnostics.some((diagnostic) => diagnostic.code === "web.executable_config_not_executed"));
  assert.ok(diagnostics.some((diagnostic) => diagnostic.code === "web.static_config_literal_applied"));
  assert.ok(diagnostics.some((diagnostic) => diagnostic.code === "web.static_config_runtime_ignored"));
  assert.ok(diagnostics.some((diagnostic) => diagnostic.code === "web.tanstack_route_tree_drift"));
  assert.equal(completed.project_code_executed, false);
  assert.ok(Number(profile?.properties.typescript_project_root_files) > 0);
  assert.ok(Number(profile?.properties.typescript_standard_library_files) > 0);
  assert.ok(Number(profile?.properties.typescript_typechecker_queries) > 1);
  const semanticNodes = nodes.filter((node) => node.kind === "symbol" || node.kind === "type");
  const semanticEdges = edges.filter((edge) => (
    edge.phase === "semantic"
    && edge.evidence[0]?.properties?.analysis_mode === "semantic-import-type-call-graph"
  ));
  const semanticSites = sites.filter((site) => (
    site.evidence[0]?.kind === "semantic"
    && site.evidence[0]?.properties?.analysis_mode === "semantic-import-type-call-graph"
  ));
  const semanticCallSites = semanticSites.filter((site) => site.kind === "call");
  const moduleInitializers = semanticNodes.filter((node) => (
    node.kind === "symbol" && node.properties.symbol_kind === "generated_module_initializer"
  ));
  const definitionEdges = semanticEdges.filter((edge) => edge.site_id === null);
  const dependencySemanticEdges = semanticEdges.filter((edge) => edge.site_id !== null);
  assert.equal(Number(profile?.properties.typescript_semantic_node_count), semanticNodes.length);
  assert.equal(Number(profile?.properties.typescript_semantic_relation_count), semanticEdges.length);
  assert.equal(Number(profile?.properties.typescript_semantic_site_count), semanticSites.length);
  assert.equal(Number(profile?.properties.typescript_semantic_call_site_count), semanticCallSites.length);
  assert.equal(profile?.properties.typescript_semantic_issue_count, "0");
  assert.ok(semanticNodes.some((node) => node.kind === "symbol" && node.properties.symbol_kind === "function"));
  assert.ok(semanticNodes.some((node) => node.kind === "symbol" && node.properties.symbol_kind === "variable"));
  assert.ok(semanticNodes.some((node) => node.kind === "type" && node.properties.type_kind === "class"));
  assert.ok(semanticNodes.some((node) => node.kind === "type" && node.properties.type_kind === "generic_instance"));
  assert.ok(semanticNodes.some((node) => node.properties.exported === true));
  assert.ok(semanticNodes.every((node) => node.properties.exported === undefined || node.properties.exported === true));
  assert.deepEqual(
    nodes.filter((node) => node.kind === "file" && node.properties.profile_id !== profile.id).map((node) => node.display_name),
    [],
  );
  assert.deepEqual([...new Set(definitionEdges.map((edge) => edge.kind))].sort(), ["declares", "extends", "implements", "instantiates"]);
  assert.deepEqual([...new Set(semanticSites.map((site) => site.kind))].sort(), ["call", "type_use", "web_import", "web_reexport"]);
  assert.deepEqual([...new Set(dependencySemanticEdges.map((edge) => edge.kind))].sort(), ["calls", "imports", "may_call", "reexports", "type_uses"]);
  assert.ok(moduleInitializers.length > 0);
  assert.ok(moduleInitializers.every((node) => (
    node.properties.generated === true
    && node.properties.canonical_identity?.identity_kind === "generated"
    && node.properties.canonical_identity?.generated_from === definitionEdges
      .find((edge) => edge.kind === "declares" && edge.target === node.id)?.source
  )));
  assert.deepEqual(
    [...new Set(semanticCallSites.map((site) => site.resolution_status))].sort(),
    ["candidates", "external", "resolved", "unresolved"],
  );
  assert.ok(semanticCallSites.every((site) => (
    site.target_ids.length >= 1
    && nodeById.get(site.source)?.kind === "symbol"
    && site.evidence[0]?.properties.analysis_mode === "semantic-import-type-call-graph"
    && typeof site.evidence[0]?.properties.call_kind === "string"
    && typeof site.evidence[0]?.properties.dispatch === "string"
    && (site.resolution_status !== "candidates" || (
      site.precision === "overapprox"
      && typeof site.evidence[0]?.properties.algorithm === "string"
    ))
  )));
  for (const site of semanticCallSites) {
    const targets = (site.target_ids as string[]).map((targetId: string) => nodeById.get(targetId));
    if (site.resolution_status === "candidates") {
      assert.ok(targets.every((target: { kind?: string } | undefined) => target?.kind === "symbol"));
    } else {
      assert.equal(targets[0]?.kind, site.resolution_status === "resolved"
        ? "symbol"
        : site.resolution_status === "external"
          ? "external_system"
          : "unknown_target");
    }
    const callEdges = dependencySemanticEdges.filter((edge) => edge.site_id === site.id);
    assert.equal(callEdges.length, site.target_ids.length);
    assert.ok(callEdges.every((edge) => (
      edge.kind === (site.resolution_status === "candidates" ? "may_call" : "calls")
      && JSON.stringify(edge.condition) === JSON.stringify(site.condition)
    )));
  }
  assert.ok(edges.some((edge) => edge.kind === "may_call"));
  assert.ok(definitionEdges.every((edge) => edge.resolution_status === "resolved" && edge.precision === "exact"));
  assert.ok(semanticEdges.every((edge) => edge.evidence[0]?.kind === "semantic" && edge.evidence[0]?.properties.profile_id === profile.id));
  assert.ok(semanticSites.every((site) => site.evidence[1]?.kind === "source"));

  const allFrameworkNodes = nodes.filter((node) => (
    node.properties.canonical_identity?.framework === "next"
    || node.properties.canonical_identity?.framework === "astro"
    || node.properties.canonical_identity?.framework === "tanstack-router"
    || node.properties.canonical_identity?.framework === "tanstack-start"
  ));
  const allFrameworkSites = sites.filter((site) => (
    site.evidence[0]?.properties?.contract_version === "framework-semantic-graph-v1"
  ));
  const allFrameworkEdges = edges.filter((edge) => (
    edge.evidence[0]?.properties?.contract_version === "framework-semantic-graph-v1"
  ));
  const frameworkNodes = allFrameworkNodes.filter((node) => (
    node.properties.framework === "next"
    && node.properties.canonical_identity?.framework === "next"
  ));
  const frameworkSites = allFrameworkSites.filter((site) => (
    site.evidence[0]?.properties?.contract_version === "framework-semantic-graph-v1"
    && site.evidence[0]?.properties?.framework === "next"
  ));
  const frameworkEdges = allFrameworkEdges.filter((edge) => (
    edge.evidence[0]?.properties?.contract_version === "framework-semantic-graph-v1"
    && edge.evidence[0]?.properties?.framework === "next"
  ));
  assert.equal(Number(profile?.properties.web_framework_semantic_node_count), allFrameworkNodes.length);
  assert.equal(Number(profile?.properties.web_framework_semantic_site_count), allFrameworkSites.length);
  assert.equal(Number(profile?.properties.web_framework_semantic_edge_count), allFrameworkEdges.length);
  assert.deepEqual(
    [...new Set(frameworkNodes.map((node) => node.kind))].sort(),
    ["component", "route"],
  );
  assert.deepEqual(
    [...new Set(frameworkEdges.map((edge) => edge.kind))].sort(),
    ["client_boundary", "declared_in", "implemented_by", "loads", "parent_route", "renders", "route_entry", "server_boundary"],
  );
  const codeLinkOccurrence = (node: Record<string, any>, suffix: "implementation" | "declaration"): string => {
    const framework = node.properties.framework;
    if (node.kind === "server_function") return `tanstack_start_server_function_${suffix}`;
    if (framework === "next") return `next_component_${suffix}`;
    if (framework === "astro") return `astro_component_${suffix}`;
    return `tanstack_component_${suffix}`;
  };
  const implementationSources = allFrameworkNodes.filter((node) => node.kind === "component" || node.kind === "server_function");
  assert.ok(implementationSources.some((node) => node.properties.framework === "next"));
  assert.ok(implementationSources.some((node) => node.properties.framework === "astro" && node.properties.typescript_definition_id === undefined));
  assert.ok(implementationSources.some((node) => node.properties.framework === "astro" && typeof node.properties.typescript_definition_id === "string"));
  assert.ok(implementationSources.some((node) => node.properties.framework === "tanstack-router"));
  assert.ok(implementationSources.some((node) => node.kind === "server_function"));
  const assertAnchoredLink = (node: Record<string, any>, site: Record<string, any>, kind: string, suffix: "implementation" | "declaration") => {
    assert.equal(site.resolution_status, "resolved", node.id);
    assert.equal(site.precision, "exact", node.id);
    assert.equal(site.target_ids.length, 1, node.id);
    assert.equal(site.evidence[0]?.path, node.properties.source_path, node.id);
    assert.equal(site.evidence[0]?.start_line, node.properties.source_span?.start_line, node.id);
    assert.equal(site.evidence[0]?.properties.occurrence_kind, codeLinkOccurrence(node, suffix), node.id);
    const linkEdges = allFrameworkEdges.filter((edge) => edge.site_id === site.id);
    assert.equal(linkEdges.length, 1, node.id);
    assert.equal(linkEdges[0]?.kind, kind, node.id);
    assert.equal(linkEdges[0]?.environment, node.properties.environment, node.id);
  };
  for (const node of implementationSources) {
    const definitionId = node.properties.typescript_definition_id;
    const implementationSites = allFrameworkSites.filter((site) => site.kind === "implemented_by" && site.source === node.id);
    assert.equal(implementationSites.length, typeof definitionId === "string" ? 1 : 0, node.id);
    for (const site of implementationSites) {
      const target = nodeById.get(site.target_ids[0]);
      assert.equal(target?.id, definitionId, node.id);
      assert.equal(target?.kind, "symbol", node.id);
      assert.equal(site.specifier, target?.display_name, node.id);
      assertAnchoredLink(node, site, "implemented_by", "implementation");
    }
    const declarationSites = allFrameworkSites.filter((site) => site.kind === "declared_in" && site.source === node.id);
    assert.equal(declarationSites.length, 1, node.id);
    const declaration = declarationSites[0]!;
    const file = nodeById.get(declaration.target_ids[0]);
    assert.equal(file?.kind, "file", node.id);
    assert.equal(file?.properties.path, node.properties.source_path, node.id);
    assert.equal(declaration.specifier, node.properties.source_path, node.id);
    assertAnchoredLink(node, declaration, "declared_in", "declaration");
  }
  const productRoute = frameworkNodes.find((node) => (
    node.kind === "route"
    && node.properties.canonical_identity?.router_instance?.endsWith(":app")
    && node.properties.canonical_identity?.route_pattern === "/shop/products/$id"
    && node.properties.canonical_identity?.route_kind === "next-app-page"
  ));
  const interceptedRoute = frameworkNodes.find((node) => (
    node.kind === "route"
    && node.properties.canonical_identity?.route_pattern === "/shop/photo/$slug*"
  ));
  assert.deepEqual(productRoute?.properties.route_groups, ["(shop)"]);
  assert.deepEqual(productRoute?.properties.canonical_identity?.route_groups, ["(shop)"]);
  assert.deepEqual(interceptedRoute?.properties.parallel_slots, ["@modal"]);
  assert.deepEqual(interceptedRoute?.properties.canonical_identity?.parallel_slots, ["@modal"]);
  assert.deepEqual(interceptedRoute?.properties.intercepting_segments, ["(.)photo"]);
  assert.deepEqual(interceptedRoute?.properties.canonical_identity?.intercepting_segments, ["(.)photo"]);

  const productComponent = frameworkNodes.find((node) => node.kind === "component" && node.display_name === "Product");
  const clientComponent = frameworkNodes.find((node) => node.kind === "component" && node.display_name === "ClientPanel");
  const lazyComponent = frameworkNodes.find((node) => node.kind === "component" && node.display_name === "LazyPanel");
  const pingHandler = frameworkNodes.find((node) => node.kind === "component" && node.display_name === "ping");
  const sharedHandlerRoute = frameworkNodes.find((node) => (
    node.kind === "route"
    && node.properties.canonical_identity?.route_pattern === "/shop/api/shared"
  ));
  const sharedHandlerComponents = frameworkNodes.filter((node) => (
    node.kind === "component"
    && node.properties.source_path === "apps/next-app/src/app/api/shared/route.ts"
  ));
  assert.deepEqual(productComponent?.properties.directives, ["use cache"]);
  assert.equal(productComponent?.properties.runtime, "edge");
  assert.equal(clientComponent?.properties.environment, "browser");
  assert.deepEqual(clientComponent?.properties.directives, ["use client"]);
  assert.deepEqual(pingHandler?.properties.directives, ["use server"]);
  assert.deepEqual(
    sharedHandlerComponents.map((node) => node.properties.component_kind).sort(),
    ["next-app-route-handler-get", "next-app-route-handler-post"],
  );
  assert.equal(new Set(sharedHandlerComponents.map((node) => JSON.stringify(node.properties.source_span))).size, 1);

  const frameworkEdge = (kind: string, sourceId: string | undefined, targetId: string | undefined) => frameworkEdges.find((edge) => (
    edge.kind === kind && edge.source === sourceId && edge.target === targetId
  ));
  const clientBoundary = frameworkEdge("client_boundary", productComponent?.id, clientComponent?.id);
  const serverBoundary = frameworkEdge("server_boundary", pingHandler?.id, pingHandler?.id);
  const literalDynamicRender = frameworkEdge("renders", productComponent?.id, lazyComponent?.id);
  const sharedHandlerIds = new Set(sharedHandlerComponents.map((node) => node.id));
  const sharedHandlerRenders = frameworkEdges.filter((edge) => (
    edge.kind === "renders"
    && edge.source === sharedHandlerRoute?.id
    && sharedHandlerIds.has(edge.target)
  ));
  const unresolvedDynamicRender = frameworkEdges.find((edge) => (
    edge.kind === "renders"
    && edge.source === productComponent?.id
    && edge.resolution_status === "unresolved"
  ));
  const unresolvedDynamicSites = frameworkSites.filter((site) => (
    site.kind === "renders"
    && site.source === productComponent?.id
    && site.resolution_status === "unresolved"
  ));
  assert.equal(clientBoundary?.precision, "exact");
  assert.match(JSON.stringify(clientBoundary?.condition), /"next\.boundary","value":"use client"/u);
  assert.equal(serverBoundary?.precision, "exact");
  assert.match(JSON.stringify(serverBoundary?.condition), /"next\.boundary","value":"use server"/u);
  assert.equal(literalDynamicRender?.resolution_status, "resolved");
  assert.equal(literalDynamicRender?.evidence[0]?.properties.occurrence_kind, "next_dynamic_render");
  assert.equal(sharedHandlerRenders.length, 2);
  assert.equal(new Set(sharedHandlerRenders.map((edge) => edge.site_id)).size, 2);
  assert.deepEqual(
    sharedHandlerRenders.map((edge) => (
      edge.condition.conditions?.find((condition: Record<string, any>) => condition.key === "next.method")?.value
    )).sort(),
    ["GET", "POST"],
  );
  assert.ok(sharedHandlerRenders.every((edge) => frameworkSites.some((site) => (
    site.id === edge.site_id
    && site.source === sharedHandlerRoute?.id
    && site.target_ids.length === 1
    && site.target_ids[0] === edge.target
  ))));
  assert.equal(unresolvedDynamicRender?.precision, "heuristic");
  assert.equal(nodeById.get(unresolvedDynamicRender?.target)?.kind, "unknown_target");
  assert.deepEqual(
    unresolvedDynamicSites.map((site) => site.reason).sort(),
    ["next_dynamic_import_shape_unsupported", "next_dynamic_non_literal_import"],
  );
  assert.match(JSON.stringify(frameworkEdge("renders", productRoute?.id, productComponent?.id)?.condition), /"next\.runtime","value":"edge"/u);
  assert.match(JSON.stringify(frameworkEdge("renders", productRoute?.id, productComponent?.id)?.condition), /"next\.cache","value":"use cache"/u);
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.next_dynamic_import_unresolved"
    && diagnostic.path === "apps/next-app/src/app/(shop)/products/[id]/page.tsx"
  )));
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.next_dynamic_import_unresolved"
    && /supported direct/u.test(diagnostic.message)
  )));

  const astroNodes = allFrameworkNodes.filter((node) => node.properties.canonical_identity?.framework === "astro");
  const astroSites = allFrameworkSites.filter((site) => site.evidence[0]?.properties?.framework === "astro");
  const astroEdges = allFrameworkEdges.filter((edge) => edge.evidence[0]?.properties?.framework === "astro");
  assert.deepEqual([...new Set(astroNodes.map((node) => node.kind))].sort(), ["component", "route"]);
  assert.deepEqual(
    [...new Set(astroEdges.map((edge) => edge.kind))].sort(),
    ["client_boundary", "declared_in", "handled_by", "hydrates", "implemented_by", "loads", "renders", "route_entry", "server_boundary"],
  );
  const astroPage = astroNodes.find((node) => (
    node.kind === "component"
    && node.properties.source_path === "apps/astro-app/src/pages/blog/[slug].astro"
  ));
  const astroCard = astroNodes.find((node) => (
    node.kind === "component"
    && node.properties.source_path === "apps/astro-app/src/components/Card.astro"
  ));
  const astroAlternative = astroNodes.find((node) => (
    node.kind === "component"
    && node.properties.source_path === "apps/astro-app/src/components/Alternative.astro"
  ));
  const astroInteractiveServer = astroNodes.find((node) => (
    node.kind === "component"
    && node.display_name === "Interactive"
    && node.properties.environment === "server"
  ));
  const astroInteractiveBrowser = astroNodes.find((node) => (
    node.kind === "component"
    && node.display_name === "Interactive"
    && node.properties.environment === "browser"
  ));
  assert.equal(astroInteractiveServer?.properties.component_kind, "astro-imported-script-component");
  assert.equal(typeof astroInteractiveServer?.properties.typescript_definition_id, "string");
  const exactCardRender = astroEdges.find((edge) => (
    edge.kind === "renders"
    && edge.source === astroPage?.id
    && edge.target === astroCard?.id
    && edge.evidence[0]?.properties.occurrence_kind === "astro_component_render"
  ));
  assert.equal(exactCardRender?.resolution_status, "resolved");
  assert.equal(exactCardRender?.precision, "exact");
  assert.equal(exactCardRender?.evidence[0]?.properties.occurrence_kind, "astro_component_render");
  assert.equal(exactCardRender?.evidence[1]?.kind, "source");

  const hydrationSites = astroSites.filter((site) => site.kind === "hydrates");
  assert.deepEqual(
    hydrationSites.map((site) => site.evidence[0]?.properties.directive).sort(),
    ["client:load", "client:media", "client:only"],
  );
  assert.ok(hydrationSites.every((site) => (
    site.resolution_status === "resolved"
    && site.precision === "exact"
    && site.target_ids.length === 1
    && site.target_ids[0] === astroInteractiveBrowser?.id
    && /"environment","value":"browser"/u.test(JSON.stringify(site.condition))
    && /"astro\.directive","value":"client:/u.test(JSON.stringify(site.condition))
  )));
  assert.equal(astroEdges.filter((edge) => edge.kind === "client_boundary").length, 3);
  const deferredBoundary = astroEdges.find((edge) => edge.kind === "server_boundary" && edge.source === astroPage?.id);
  assert.equal(deferredBoundary?.resolution_status, "resolved");
  assert.match(JSON.stringify(deferredBoundary?.condition), /"astro\.directive","value":"server:defer"/u);

  const dynamicRender = astroSites.find((site) => site.kind === "renders" && site.specifier === "Dynamic");
  assert.equal(dynamicRender?.resolution_status, "candidates");
  assert.equal(dynamicRender?.precision, "overapprox");
  assert.equal(dynamicRender?.reason, "multiple_closed_frontmatter_component_targets");
  assert.equal(dynamicRender?.evidence[0]?.properties.algorithm, "astro-closed-frontmatter-component-flow-v1");
  assert.deepEqual(new Set(dynamicRender?.target_ids), new Set([astroCard?.id, astroAlternative?.id]));
  const missingRender = astroSites.find((site) => site.kind === "renders" && site.specifier === "Missing");
  assert.equal(missingRender?.resolution_status, "unresolved");
  assert.equal(nodeById.get(missingRender?.target_ids[0])?.kind, "unknown_target");
  assert.equal(missingRender?.reason, "relative_target_not_found");
  const brokenDirective = astroSites.find((site) => (
    site.kind === "renders" && site.reason === "multiple_astro_environment_directives"
  ));
  assert.equal(brokenDirective?.resolution_status, "unresolved");
  assert.equal(nodeById.get(brokenDirective?.target_ids[0])?.kind, "unknown_target");

  const assetLoad = astroSites.find((site) => site.kind === "loads" && site.specifier.endsWith("hero.svg"));
  assert.equal(assetLoad?.resolution_status, "resolved");
  assert.equal(nodeById.get(assetLoad?.target_ids[0])?.kind, "file");
  assert.equal(nodeById.get(assetLoad?.target_ids[0])?.properties.path, "apps/astro-app/src/assets/hero.svg");
  const collectionLoad = astroSites.find((site) => site.kind === "loads" && site.specifier === "astro:content/posts");
  const entryLoad = astroSites.find((site) => site.kind === "loads" && site.specifier === "astro:content/posts/one");
  assert.equal(collectionLoad?.resolution_status, "candidates");
  assert.equal(collectionLoad?.target_ids.length, 2);
  assert.equal(collectionLoad?.evidence[0]?.properties.algorithm, "astro-static-content-collection-v1");
  assert.equal(entryLoad?.resolution_status, "resolved");
  assert.equal(nodeById.get(entryLoad?.target_ids[0])?.properties.path, "apps/astro-app/src/content/posts/one.md");

  const endpointHandler = astroEdges.find((edge) => edge.kind === "handled_by");
  assert.equal(nodeById.get(endpointHandler?.target)?.kind, "symbol");
  assert.match(JSON.stringify(endpointHandler?.condition), /"astro\.method","value":"GET"/u);
  const cardFrontmatterImports = sites.filter((site) => (
    site.specifier === "../../components/Card.astro"
    && site.evidence.some((item: Record<string, any>) => item.extractor === "astro-compiler-frontmatter")
    && site.evidence[0]?.properties?.contract_version !== "framework-semantic-graph-v1"
  ));
  assert.equal(cardFrontmatterImports.length, 1);
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.unsupported_syntax"
    && diagnostic.path === "apps/astro-app/src/components/Broken.astro"
  )));
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.astro_component_unresolved"
    && diagnostic.path === "apps/astro-app/src/pages/blog/[slug].astro"
  )));

  const tanstackNodes = allFrameworkNodes.filter((node) => node.properties.canonical_identity?.framework === "tanstack-router");
  const tanstackSites = allFrameworkSites.filter((site) => site.evidence[0]?.properties?.framework === "tanstack-router");
  const tanstackEdges = allFrameworkEdges.filter((edge) => edge.evidence[0]?.properties?.framework === "tanstack-router");
  assert.deepEqual([...new Set(tanstackNodes.map((node) => node.kind))].sort(), ["component", "route"]);
  assert.deepEqual(
    [...new Set(tanstackEdges.map((edge) => edge.kind))].sort(),
    ["before_load", "declared_in", "implemented_by", "loads", "masks_to", "navigates_to", "parent_route", "renders", "route_entry"],
  );
  const tanstackRoute = (pattern: string, routeKind: string) => tanstackNodes.find((node) => (
    node.kind === "route"
    && node.properties.route_pattern === pattern
    && node.properties.route_kind === routeKind
  ));
  const fileRoot = tanstackRoute("/router", "tanstack-file-root-route");
  const codeRoot = tanstackNodes.find((node) => (
    node.kind === "route"
    && node.properties.route_pattern === "/router"
    && node.properties.route_kind === "tanstack-code-root-route"
    && node.properties.source_path === "apps/router/src/code-routes.tsx"
  ));
  const codeChild = tanstackRoute("/router/code", "tanstack-code-route");
  const lazyPosts = tanstackRoute("/router/posts", "tanstack-lazy-file-route");
  const virtualRoute = tanstackRoute("/router/virtual", "tanstack-virtual-route");
  assert.ok(fileRoot && codeRoot && codeChild && lazyPosts && virtualRoute);
  assert.ok(!tanstackNodes.some((node) => node.kind === "route" && node.properties.route_pattern === "/router/orphan"));
  const codeParentSites = tanstackSites.filter((site) => (
    site.kind === "parent_route"
    && site.source === codeChild?.id
    && site.target_ids[0] === codeRoot?.id
  ));
  assert.deepEqual(
    codeParentSites.map((site) => site.evidence[0]?.properties.occurrence_kind).sort(),
    ["tanstack_add_children_registration", "tanstack_declared_parent"],
  );
  assert.ok(tanstackSites.some((site) => (
    site.kind === "parent_route"
    && site.resolution_status === "candidates"
    && site.evidence[0]?.properties.algorithm === "finite-conditional-route-reference-set-v1"
  )));
  assert.ok(tanstackSites.some((site) => (
    site.kind === "parent_route"
    && site.resolution_status === "unresolved"
    && site.reason === "tanstack_runtime_child_registration"
  )));
  assert.ok(tanstackEdges.some((edge) => edge.kind === "renders" && edge.source === lazyPosts?.id));
  assert.ok(tanstackSites.filter((site) => site.kind === "navigates_to" || site.kind === "masks_to")
    .every((site) => site.resolution_status === "resolved"));
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.tanstack_route_declaration_unregistered"
    && diagnostic.message.includes("orphanRoute")
  )));
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.tanstack_route_registration_unresolved"
    && diagnostic.path === "apps/router/src/dynamic-routes.tsx"
  )));
  const tanstackDrift = diagnostics.find((diagnostic) => diagnostic.code === "web.tanstack_route_tree_drift");
  assert.equal(tanstackDrift?.path, "apps/router/src/routes/posts.lazy.tsx");
  assert.ok(tanstackDrift?.evidence.some((item: Record<string, any>) => (
    item.kind === "source" && item.start_line > 1
  )));

  const startNodes = allFrameworkNodes.filter((node) => node.properties.canonical_identity?.framework === "tanstack-start");
  const startSites = allFrameworkSites.filter((site) => site.evidence[0]?.properties?.framework === "tanstack-start");
  // The root of the Start app in the polyglot fixture is `index.tsx`.
  const startParents = startSites.filter((site) => site.kind === "parent_route");
  assert.equal(startParents.length, 4);
  assert.ok(startParents.every((site) => site.resolution_status === "resolved"));
  const startEdges = allFrameworkEdges.filter((edge) => edge.evidence[0]?.properties?.framework === "tanstack-start");
  assert.deepEqual(
    [...new Set(startNodes.map((node) => node.kind))].sort(),
    ["component", "middleware", "route", "server_function"],
  );
  const getAccount = startNodes.find((node) => node.kind === "server_function" && node.display_name === "getAccount");
  const accountRoute = startNodes.find((node) => (
    node.kind === "route" && node.properties.route_pattern === "/account/$accountId"
  ));
  const publicRoute = startNodes.find((node) => node.kind === "route" && node.properties.route_pattern === "/public");
  const accountComponent = startNodes.find((node) => node.kind === "component" && node.display_name === "AccountPage");
  const authMiddleware = startNodes.find((node) => node.kind === "middleware" && node.display_name === "authMiddleware");
  const pathlessAuditMiddleware = startNodes.find((node) => node.kind === "middleware" && node.display_name === "pathlessAuditMiddleware");
  const auditMiddleware = startNodes.find((node) => node.kind === "middleware" && node.display_name === "auditMiddleware");
  const accountMiddleware = startNodes.find((node) => node.kind === "middleware" && node.display_name === "accountRouteMiddleware");
  const adminMiddleware = startNodes.find((node) => node.kind === "middleware" && node.display_name === "adminMiddleware");
  const rootMiddleware = startNodes.find((node) => node.kind === "middleware" && node.display_name === "rootMiddleware");
  const rootAuditMiddleware = startNodes.find((node) => node.kind === "middleware" && node.display_name === "rootAuditMiddleware");
  const breakoutMiddleware = startNodes.find((node) => node.kind === "middleware" && node.properties.middleware_inheritance === "break-out");
  assert.equal(getAccount?.properties.http_method, "GET");
  assert.equal(getAccount?.properties.production_rpc_id, null);
  assert.equal(getAccount?.properties.production_rpc_id_status, "build-unobserved");
  assert.equal(getAccount?.properties.build_boundary_reason, "tanstack_start_internal_virtual_module_unobserved");
  assert.equal(typeof getAccount?.properties.handler_definition_id, "string");
  assert.equal(typeof getAccount?.properties.validator_definition_id, "string");
  const handledBy = startEdges.find((edge) => edge.kind === "handled_by" && edge.source === getAccount?.id);
  assert.equal(nodeById.get(handledBy?.target)?.display_name, "accountHandler");
  assert.deepEqual(
    new Set(startEdges.filter((edge) => edge.kind === "rpc_call" && edge.target === getAccount?.id).map((edge) => edge.source)),
    new Set([accountRoute?.id, accountComponent?.id]),
  );
  const middlewareTargets = (sourceId: string | undefined) => new Set(startEdges
    .filter((edge) => edge.kind === "uses_middleware" && edge.source === sourceId)
    .map((edge) => edge.target));
  assert.deepEqual(middlewareTargets(getAccount?.id), new Set([authMiddleware?.id, auditMiddleware?.id]));
  assert.deepEqual(
    middlewareTargets(accountRoute?.id),
    new Set([
      accountMiddleware?.id,
      authMiddleware?.id,
      pathlessAuditMiddleware?.id,
      rootMiddleware?.id,
      rootAuditMiddleware?.id,
    ]),
  );
  assert.ok(!middlewareTargets(accountRoute?.id).has(adminMiddleware?.id));
  assert.deepEqual(
    middlewareTargets(publicRoute?.id),
    new Set([breakoutMiddleware?.id, rootMiddleware?.id, rootAuditMiddleware?.id]),
  );
  assert.ok(startSites.some((site) => (
    site.kind === "uses_middleware"
    && site.source === accountRoute?.id
    && site.evidence[0]?.properties.occurrence_kind === "tanstack_start_inherited_pathless_middleware"
    && JSON.stringify(site.condition).includes("_authenticated")
  )));
  assert.ok(startSites.some((site) => (
    site.kind === "uses_middleware"
    && site.source === publicRoute?.id
    && site.evidence[0]?.properties.occurrence_kind === "tanstack_start_middleware_breakout"
    && JSON.stringify(site.condition).includes("break-out")
  )));
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.tanstack_start_build_rpc_id_unobserved"
    && diagnostic.message.includes("were not guessed")
  )));
  assert.ok(!diagnostics.some((diagnostic) => diagnostic.code === "web.tanstack_start_semantic_delta_discarded"));
  assert.ok(!completed.completeness.includes("semantic-complete"));
  assert.ok(completed.reasons.includes("framework_semantic_incomplete"));
  assert.equal(profile?.properties.web_framework_completeness_status, "incomplete");
  const frameworkLedger = JSON.parse(profile?.properties.web_framework_completeness_ledger ?? "null");
  assert.deepEqual(frameworkLedger.map((entry: Record<string, any>) => entry.framework), [
    "astro", "next", "tanstack-router", "tanstack-start",
  ]);
  assert.equal(Number(profile?.properties.web_framework_completeness_issue_count), frameworkLedger
    .reduce((sum: number, entry: Record<string, any>) => sum + entry.reasons.length, 0));
  assert.ok(frameworkLedger.every((entry: Record<string, any>) => entry.status === "incomplete"));
  assert.ok(frameworkLedger.find((entry: Record<string, any>) => entry.framework === "next")
    ?.reasons.includes("unresolved:next_dynamic_non_literal_import"));
  assert.ok(frameworkLedger.find((entry: Record<string, any>) => entry.framework === "tanstack-start")
    ?.reasons.includes("diagnostic:web.tanstack_start_build_rpc_id_unobserved"));
  assert.equal(completed.dependency_sites, sites.length);
  assert.equal(completed.dependency_sites, completed.resolved + completed.candidates + completed.external + completed.unresolved);
  assert.ok(completedFiles.length > 0);
  assert.ok(completedFiles.every((file) => Object.hasOwn(file, "skipped_sites")));
  assert.ok(completedFiles.every((file) => file.discovered_sites === file.emitted_sites + file.skipped_sites));

  const normalize = (events: Array<Record<string, any>>) => events.map(({ scan_id: _scanId, ...event }) => {
    if (event.event === "scan_started") {
      const { root: _root, ...portable } = event;
      return portable;
    }
    return event;
  });
  assert.deepEqual(normalize(first.events), normalize(second.events));
  for (const marker of markers) await assert.rejects(import("node:fs/promises").then(({ stat }) => stat(marker)));
});

test("framework completeness ledger covers each framework and mixed profiles deterministically", async (context) => {
  const frameworkCapability = new Map([
    ["astro", "astro-component-render-hydration-v1"],
    ["next", "next-route-component-boundary-v1"],
    ["tanstack-router", "tanstack-router-typed-route-v1"],
    ["tanstack-start", "tanstack-start-rpc-middleware-v1"],
  ]);
  const verify = async (result: Awaited<ReturnType<typeof run>>, expectedFrameworks: string[]) => {
    const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
    const completed = result.events.at(-1)?.coverage;
    const ledger = JSON.parse(profile?.properties.web_framework_completeness_ledger ?? "null");
    assert.deepEqual(profile?.features, expectedFrameworks);
    assert.equal(profile?.properties.web_framework_completeness_capability, "framework-semantic-completeness-v1");
    assert.equal(profile?.properties.web_framework_completeness_status, "complete");
    assert.equal(profile?.properties.web_framework_completeness_issue_count, "0");
    assert.deepEqual(ledger.map((entry: Record<string, any>) => entry.framework), expectedFrameworks);
    for (const entry of ledger) {
      assert.equal(entry.status, "complete");
      assert.deepEqual(entry.reasons, []);
      assert.deepEqual(entry.emitted_capabilities, entry.required_capabilities);
      assert.deepEqual(new Set(entry.required_capabilities), new Set([
        "framework-semantic-graph-v1",
        frameworkCapability.get(entry.framework),
        "typescript-definition-import-type-call-graph-v2",
      ]));
    }
    assert.ok(!completed.reasons.includes("framework_semantic_incomplete"));
    return { profile, completed };
  };

  for (const framework of ["astro", "next", "tanstack-router", "tanstack-start"]) {
    const parent = await mkdtemp(path.join(os.tmpdir(), `depgraph-web-${framework}-complete-`));
    context.after(async () => rm(parent, { recursive: true, force: true }));
    const root = path.join(parent, "fixture");
    await cp(frameworkCompleteFixture, root, { recursive: true });
    for (const other of ["astro", "next", "router", "start"]) {
      const selected = framework === "tanstack-router" ? "router"
        : framework === "tanstack-start" ? "start"
          : framework;
      if (other !== selected) await rm(path.join(root, "apps", other), { recursive: true, force: true });
    }
    if (framework === "astro" || framework === "next") {
      await rm(path.join(root, "packages"), { recursive: true, force: true });
    }
    const result = await run(`${framework}-complete`, root);
    const { completed } = await verify(result, [framework]);
    if (framework === "astro" || framework === "next") {
      assert.deepEqual(completed.completeness, ["syntax-complete", "semantic-complete"]);
    } else {
      assert.ok(!completed.completeness.includes("semantic-complete"));
      assert.ok(completed.reasons.includes("unresolved_dependency_sites"));
      assert.ok(result.events.some((event) => (
        event.event === "dependency_site"
        && event.site.resolution_status === "unresolved"
        && event.site.reason === "function_value_dispatch"
      )));
    }
  }

  const first = await run("framework-mixed-one", frameworkCompleteFixture);
  const second = await run("framework-mixed-two", frameworkCompleteFixture);
  await verify(first, ["astro", "next", "tanstack-router", "tanstack-start"]);
  const normalize = (events: Array<Record<string, any>>) => events.map(({ scan_id: _scanId, ...event }) => {
    if (event.event === "scan_started") {
      const { root: _root, ...portable } = event;
      return portable;
    }
    return event;
  });
  assert.deepEqual(normalize(first.events), normalize(second.events));
});

test("TanStack Start version ranges are classified without crossing the v1 boundary", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-start-version-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src", "routes"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "src", "routes", "index.tsx"), [
      'import { createFileRoute } from "@tanstack/react-router";',
      'export const Route = createFileRoute("/")({});',
      "",
    ].join("\n")),
    writeFile(path.join(root, "src", "server.ts"), [
      'import { createServerFn } from "@tanstack/react-start";',
      'export const unsupported = createServerFn({ method: "GET" }).handler(() => null);',
      "",
    ].join("\n")),
  ]);
  const scanRange = async (range: string, index: number) => {
    await writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "start-version-range",
      version: "1.0.0",
      dependencies: {
        "@tanstack/react-router": "1.170.18",
        "@tanstack/react-start": range,
      },
    }));
    return await run(`start-version-range-${index}`, root);
  };
  for (const [index, range] of [">=1.0.0", "1", "^1", "~1", "1.x", ">=1 <2"].entries()) {
    const result = await scanRange(range, index);
    const nodes = result.events.filter((event) => event.event === "node_upsert").map((event) => event.node);
    const diagnostics = result.events.filter((event) => event.event === "diagnostic").map((event) => event.diagnostic);
    assert.ok(nodes.some((node) => node.kind === "server_function" && node.properties.framework === "tanstack-start"), range);
    assert.ok(!diagnostics.some((diagnostic) => diagnostic.code === "web.tanstack_start_version_unsupported"), range);
  }
  for (const [index, range] of ["2.0.0", "2.0.0 - 3.0.0", "^2 || ^3"].entries()) {
    const result = await scanRange(range, index + 10);
    const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
    const ledger = JSON.parse(profile?.properties.web_framework_completeness_ledger ?? "null");
    const nodes = result.events.filter((event) => event.event === "node_upsert").map((event) => event.node);
    const diagnostics = result.events.filter((event) => event.event === "diagnostic").map((event) => event.diagnostic);
    assert.ok(diagnostics.some((diagnostic) => (
      diagnostic.code === "web.tanstack_start_version_unsupported"
      && diagnostic.message.includes(range)
    )), range);
    assert.ok(!nodes.some((node) => node.kind === "server_function" && node.properties.framework === "tanstack-start"), range);
    assert.equal(profile?.properties.web_framework_completeness_status, "incomplete");
    assert.ok(ledger.find((entry: Record<string, any>) => entry.framework === "tanstack-start")
      ?.reasons.includes("diagnostic:web.tanstack_start_version_unsupported"), range);
  }
  // Without a lockfile nothing tells which of the two majors is installed.
  for (const [index, range] of ["1.0.0 - 2.0.0", "^1 || ^2"].entries()) {
    const { events } = await scanRange(range, index + 20);
    assert.ok(events.some((event) => event.event === "node_upsert" && event.node.kind === "server_function"), range);
    assert.ok(events.some((event) => event.event === "diagnostic" && event.diagnostic.code === "web.tanstack_start_version_unresolved"), range);
  }
});

test("pure TypeScript semantic profiles allow candidate and external calls", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-semantic-complete-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "semantic-complete", version: "1.0.0", type: "module" })),
    writeFile(path.join(root, "index.ts"), [
      "const exact = (): void => {};",
      "const first = (): void => {};",
      "const second = (): void => {};",
      "exact();",
      "const selected = Math.random() > 0.5 ? first : second;",
      "selected();",
      "",
    ].join("\n")),
  ]);

  const result = await run("semantic-complete", root);
  const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
  const completed = result.events.at(-1)?.coverage;
  const semanticCalls = result.events
    .filter((event) => event.site?.kind === "call" && event.site?.evidence[0]?.kind === "semantic")
    .map((event) => event.site);

  assert.deepEqual(profile?.features, []);
  assert.equal(profile?.properties.project_code_executed, "false");
  assert.equal(completed.project_code_executed, false);
  assert.equal(completed.unresolved, 0);
  assert.equal(completed.unsupported_syntax, 0);
  assert.deepEqual(completed.completeness, ["syntax-complete", "semantic-complete"]);
  assert.equal(profile?.properties.web_framework_completeness_status, "not-detected");
  assert.equal(profile?.properties.web_framework_completeness_issue_count, "0");
  assert.equal(profile?.properties.web_framework_completeness_ledger, "[]");
  assert.ok(!completed.reasons.includes("framework_semantic_incomplete"));
  assert.ok(!completed.reasons.includes("typescript_semantic_diagnostics_present"));
  assert.ok(!completed.reasons.includes("typescript_emitted_semantic_diagnostics_present"));
  assert.ok(semanticCalls.some((site) => site.resolution_status === "candidates"));
  assert.ok(semanticCalls.some((site) => site.resolution_status === "external"));
});

test("valid nested TSX stays syntax-complete and safe while retaining later dependencies", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-issue-454-tsx-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const source = [
    "declare global {",
    "  namespace JSX {",
    "    interface IntrinsicElements { [element: string]: any }",
    "  }",
    "}",
    "const require = (specifier: string): unknown => specifier;",
    "",
    "type Item = { id: number; name: string }",
    "",
    "export const Repro = ({",
    "  items,",
    "  show,",
    "}: {",
    "  items: Item[]",
    "  show: boolean",
    "}) => {",
    "  if (show) {",
    "    return (",
    "      <div>",
    "        {items.map((item) => (",
    "          <span key={item.id}>{item.name}</span>",
    "        ))}",
    "        {({ nested: { enabled: true } }).nested.enabled && (",
    "          <small>{items[0]?.name}</small>",
    "        )}",
    "      </div>",
    "    )",
    "  }",
    "  return <div>empty</div>",
    "}",
    "",
    'import afterStatic from "./after-static"',
    'const afterDynamic = import("./after-dynamic")',
    'export { afterExport } from "./after-export"',
    'const afterRequire = require("./after-require")',
    "void afterStatic; void afterDynamic; void afterRequire;",
    "",
  ].join("\n");
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "issue-454-tsx", version: "1.0.0", private: true })),
    writeFile(path.join(root, "repro.tsx"), source),
    writeFile(path.join(root, "after-static.ts"), "export default 1;\n"),
    writeFile(path.join(root, "after-dynamic.ts"), "export default 2;\n"),
    writeFile(path.join(root, "after-export.ts"), "export const afterExport = 3;\n"),
    writeFile(path.join(root, "after-require.ts"), "export const required = 4;\n"),
  ]);

  const result = await run("issue-454-tsx", root);
  const completed = result.events.at(-1)?.coverage;
  const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
  const reproSites = result.events
    .filter((event) => event.site?.evidence?.[0]?.path === "repro.tsx")
    .map((event) => event.site)
    .filter((site) => ["import", "dynamic_import", "reexport", "require"].includes(site.kind));
  const expectedSites = [
    ["import", "./after-static"],
    ["dynamic_import", "./after-dynamic"],
    ["reexport", "./after-export"],
    ["require", "./after-require"],
  ];

  assert.equal(result.events.at(-1)?.event, "scan_completed");
  assert.equal(completed?.unsupported_syntax, 0);
  assert.equal(completed?.project_code_executed, false);
  assert.equal(profile?.properties.project_code_executed, "false");
  assert.ok(completed?.completeness.includes("syntax-complete"));
  assert.deepEqual(
    reproSites.map((site) => [site.kind, site.specifier]).sort(),
    expectedSites.sort(),
  );
  assert.ok(reproSites.every((site) => site.resolution_status === "resolved"));
  const semanticStaticImport = result.events.find((event) => (
    event.site?.kind === "web_import"
    && event.site?.specifier === "./after-static"
    && event.site?.evidence?.[0]?.kind === "semantic"
    && event.site?.evidence?.[0]?.path === "repro.tsx"
  ))?.site;
  assert.ok(semanticStaticImport);
  assert.equal(semanticStaticImport.evidence[0]?.properties.occurrence_kind, "default_import");
  assert.ok(!result.events.some((event) => (
    event.diagnostic?.code === "web.unsupported_syntax" && event.diagnostic?.path === "repro.tsx"
  )));
  const ledger = result.events.find((event) => event.event === "file_completed" && event.path === "repro.tsx");
  assert.equal(ledger?.skipped, false);
  assert.equal(ledger?.skipped_sites, 0);
  assert.equal(ledger?.discovered_sites, ledger?.emitted_sites);

  const malformedSource = source.replace("        ))}\n", "        ))\n");
  await writeFile(path.join(root, "repro.tsx"), malformedSource);
  const malformed = await run("issue-454-tsx-malformed", root);
  const malformedCoverage = malformed.events.at(-1)?.coverage;
  assert.equal(malformed.events.at(-1)?.event, "scan_completed");
  assert.ok(malformed.events.some((event) => (
    event.diagnostic?.code === "web.unsupported_syntax"
    && event.diagnostic?.path === "repro.tsx"
    && /CloseBraceToken expected/u.test(event.diagnostic?.message ?? "")
  )));
  assert.ok(malformedCoverage?.unsupported_syntax > 0);
  assert.ok(!malformedCoverage?.completeness.includes("syntax-complete"));
  assert.ok(malformedCoverage?.reasons.includes("unsupported_syntax"));
  assert.equal(malformedCoverage?.project_code_executed, false);
  assert.equal(
    malformed.events.find((event) => event.event === "profile_declared")?.profile?.properties?.project_code_executed,
    "false",
  );
});

test("Next JSX import correlation preserves CRLF offsets", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-next-crlf-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const app = path.join(root, "app");
  await mkdir(app, { recursive: true });
  const pageSource = [
    'import { Widget as FirstWidget } from "./Widget";',
    'import { Widget as SecondWidget } from "./Widget";',
    "export default function Page(): unknown {",
    "  return <SecondWidget />;",
    "}",
    "",
  ].join("\r\n");
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "next-crlf",
      version: "1.0.0",
      type: "module",
      dependencies: { next: "16.2.10" },
    })),
    writeFile(path.join(app, "page.tsx"), pageSource),
    writeFile(path.join(app, "Widget.tsx"), "export function Widget(): unknown { return null; }\r\n"),
  ]);

  const result = await run("next-crlf", root);
  const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
  const nodes = result.events.filter((event) => event.event === "node_upsert").map((event) => event.node);
  const edges = result.events.filter((event) => event.event === "edge_upsert").map((event) => event.edge);
  const page = nodes.find((node) => node.kind === "component" && node.display_name === "Page");
  const widget = nodes.find((node) => node.kind === "component" && node.display_name === "Widget");
  const render = edges.find((edge) => (
    edge.kind === "renders"
    && edge.source === page?.id
    && edge.target === widget?.id
    && edge.evidence[0]?.properties.occurrence_kind === "next_import_render"
  ));
  const rawSiteKey = render?.evidence[0]?.properties.typescript_site_key;

  assert.equal(profile?.properties.web_framework_semantic_status, "emitted");
  assert.equal(typeof rawSiteKey, "string");
  const rawSiteIdentity = JSON.parse(rawSiteKey.slice("site:".length)) as unknown[];
  assert.equal(rawSiteIdentity[2], "app/page.tsx");
  assert.equal(rawSiteIdentity[3], pageSource.indexOf("SecondWidget"));
});

test("a Next render stays a candidate when only some projects have the alias of its import", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-next-projects-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const app = path.join(root, "app");
  await mkdir(app);
  const server = { include: ["app"], compilerOptions: { jsx: "preserve" } };
  const contents = {
    "package.json": { name: "next-projects", version: "1.0.0", type: "module", dependencies: { next: "16.2.10" } },
    "tsconfig.json": { files: [], references: [{ path: "./tsconfig.client.json" }, { path: "./tsconfig.server.json" }] },
    "tsconfig.client.json": { ...server, compilerOptions: { ...server.compilerOptions, paths: { "@/*": ["./app/*"] } } },
    "tsconfig.server.json": server,
  };
  await Promise.all([
    ...Object.entries(contents).map(([name, content]) => writeFile(path.join(root, name), JSON.stringify(content))),
    writeFile(path.join(app, "page.tsx"), 'import { Widget } from "@/Widget";\nimport { Known } from "./Known";\nexport default function Page(): unknown { return <><Widget /><Known /></>; }\n'),
    writeFile(path.join(app, "Widget.tsx"), '"use client";\nexport function Widget(): unknown { return null; }\n'),
    writeFile(path.join(app, "Known.tsx"), "export function Known(): unknown { return null; }\n"),
  ]);
  const { events } = await run("next-projects", root);
  const renders = events
    .filter(({ site }) => site?.kind === "renders" && ["@/Widget", "./Known"].includes(site.specifier))
    .map(({ site }) => [site.specifier, site.resolution_status, site.reason])
    .sort();
  const boundaries = events.filter(({ site }) => site?.kind === "client_boundary").map(({ site }) => site.specifier);
  assert.deepEqual(boundaries, ["@/Widget"]);
  assert.deepEqual(renders, [["./Known", "resolved", null], ["@/Widget", "candidates", "path_alias_differs_between_projects"]]);
});

test("an Astro component chosen in frontmatter keeps the targets of uncertain imports", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-astro-projects-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const pages = path.join(root, "src", "pages");
  await mkdir(pages, { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "astro-projects", version: "1.0.0", type: "module", dependencies: { astro: "5.0.0" } })),
    // The package that it extends may replace the aliases of the first config.
    writeFile(path.join(root, "tsconfig.json"), JSON.stringify({ extends: ["./tsconfig.paths.json", "astro/tsconfigs/strict"] })),
    writeFile(path.join(root, "tsconfig.paths.json"), JSON.stringify({ compilerOptions: { paths: { "@/*": ["./src/*"] } } })),
    writeFile(path.join(root, "src", "A.astro"), "<p>a</p>\n"),
    writeFile(path.join(root, "src", "B.astro"), "<p>b</p>\n"),
    writeFile(path.join(pages, "index.astro"), '---\nimport A from "@/A.astro";\nimport B from "@/B.astro";\nconst Chosen = Astro.url.search ? A : B;\n---\n<Chosen />\n<A server:defer />\n<Chosen server:defer />\n'),
  ]);
  const { events } = await run("astro-projects", root);
  const renders = events
    .filter(({ site }) => site?.kind === "renders" && site.specifier === "Chosen")
    .map(({ site }) => [site.resolution_status, site.reason, site.target_ids.length]);
  assert.deepEqual(renders, Array(2).fill(["candidates", "path_alias_config_unresolved", 2]));
  const boundaries = events.filter(({ site }) => site?.kind === "server_boundary").map(({ site }) => [site.specifier, site.target_ids.length]);
  assert.deepEqual(boundaries, [["A", 1]]);
  const omitted = events.filter(({ diagnostic }) => diagnostic?.code === "web.astro_hydration_candidates_unresolved").map(({ diagnostic }) => diagnostic.message);
  assert.deepEqual(omitted.map((message) => message.includes("server:defer for component Chosen")), [true]);
});

test("stable IDs and events are independent of checkout directory", async (context) => {
  const temp = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-checkouts-"));
  context.after(async () => rm(temp, { recursive: true, force: true }));
  const firstRoot = path.join(temp, "first");
  const secondRoot = path.join(temp, "second");
  await cp(fixture, firstRoot, { recursive: true });
  await cp(fixture, secondRoot, { recursive: true });
  const first = await run("checkout-one", firstRoot);
  const second = await run("checkout-two", secondRoot);
  const normalize = (events: Array<Record<string, any>>) => events.map(({ scan_id: _scanId, ...event }) => {
    if (event.event === "scan_started") {
      const { root: _root, ...portable } = event;
      return portable;
    }
    return event;
  });
  assert.deepEqual(normalize(first.events), normalize(second.events));
});

test("fallback repository identity never depends on the checkout directory name", async (context) => {
  const temp = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-fallback-identity-"));
  context.after(async () => rm(temp, { recursive: true, force: true }));
  const cases: Array<{ name: string; files: Record<string, string> }> = [
    {
      name: "unnamed-root",
      files: {
        "package.json": JSON.stringify({ private: true, type: "module" }),
        "index.ts": "export const value = true;\n",
      },
    },
    {
      name: "malformed-root",
      files: {
        "package.json": "{ this is not valid JSON\n",
        "src/dep.ts": "export const dep = true;\n",
        "src/index.ts": 'import "./dep.js";\n',
      },
    },
    {
      name: "nested-only",
      files: {
        "packages/child/package.json": JSON.stringify({ name: "nested-child", version: "1.0.0" }),
        "packages/child/index.ts": "export const child = true;\n",
      },
    },
  ];
  const normalize = (events: Array<Record<string, any>>) => events.map(({ scan_id: _scanId, ...event }) => {
    if (event.event === "scan_started") {
      const { root: _root, ...portable } = event;
      return portable;
    }
    return event;
  });

  for (const fixtureCase of cases) {
    const firstRoot = path.join(temp, `first-checkout-${fixtureCase.name}`);
    const secondRoot = path.join(temp, `different-name-${fixtureCase.name}`);
    for (const root of [firstRoot, secondRoot]) {
      for (const [relative, source] of Object.entries(fixtureCase.files)) {
        const file = path.join(root, relative);
        await mkdir(path.dirname(file), { recursive: true });
        await writeFile(file, source);
      }
    }
    const first = await run(`fallback-first-${fixtureCase.name}`, firstRoot);
    const second = await run(`fallback-second-${fixtureCase.name}`, secondRoot);
    assert.deepEqual(normalize(first.events), normalize(second.events), fixtureCase.name);
  }
});

test("web environments are canonicalized into profile identity and every condition", async () => {
  const selection = { web_environments: ["worker", "browser", " SERVER ", "browser"] };
  const reordered = { web_environments: ["server", "browser", "worker"] };
  const first = await run("profile-one", fixture, selection);
  const second = await run("profile-two", fixture, reordered);
  const firstProfile = first.events.find((event) => event.event === "profile_declared")?.profile;
  const secondProfile = second.events.find((event) => event.event === "profile_declared")?.profile;
  assert.deepEqual(firstProfile.environment.environments, ["browser", "server", "worker"]);
  assert.equal(firstProfile.id, secondProfile.id);
  for (const event of first.events.filter((candidate) => candidate.site || candidate.edge)) {
    const record = event.site ?? event.edge;
    const serialized = JSON.stringify(record.condition);
    if (record.evidence[0]?.properties?.contract_version === "framework-semantic-graph-v1") {
      assert.match(serialized, /"key":"environment","value":"(?:browser|server|worker)"/u);
    } else {
      assert.match(serialized, /"values":\["browser","server","worker"\]/u);
    }
  }
});

test("npm, pnpm, Yarn, Bun, and Yarn PnP locks are read without running package code", async () => {
  const cases = [
    { manager: "npm", root: fixture },
    { manager: "pnpm", root: `${managerFixtures}/pnpm` },
    { manager: "yarn", root: `${managerFixtures}/yarn` },
    { manager: "yarn", root: `${managerFixtures}/yarn-modern` },
    { manager: "bun", root: `${managerFixtures}/bun` },
    { manager: "yarn", root: `${managerFixtures}/pnp`, pnp: true },
  ];
  const pnpMarker = new URL("./fixtures/managers/pnp/PNP_EXECUTED", import.meta.url);
  await rm(pnpMarker, { force: true });
  for (const [index, fixtureCase] of cases.entries()) {
    const result = await run(`manager-${index}`, fixtureCase.root);
    const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
    const nodes = result.events.filter((event) => event.node).map((event) => event.node);
    const lodash = nodes.find((node) => node.kind === "external_system" && node.display_name === "lodash");
    assert.equal(profile.properties.package_manager, fixtureCase.manager);
    assert.equal(lodash?.properties.version, "4.17.21");
    if (fixtureCase.pnp) assert.equal(lodash?.properties.locator, "yarn:lodash@4.17.21");
    assert.ok(!result.events.some((event) => event.diagnostic?.code === "web.lockfile_invalid"), fixtureCase.root);
  }
  await assert.rejects(import("node:fs/promises").then(({ stat }) => stat(pnpMarker)));
});

test("Yarn classic and Berry lock scalars preserve quoted and unquoted versions", async () => {
  const classic = await run("yarn-classic-lock", `${managerFixtures}/yarn`);
  const modern = await run("yarn-modern-lock", `${managerFixtures}/yarn-modern`);
  const versions = (result: Awaited<ReturnType<typeof run>>) => new Map(result.events
    .filter((event) => event.node?.kind === "external_system")
    .map((event) => [event.node.display_name, event.node.properties.version]));
  assert.equal(versions(classic).get("lodash"), "4.17.21");
  assert.equal(versions(modern).get("lodash"), "4.17.21");
  assert.equal(versions(modern).get("modern-quoted"), "1.2.3");
});

test("pnpm aliases of one package share its node, and the sites keep each alias", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-pnpm-alias-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const imported = (name: string, specifier: string, version: string) => `      ${name}:\n        specifier: '${specifier}'\n        version: '${version}'\n`;
  const sources: Record<string, string> = {
    "package.json": JSON.stringify({
      name: "app",
      version: "1.0.0",
      packageManager: "pnpm@10.33.0",
      dependencies: { core: "catalog:", "core-next": "npm:other-core@8.4.0", "other-core": "^7.0.0", "core-unlocked": "npm:other-core@8.4.0" },
    }),
    "pnpm-lock.yaml": `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
${imported("core", "catalog:", "other-core@8.4.0")}${imported("core-next", "npm:other-core@8.4.0", "other-core@8.4.0")}${imported("other-core", "^7.0.0", "7.2.0")}
packages:

  other-core@7.2.0:
    resolution: {integrity: sha512-a}

  other-core@8.4.0:
    resolution: {integrity: sha512-b}
`,
    "src/index.ts": 'import { a } from "core";\nimport { b } from "core-next/plugin";\nimport { c } from "other-core";\nexport const all = [a, b, c];\n',
    "node_modules/core/package.json": JSON.stringify({ name: "other-core", version: "8.4.0", exports: "./index.js" }),
    "node_modules/core/index.js": "export const a = 1;\n",
  };
  for (const [relative, source] of Object.entries(sources)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }

  const { events } = await run("pnpm-aliases", root);
  const nodes = new Map(events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const targetsOf = (kind: string) => Object.fromEntries(events
    .filter((event) => event.site?.kind === kind)
    .map(({ site }) => [site.specifier, site.target_ids.map((id: string) => [nodes.get(id)?.locator, nodes.get(id)?.properties.name])]));
  const next = [["package://pnpm:other-core@8.4.0", "other-core"]];
  const stable = [["package://pnpm:other-core@7.2.0", "other-core"]];
  const { "core-unlocked": unlocked, ...declared } = targetsOf("package_dependency");
  assert.deepEqual(declared, { core: next, "core-next": next, "other-core": stable });
  // Without an importer entry, only the manifest says what the alias is.
  assert.deepEqual(unlocked, [["package://pnpm:core-unlocked@npm:other-core@8.4.0", "core-unlocked"]]);
  assert.deepEqual(targetsOf("import"), { core: next, "core-next/plugin": next, "other-core": stable });
});

test("files that a URL or a resolve call names get an edge that is told from an import", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-module-references-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const target = "export const value = 1;\n";
  const sources: Record<string, string> = {
    "package.json": JSON.stringify({
      name: "app",
      version: "1.0.0",
      type: "module",
      imports: { "#entry": { import: "./src/entry.mts", require: "./src/entry.cts" } },
    }),
    "src/entry.mts": target,
    "src/entry.cts": target,
    "src/worker.ts": target,
    "src/resolved.ts": target,
    "src/required.ts": target,
    "src/tools/index.ts": target,
    "src/data.json": "{}\n",
    "src/client.ts": target,
    "src/logo.svg": "<svg />\n",
    "src/page.astro": `<p>it's <img src={new URL("./logo.svg", import.meta.url).href} /></p>
<script>new Worker(new URL("./client.ts", import.meta.url));</script>
`,
    "src/main.ts": `import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const name = process.argv[2];
export const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
export const data = new URL("./data.json", import.meta.url);
export const tools = new URL("./tools", import.meta.url);
export const missing = new URL("./missing.wasm", import.meta.url);
export const computed = new URL(name, import.meta.url);
export const resolved = import.meta.resolve("./resolved");
export const required = require.resolve("./required");
export const entries = [import.meta.resolve("#entry"), require.resolve("#entry")];
export const itself = [new URL("./main.js", import.meta.url), import.meta.resolve("./main.ts"), require.resolve("./main")];
`,
  };
  for (const [relative, source] of Object.entries(sources)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }

  const { events } = await run("module-references", root);
  const locators = new Map(events.filter((event) => event.node).map((event) => [event.node.id, event.node.locator]));
  const sites = new Map(events.filter((event) => event.site).map((event) => [event.site.id, event.site]));
  const references = events
    .map((event) => ({ edge: event.edge, site: sites.get(event.edge?.site_id) }))
    .filter(({ site }) => ["module_url", "import_meta_resolve", "require_resolve"].includes(site?.kind))
    .map(({ edge, site }) => [edge.kind, site.kind, site.specifier, locators.get(edge.target), site.reason, edge.environment]);
  const unknown = "unknown://web/unresolved-dependency";
  assert.deepEqual(references.sort((left, right) => left.join().localeCompare(right.join())), [
    ["lazy_imports", "import_meta_resolve", "./resolved", "file://src/resolved.ts", null, "browser,server"],
    ["lazy_imports", "import_meta_resolve", "#entry", "file://src/entry.mts", "package_import_conditions=import", "browser,server"],
    ["lazy_imports", "module_url", "./client.ts", "file://src/client.ts", null, "browser"],
    ["lazy_imports", "module_url", "./data.json", "file://src/data.json", null, "browser,server"],
    ["lazy_imports", "module_url", "./logo.svg", "file://src/logo.svg", null, "server"],
    ["lazy_imports", "module_url", "./missing.wasm", unknown, "relative_target_not_found", "browser,server"],
    ["lazy_imports", "module_url", "./worker.ts", "file://src/worker.ts", null, "browser,server"],
    ["lazy_imports", "module_url", "name", unknown, "computed_specifier", "browser,server"],
    ["lazy_imports", "require_resolve", "./required", "file://src/required.ts", null, "browser,server"],
    ["lazy_imports", "require_resolve", "#entry", "file://src/entry.cts", "package_import_conditions=require", "browser,server"],
  ]);
});

test("workspace package selection respects explicit local references and incompatible external locks", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-workspace-selection-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  const managers = ["npm", "pnpm", "yarn"] as const;
  for (const manager of managers) {
    const root = path.join(parent, manager);
    await Promise.all([
      mkdir(path.join(root, "packages", "app", "src"), { recursive: true }),
      mkdir(path.join(root, "packages", "shared", "src"), { recursive: true }),
    ]);
    const packageManager = manager === "npm" ? "npm@11.0.0" : manager === "pnpm" ? "pnpm@10.33.0" : "yarn@4.0.0";
    const lock: readonly [string, string] = manager === "npm"
      ? ["package-lock.json", JSON.stringify({
        name: `${manager}-workspace-selection`,
        lockfileVersion: 3,
        packages: {
          "": { name: `${manager}-workspace-selection` },
          "node_modules/shared": { version: "2.0.0" },
        },
      })]
      : manager === "pnpm"
        ? ["pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  shared@2.0.0:\n    resolution: {integrity: sha512-fixture}\n"]
        : ["yarn.lock", 'shared@2.0.0:\n  version "2.0.0"\n  resolved "https://registry.example/shared-2.0.0.tgz"\n'];
    await Promise.all([
      writeFile(path.join(root, "package.json"), JSON.stringify({
        name: `${manager}-workspace-selection`,
        private: true,
        packageManager,
        workspaces: ["packages/*"],
      })),
      writeFile(path.join(root, "packages", "app", "package.json"), JSON.stringify({
        name: "app",
        version: "1.0.0",
        dependencies: { shared: "2.0.0" },
      })),
      writeFile(path.join(root, "packages", "app", "src", "index.ts"), 'import "shared";\n'),
      writeFile(path.join(root, "packages", "shared", "package.json"), JSON.stringify({
        name: "shared",
        version: "1.0.0",
        exports: "./src/index.ts",
      })),
      writeFile(path.join(root, "packages", "shared", "src", "index.ts"), "export const local = true;\n"),
      writeFile(path.join(root, lock[0]), lock[1]),
    ]);

    const incompatible = await run(`${manager}-incompatible-workspace`, root);
    const incompatibleNodes = new Map(incompatible.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
    const incompatiblePackageSite = incompatible.events.find((event) => (
      event.site?.kind === "package_dependency" && event.site?.specifier === "shared"
    ))?.site;
    const incompatibleImportSite = incompatible.events.find((event) => (
      event.site?.kind === "side_effect_import" && event.site?.specifier === "shared"
    ))?.site;
    assert.equal(incompatiblePackageSite?.resolution_status, "external", manager);
    assert.equal(incompatibleImportSite?.resolution_status, "external", manager);
    for (const site of [incompatiblePackageSite, incompatibleImportSite]) {
      const target = incompatibleNodes.get(site?.target_ids[0]);
      assert.equal(target?.kind, "external_system", manager);
      assert.equal(target?.properties.version, "2.0.0", manager);
    }

    await writeFile(path.join(root, "packages", "app", "package.json"), JSON.stringify({
      name: "app",
      version: "1.0.0",
      dependencies: { shared: "1.0.0" },
    }));
    const ordinary = await run(`${manager}-ordinary-workspace-range`, root);
    const ordinaryNodes = new Map(ordinary.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
    for (const site of ordinary.events
      .filter((event) => event.site?.specifier === "shared" && ["package_dependency", "side_effect_import"].includes(event.site.kind))
      .map((event) => event.site)) {
      assert.equal(site.resolution_status, "candidates", `${manager}:${site.kind}`);
      assert.match(site.reason ?? "", /workspace_and_external_package_candidates/u, `${manager}:${site.kind}`);
      assert.deepEqual(
        [...new Set(site.target_ids.map((id: string) => ordinaryNodes.get(id)?.kind))].sort(),
        ["external_system", site.kind === "package_dependency" ? "package_instance" : "file"].sort(),
        `${manager}:${site.kind}`,
      );
    }

    await writeFile(path.join(root, "packages", "app", "package.json"), JSON.stringify({
      name: "app",
      version: "1.0.0",
    }));
    const undeclared = await run(`${manager}-undeclared-workspace-import`, root);
    const undeclaredNodes = new Map(undeclared.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
    const undeclaredImport = undeclared.events.find((event) => (
      event.site?.kind === "side_effect_import" && event.site?.specifier === "shared"
    ))?.site;
    assert.equal(undeclaredImport?.resolution_status, "candidates", manager);
    assert.notEqual(undeclaredImport?.precision, "exact", manager);
    assert.deepEqual(
      [...new Set(undeclaredImport?.target_ids.map((id: string) => undeclaredNodes.get(id)?.kind))].sort(),
      ["external_system", "file"],
      manager,
    );

    await writeFile(path.join(root, "packages", "app", "package.json"), JSON.stringify({
      name: "app",
      version: "1.0.0",
      dependencies: { shared: "workspace:*" },
    }));
    const explicit = await run(`${manager}-explicit-workspace`, root);
    const explicitNodes = new Map(explicit.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
    const explicitPackageSite = explicit.events.find((event) => (
      event.site?.kind === "package_dependency" && event.site?.specifier === "shared"
    ))?.site;
    const explicitImportSite = explicit.events.find((event) => (
      event.site?.kind === "side_effect_import" && event.site?.specifier === "shared"
    ))?.site;
    assert.equal(explicitPackageSite?.resolution_status, "resolved", manager);
    assert.equal(explicitImportSite?.resolution_status, "resolved", manager);
    assert.equal(explicitNodes.get(explicitPackageSite?.target_ids[0])?.kind, "package_instance", manager);
    assert.equal(explicitNodes.get(explicitPackageSite?.target_ids[0])?.properties.version, "1.0.0", manager);
    assert.equal(explicitNodes.get(explicitImportSite?.target_ids[0])?.display_name, "packages/shared/src/index.ts", manager);
  }
});

test("external owner resolution overrides neutral workspace compiler definitions", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-external-over-workspace-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "app", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "shared", "src"), { recursive: true }),
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "external-over-workspace",
      private: true,
      packageManager: "npm@11.0.0",
      workspaces: ["packages/*"],
    })),
    writeFile(path.join(root, "package-lock.json"), JSON.stringify({
      name: "external-over-workspace",
      lockfileVersion: 3,
      packages: {
        "": { name: "external-over-workspace" },
        "node_modules/shared": { version: "2.0.0" },
      },
    })),
    writeFile(path.join(root, "packages", "app", "package.json"), JSON.stringify({
      name: "external-over-workspace-app",
      version: "1.0.0",
      dependencies: { shared: "2.0.0" },
    })),
    writeFile(path.join(root, "packages", "app", "src", "index.ts"), [
      'import type { ExternalType } from "shared";',
      "export interface UsesExternal { readonly value: ExternalType }",
      "",
    ].join("\n")),
    writeFile(path.join(root, "packages", "shared", "package.json"), JSON.stringify({
      name: "shared",
      version: "1.0.0",
      exports: "./src/index.ts",
    })),
    writeFile(
      path.join(root, "packages", "shared", "src", "index.ts"),
      "export interface ExternalType { readonly source: 'local-workspace' }\n",
    ),
  ]);

  const result = await run("external-over-workspace", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const sites = result.events
    .filter((event) => event.site?.evidence[0]?.kind === "semantic")
    .map((event) => event.site);
  const namedImport = sites.find((site) => (
    site.kind === "web_import"
    && site.specifier === "shared"
    && site.evidence[0]?.properties.imported_name === "ExternalType"
  ));
  const typeUse = sites.find((site) => (
    site.kind === "type_use"
    && site.specifier === "ExternalType"
    && site.evidence[0]?.properties.module_specifier === "shared"
  ));
  for (const site of [namedImport, typeUse]) {
    assert.equal(site?.resolution_status, "external");
    assert.ok(site?.precision === "exact" || site?.precision === "heuristic");
    if (site?.precision === "exact") assert.equal(site.reason, null);
    else assert.ok(site?.reason);
    assert.equal(site?.target_ids.length, 1);
    const target = nodes.get(site?.target_ids[0]);
    assert.equal(target?.kind, "external_system");
    assert.match(JSON.stringify(target), /2\.0\.0/u);
    assert.notEqual(target?.properties.source_path, "packages/shared/src/index.ts");
  }
});

test("semantic import evidence records the local binding name", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-import-local-name-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "import-local-name", private: true })),
    writeFile(path.join(root, "lib.ts"), "export const a = 1;\nexport default function d() {}\n"),
    writeFile(path.join(root, "index.ts"), [
      'import d, { a as b, a } from "./lib";',
      'import * as ns from "./lib";',
      'import "./lib";',
      'import eq = require("./lib");',
      "export const used = [d, b, a, ns, eq];",
      "",
    ].join("\n")),
  ]);

  const result = await run("import-local-name", root);
  const properties = result.events
    .filter((event) => event.site?.kind === "web_import" && event.site.evidence[0]?.kind === "semantic")
    .map((event) => event.site.evidence[0].properties)
    .map(({ occurrence_kind, imported_name, local_name }) => ({ occurrence_kind, imported_name, local_name }));
  for (const expected of [
    { occurrence_kind: "default_import", imported_name: "default", local_name: "d" },
    { occurrence_kind: "named_import", imported_name: "a", local_name: "b" },
    { occurrence_kind: "named_import", imported_name: "a", local_name: "a" },
    { occurrence_kind: "namespace_import", imported_name: "*", local_name: "ns" },
    { occurrence_kind: "import_equals", imported_name: "=", local_name: "eq" },
    { occurrence_kind: "side_effect_import", imported_name: undefined, local_name: undefined },
  ]) {
    assert.ok(
      properties.some((actual) => JSON.stringify(actual) === JSON.stringify(expected)),
      `${JSON.stringify(expected)} not in ${JSON.stringify(properties)}`,
    );
  }
});

test("an oversized import alias keeps the semantic import without a local name", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-long-local-name-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const alias = "x".repeat(513);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "long-local-name", private: true })),
    writeFile(path.join(root, "lib.ts"), "export const a = 1;\n"),
    writeFile(path.join(root, "index.ts"), `import { a as ${alias} } from "./lib";\nexport const used = ${alias};\n`),
  ]);

  const result = await run("long-local-name", root);
  assert.equal(result.events.at(-1)?.event, "scan_completed");
  assert.ok(!result.events.some((event) => (
    event.diagnostic?.code === "web.typescript_semantic_dependency_contract_violation"
  )), JSON.stringify(result.events.filter((event) => event.diagnostic)));
  const named = result.events.find((event) => (
    event.site?.kind === "web_import"
    && event.site.evidence[0]?.kind === "semantic"
    && event.site.evidence[0].properties.occurrence_kind === "named_import"
  ))?.site;
  assert.equal(named?.evidence[0].properties.imported_name, "a");
  assert.ok(!("local_name" in named.evidence[0].properties));
});

test("missing explicit workspace, file, link, portal, and relative targets remain unresolved", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-missing-explicit-local-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const dependencies = {
    "missing-workspace": "workspace:*",
    "missing-file": "file:./packages/missing-file",
    "missing-link": "link:./packages/missing-link",
    "missing-portal": "portal:./packages/missing-portal",
    "missing-relative": "./packages/missing-relative",
  };
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "missing-explicit-local", dependencies })),
    writeFile(path.join(root, "index.ts"), Object.keys(dependencies).map((name) => `import ${JSON.stringify(name)};`).join("\n")),
  ]);

  const result = await run("missing-explicit-local", root);
  for (const name of Object.keys(dependencies)) {
    const sites = result.events
      .filter((event) => event.site?.specifier === name)
      .map((event) => event.site);
    assert.deepEqual(sites.map((site) => site.kind).sort(), ["package_dependency", "side_effect_import", "web_import"]);
    assert.ok(sites.every((site) => site.resolution_status === "unresolved"), name);
    assert.ok(sites.every((site) => site.reason === "explicit_local_package_target_not_found"), name);
    assert.ok(sites.every((site) => site.target_ids.length === 1), name);
  }
});

test("a relative directory without file: names the package of the repository", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-relative-local-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const app = path.join(root, "packages", "app");
  const dependencies = {
    ext: "../../ext",
    sibling: "./sibling",
    parent: "..",
    archive: "../../ext.tgz",
    home: "~/ext",
    absolute: "/ext",
    shorthand: "user/repo",
  };
  await Promise.all([app, path.join(app, "sibling"), path.join(root, "ext")].map((directory) => mkdir(directory, { recursive: true })));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"] })),
    writeFile(path.join(app, "package.json"), JSON.stringify({ name: "app", dependencies })),
    writeFile(path.join(app, "sibling", "package.json"), JSON.stringify({ name: "sibling", version: "1.0.0" })),
    writeFile(path.join(root, "ext", "package.json"), JSON.stringify({ name: "ext", version: "1.0.0" })),
    writeFile(path.join(root, "packages", "package.json"), JSON.stringify({ name: "packages", version: "1.0.0" })),
  ]);
  const result = await run("relative-local", root);
  const locators = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node.locator]));
  const targets = Object.fromEntries(result.events
    .filter((event) => event.site?.kind === "package_dependency")
    .map(({ site }) => [site.specifier, [site.resolution_status, ...site.target_ids.map((id: string) => locators.get(id))]]));
  assert.deepEqual(targets, {
    ext: ["resolved", "package://npm:workspace:ext@1.0.0#ext"],
    sibling: ["resolved", "package://npm:workspace:sibling@1.0.0#packages/app/sibling"],
    parent: ["resolved", "package://npm:workspace:packages@1.0.0#packages"],
    archive: ["external", "package://npm:archive@../../ext.tgz"],
    home: ["external", "package://npm:home@~/ext"],
    absolute: ["external", "package://npm:absolute@/ext"],
    shorthand: ["external", "package://npm:shorthand@user/repo"],
  });
});

test("workspace: names a package through an alias or a relative path", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-workspace-alias-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const dependencies = {
    lib: "workspace:*",
    libalias: "workspace:lib@*",
    libpath: "workspace:../lib",
    utilalias: "workspace:@x/util@^1.0.0",
    "@x/util": "workspace:packages/@x/util",
    root: "workspace:./",
    versioned: "workspace:lib@v2/versioned",
    tool: "workspace:./packages/tool",
    absent: "workspace:gone@*",
    outside: "workspace:../../../outside",
    unnamed: "workspace:nameless@*",
    unnamedpath: "workspace:../nameless",
    escaped: "workspace:../lib%20v2",
    slashes: "workspace:.//own",
  };
  const app = path.join(root, "packages", "app");
  const lib = path.join(root, "packages", "lib");
  const util = path.join(root, "packages", "@x", "util");
  const tool = path.join(root, "packages", "tool");
  const versioned = path.join(root, "lib@v2", "versioned");
  const others = { nameless: {}, "lib%20v2": { name: "escaped-v2" }, "lib v2": { name: "spaced-v2" }, "app/own": { name: "own" } };
  await Promise.all(Object.entries(others).map(async ([directory, manifest]) => {
    await mkdir(path.join(root, "packages", directory), { recursive: true });
    await writeFile(path.join(root, "packages", directory, "package.json"), JSON.stringify({ version: "1.0.0", private: true, ...manifest }));
  }));
  await Promise.all([app, lib, util, tool, versioned].map((directory) => mkdir(directory, { recursive: true })));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "root", version: "1.0.0", packageManager: "pnpm@12.29.0" })),
    writeFile(path.join(root, "pnpm-workspace.yaml"), "packages:\n  - packages/**\n  - lib@v2/*\n"),
    writeFile(path.join(app, "package.json"), JSON.stringify({ name: "app", dependencies })),
    writeFile(path.join(app, "index.ts"), Object.keys(dependencies).map((name) => `import "${name}";\n`).join("")),
    writeFile(path.join(lib, "package.json"), JSON.stringify({ name: "lib", version: "1.0.0", main: "index.ts" })),
    writeFile(path.join(lib, "index.ts"), "export {};\n"),
    writeFile(path.join(util, "package.json"), JSON.stringify({ name: "@x/util", version: "1.0.0", main: "index.ts" })),
    writeFile(path.join(util, "index.ts"), "export {};\n"),
    writeFile(path.join(versioned, "package.json"), JSON.stringify({ name: "versioned", version: "1.0.0" })),
    writeFile(path.join(tool, "package.json"), JSON.stringify({ name: "tool", version: "1.0.0" })),
  ]);
  const result = await run("workspace-alias", root);
  const locators = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node.locator]));
  const targetsOf = (kind: string) => Object.fromEntries(result.events
    .filter((event) => event.site?.kind === kind)
    .map(({ site }) => [site.specifier, site.resolution_status === "resolved" ? site.target_ids.map((id: string) => locators.get(id)) : site.reason]));
  const libPackage = ["package://pnpm:workspace:lib@1.0.0#packages/lib"];
  const utilPackage = ["package://pnpm:workspace:@x/util@1.0.0#packages/@x/util"];
  const missing = "explicit_local_package_target_not_found";
  assert.deepEqual(targetsOf("package_dependency"), {
    lib: libPackage,
    libalias: libPackage,
    libpath: libPackage,
    utilalias: utilPackage,
    "@x/util": utilPackage,
    root: ["package://pnpm:workspace:root@1.0.0#."],
    // Yarn counts these paths from the root of the workspace.
    tool: ["package://pnpm:workspace:tool@1.0.0#packages/tool"],
    versioned: ["package://pnpm:workspace:versioned@1.0.0#lib@v2/versioned"],
    absent: missing,
    outside: missing,
    // The package has no name, so only its path leads to it.
    unnamed: missing,
    unnamedpath: ["package://pnpm:workspace:nameless@1.0.0#packages/nameless"],
    escaped: ["package://pnpm:workspace:escaped-v2@1.0.0#packages/lib%20v2"],
    slashes: ["package://pnpm:workspace:own@1.0.0#packages/app/own"],
  });
  const imports = targetsOf("side_effect_import");
  assert.deepEqual([imports.libalias, imports.libpath], [imports.lib, imports.lib]);
  assert.match(imports.lib[0], /packages\/lib\/index\.ts/u);
  assert.deepEqual([imports.absent, imports.outside], [missing, missing]);
});

test("Yarn manager-native resolution identity preserves same-version install instances", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-yarn-instance-identity-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  const locks = new Map([
    ["berry", '__metadata:\n  version: 8\n"twin@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "twin@virtual:first#npm:1.0.0"\n"twin@npm:~1.0.0":\n  version: 1.0.0\n  resolution: "twin@virtual:second#npm:1.0.0"\n'],
    ["classic", 'twin@^1.0.0:\n  version "1.0.0"\n  resolved "https://one.example/twin-1.0.0.tgz"\ntwin@~1.0.0:\n  version "1.0.0"\n  resolved "https://two.example/twin-1.0.0.tgz"\n'],
    ["descriptor", 'twin@^1.0.0:\n  version "1.0.0"\ntwin@~1.0.0:\n  version "1.0.0"\n'],
  ]);
  for (const [variant, lock] of locks) {
    const root = path.join(parent, variant);
    await mkdir(path.join(root, "packages/app"), { recursive: true });
    await Promise.all([
      writeFile(path.join(root, "package.json"), JSON.stringify({
        name: `yarn-${variant}`,
        packageManager: "yarn@4.0.0",
        workspaces: ["packages/*"],
        dependencies: { twin: "^1.0.0" },
      })),
      writeFile(path.join(root, "packages/app/package.json"), JSON.stringify({ name: "app", dependencies: { twin: "~1.0.0" } })),
      writeFile(path.join(root, "yarn.lock"), lock),
    ]);
    const result = await run(`yarn-${variant}-identity`, root);
    const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
    const sites = result.events.map((event) => event.site).filter((site) => site?.kind === "package_dependency" && site.specifier === "twin");
    assert.deepEqual(sites.map((site) => site.resolution_status), ["external", "external"], variant);
    const targets = sites.flatMap((site) => site.target_ids).map((id: string) => nodes.get(id));
    assert.equal(new Set(targets.map((node: any) => node.id)).size, 2, variant);
    assert.equal(new Set(targets.map((node: any) => node.properties.locator)).size, 2, variant);
    assert.ok(targets.every((node: any) => node.properties.version === "1.0.0"), variant);
    assert.ok(targets.every((node: any) => node.properties.locator.includes(`#${variant === "berry" ? "resolution" : variant === "classic" ? "resolved" : "descriptor"}:`)), variant);
  }
});

test("Yarn fallback locators are independent of descriptor order and checkout path", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-yarn-portable-locator-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  const roots = [path.join(parent, "first"), path.join(parent, "second")];
  for (const [index, root] of roots.entries()) {
    await mkdir(root);
    const descriptors = index === 0
      ? '"twin@~1.0.0", "twin@^1.0.0"'
      : '"twin@^1.0.0", "twin@~1.0.0"';
    await Promise.all([
      writeFile(path.join(root, "package.json"), JSON.stringify({
        name: "portable-yarn-locator",
        packageManager: "yarn@4.0.0",
        dependencies: { twin: "^1.0.0" },
      })),
      writeFile(path.join(root, "yarn.lock"), `${descriptors}:\n  version: 1.0.0\n`),
    ]);
  }
  const descriptorResults = await Promise.all(roots.map((root, index) => run(`yarn-descriptor-${index}`, root)));
  const twinNode = (result: Awaited<ReturnType<typeof run>>): Record<string, any> | undefined => result.events.find((event) => (
    event.node?.kind === "external_system" && event.node?.display_name === "twin"
  ))?.node;
  assert.equal(twinNode(descriptorResults[0]!)?.properties.locator, twinNode(descriptorResults[1]!)?.properties.locator);
  assert.equal(twinNode(descriptorResults[0]!)?.id, twinNode(descriptorResults[1]!)?.id);

  for (const root of roots) {
    await writeFile(path.join(root, "yarn.lock"), `twin@^1.0.0:\n  version: 1.0.0\n  resolution: "twin@portal:${root}/packages/twin"\n`);
  }
  const absoluteResults = await Promise.all(roots.map((root, index) => run(`yarn-absolute-${index}`, root)));
  const first = twinNode(absoluteResults[0]!);
  const second = twinNode(absoluteResults[1]!);
  assert.equal(first?.properties.locator, second?.properties.locator);
  assert.equal(first?.id, second?.id);
  assert.ok(!first?.properties.locator.includes(parent));
});

test("Yarn local targets are read below a checkout with punctuation in its name", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-yarn-checkout-name-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  await Promise.all(["my-app", "my.app (1)"].map(async (name) => {
    const root = path.join(parent, name);
    await mkdir(root);
    await Promise.all([
      writeFile(path.join(root, "package.json"), JSON.stringify({ name: "checkout-name", packageManager: "yarn@4.0.0", dependencies: { twin: "^1.0.0" } })),
      // The path of another checkout with the same name, as `/var` and `/private/var` give on macOS.
      writeFile(path.join(root, "yarn.lock"), `"twin@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "twin@portal:/elsewhere/${name}/packages/twin"\n`),
    ]);
    const result = await run(`yarn-checkout-${name}`, root);
    const twin = result.events.find((event) => event.node?.kind === "external_system" && event.node.display_name === "twin")?.node;
    assert.match(twin?.properties.locator, /\.\/packages\/twin$/u, name);
    assert.doesNotMatch(twin.properties.locator, /elsewhere/u, name);
  }));
});

test("pnpm peer contexts remain separate lock instances and graph nodes", async () => {
  const result = await run("pnpm-peer-contexts", `${managerFixtures}/pnpm-peer`);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const site = result.events
    .filter((event) => event.site?.kind === "package_dependency")
    .map((event) => event.site)
    .find((candidate) => candidate.specifier === "peerful");
  assert.equal(site?.resolution_status, "candidates");
  assert.equal(site?.reason, "multiple_locked_package_instances");
  assert.equal(site?.target_ids.length, 2);
  const targets = site?.target_ids.map((id: string) => nodes.get(id));
  assert.deepEqual(targets?.map((node: any) => node.properties.version), ["1.0.0", "1.0.0"]);
  assert.deepEqual(targets?.map((node: any) => node.properties.locator).sort(), [
    "pnpm:peerful@1.0.0(peer@1.0.0)",
    "pnpm:peerful@1.0.0(peer@2.0.0)",
  ]);
  assert.notEqual(site?.target_ids[0], site?.target_ids[1]);
});

test("pnpm workspace negations retain declaration order", async () => {
  const result = await run("pnpm-negated-workspace", `${managerFixtures}/pnpm-negated`);
  const packageNames = result.events
    .filter((event) => event.node?.kind === "package_instance")
    .map((event) => event.node.properties.name);
  assert.ok(packageNames.includes("workspace-included"));
  assert.ok(packageNames.includes("workspace-excluded"));
  assert.ok(result.events.some((event) => (
    event.diagnostic?.code === "web.package_manifest_standalone"
    && event.diagnostic?.path === "packages/excluded/package.json"
  )));
});

test("multiple locked package instances remain explicit candidates", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-multi-lock-"));
  try {
    await writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "multi-lock",
      private: true,
      dependencies: { shared: "^1 || ^2" },
    }));
    await writeFile(path.join(root, "package-lock.json"), JSON.stringify({
      name: "multi-lock",
      lockfileVersion: 3,
      packages: {
        "": { name: "multi-lock" },
        "node_modules/left/node_modules/shared": { version: "1.2.3" },
        "node_modules/right/node_modules/shared": { version: "2.3.4" },
      },
    }));
    const result = await run("multi-lock", root);
    const site = result.events
      .filter((event) => event.event === "dependency_site")
      .map((event) => event.site)
      .find((candidate) => candidate.specifier === "shared");
    const nodes = new Map(result.events
      .filter((event) => event.event === "node_upsert")
      .map((event) => [event.node.id, event.node]));
    assert.equal(site?.resolution_status, "candidates");
    assert.equal(site?.reason, "multiple_locked_package_instances");
    assert.deepEqual(
      site?.target_ids.map((id: string) => nodes.get(id)?.properties.version).sort(),
      ["1.2.3", "2.3.4"],
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("dynamic import attributes resolve a literal first argument only", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-import-options-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "import-options", version: "1.0.0" })),
    writeFile(path.join(root, "data.json"), JSON.stringify({ value: true })),
    writeFile(path.join(root, "source.ts"), `
const literal = import("./data.json", { with: { type: "json" } });
const name = "./data.json";
const computed = import(name, { with: { type: "json" } });
`),
  ]);
  const result = await run("import-options", root);
  const sites = result.events.filter((event) => event.site?.kind === "dynamic_import").map((event) => event.site);
  const literal = sites.find((site) => site.specifier === "./data.json");
  const computed = sites.find((site) => site.specifier.startsWith("name,"));
  assert.equal(literal?.resolution_status, "resolved");
  assert.equal(computed?.resolution_status, "unresolved");
  assert.equal(computed?.reason, "computed_specifier");
});

test("production package graph excludes devDependencies and preserves included dependency kinds", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-dependency-kind-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "dependency-kind-fixture",
      version: "1.0.0",
      dependencies: { optional: "0.1.0", runtime: "1.0.0" },
      devDependencies: { "dev-only": "2.0.0" },
      peerDependencies: { peer: "3.0.0" },
      optionalDependencies: { optional: "4.0.0" },
    })),
    writeFile(path.join(root, "index.ts"), "export const value = true;\n"),
  ]);

  const result = await run("dependency-kinds", root);
  const packageSites = result.events
    .filter((event) => event.site?.source && event.site?.kind.startsWith("package_"))
    .map((event) => event.site);
  assert.deepEqual(packageSites.map((site) => [site.specifier, site.kind]).sort(), [
    ["optional", "package_optional_dependency"],
    ["peer", "package_peer_dependency"],
    ["runtime", "package_dependency"],
  ]);
  assert.ok(packageSites.every((site) => site.evidence[0]?.properties?.dependency_section));
  assert.ok(!result.events.some((event) => event.site?.specifier === "dev-only" || event.node?.display_name === "dev-only"));
});

test("invalid package and TypeScript config files produce incomplete coverage diagnostics", async (context) => {
  const invalidManifestRoot = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-invalid-manifest-"));
  const invalidConfigRoot = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-invalid-config-"));
  context.after(async () => Promise.all([
    rm(invalidManifestRoot, { recursive: true, force: true }),
    rm(invalidConfigRoot, { recursive: true, force: true }),
  ]));
  await Promise.all([
    writeFile(path.join(invalidManifestRoot, "package.json"), "{ invalid json"),
    writeFile(path.join(invalidManifestRoot, "index.ts"), "export const value = true;\n"),
    writeFile(path.join(invalidConfigRoot, "package.json"), JSON.stringify({ name: "invalid-config", version: "1.0.0" })),
    writeFile(path.join(invalidConfigRoot, "tsconfig.json"), "{ invalid jsonc"),
    writeFile(path.join(invalidConfigRoot, "index.ts"), "export const value = true;\n"),
  ]);

  const invalidManifest = await run("invalid-manifest", invalidManifestRoot);
  assert.ok(invalidManifest.events.some((event) => event.diagnostic?.code === "web.package_manifest_invalid"));
  assert.ok(invalidManifest.events.at(-1)?.coverage.unsupported_syntax > 0);
  assert.deepEqual(invalidManifest.events.at(-1)?.coverage.completeness, []);
  assert.ok(invalidManifest.events.at(-1)?.coverage.reasons.includes("unsupported_syntax"));

  const invalidConfig = await run("invalid-config", invalidConfigRoot);
  assert.ok(invalidConfig.events.some((event) => event.diagnostic?.code === "web.static_config_unresolved" && event.diagnostic?.path === "tsconfig.json"));
  assert.ok(invalidConfig.events.at(-1)?.coverage.unsupported_syntax > 0);
  assert.deepEqual(invalidConfig.events.at(-1)?.coverage.completeness, []);
});

test("recognized Web metadata files are represented in the per-file ledger", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-metadata-ledger-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "examples", "nested"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "metadata-ledger",
      packageManager: "pnpm@10.33.0",
      dependencies: { next: "16.2.10" },
    })),
    writeFile(path.join(root, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\nimporters:\n  .: {}\n"),
    writeFile(path.join(root, "pnpm-workspace.yaml"), "packages: []\n"),
    writeFile(path.join(root, "tsconfig.json"), JSON.stringify({ extends: "./tsconfig.base.json", compilerOptions: { module: "esnext" } })),
    writeFile(path.join(root, "tsconfig.base.json"), JSON.stringify({ compilerOptions: { target: "esnext" } })),
    writeFile(path.join(root, "next.config.mjs"), "export default { basePath: '/docs' };\n"),
    writeFile(path.join(root, "index.ts"), "export const value = true;\n"),
    writeFile(path.join(root, "examples", "nested", "package.json"), JSON.stringify({ name: "not-a-workspace", version: "1.0.0" })),
  ]);

  const result = await run("metadata-ledger", root);
  const ledgers = new Map(result.events
    .filter((event) => event.event === "file_completed")
    .map((event) => [event.path, event]));
  for (const metadataPath of [
    "package.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "tsconfig.json",
    "tsconfig.base.json",
    "next.config.mjs",
    "examples/nested/package.json",
  ]) {
    assert.ok(ledgers.has(metadataPath), metadataPath);
    assert.equal(ledgers.get(metadataPath)?.skipped, false, metadataPath);
    assert.equal(ledgers.get(metadataPath)?.discovered_sites, ledgers.get(metadataPath)?.emitted_sites, metadataPath);
  }
  assert.ok(result.events.some((event) => (
    event.diagnostic?.code === "web.package_manifest_standalone"
    && event.diagnostic?.path === "examples/nested/package.json"
  )));
  assert.ok(result.events.some((event) => event.node?.kind === "package_instance" && event.node?.properties.name === "not-a-workspace"));
  assert.equal(result.events.at(-1)?.coverage.files_skipped, 0);
  assert.equal(result.events.at(-1)?.coverage.unsupported_syntax, 0);
});

test("malformed lock metadata is explicit skipped coverage", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-malformed-locks-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  const cases: Array<{ name: string; manager: string; lockfile: string; source: string }> = [
    { name: "npm", manager: "npm@11.0.0", lockfile: "package-lock.json", source: "{ not json" },
    { name: "pnp", manager: "yarn@4.0.0", lockfile: ".pnp.data.json", source: "{ not json" },
    { name: "pnpm", manager: "pnpm@10.33.0", lockfile: "pnpm-lock.yaml", source: "not a pnpm lock\n" },
    { name: "yarn", manager: "yarn@4.0.0", lockfile: "yarn.lock", source: "not a yarn lock\n" },
  ];
  for (const fixtureCase of cases) {
    const root = path.join(parent, fixtureCase.name);
    await mkdir(root);
    await Promise.all([
      writeFile(path.join(root, "package.json"), JSON.stringify({ name: `malformed-${fixtureCase.name}`, packageManager: fixtureCase.manager })),
      writeFile(path.join(root, fixtureCase.lockfile), fixtureCase.source),
    ]);
    const result = await run(`malformed-${fixtureCase.name}`, root);
    const ledger = result.events.find((event) => event.event === "file_completed" && event.path === fixtureCase.lockfile);
    assert.equal(ledger?.skipped, true, fixtureCase.name);
    assert.equal(ledger?.skipped_sites, 1, fixtureCase.name);
    assert.equal(ledger?.discovered_sites, ledger?.emitted_sites + ledger?.skipped_sites, fixtureCase.name);
    assert.ok(result.events.some((event) => (
      event.diagnostic?.code === "web.lockfile_invalid" && event.diagnostic?.path === fixtureCase.lockfile
    )), fixtureCase.name);
    assert.ok(result.events.at(-1)?.coverage.unsupported_syntax > 0, fixtureCase.name);
    assert.deepEqual(result.events.at(-1)?.coverage.completeness, [], fixtureCase.name);
  }
});

test("multiple package-manager lockfiles do not receive an implicit exact priority", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-ambiguous-manager-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "ambiguous-manager",
      packageManager: "unknown-manager@1.0.0",
      dependencies: { shared: "1.0.0" },
    })),
    writeFile(path.join(root, "package-lock.json"), JSON.stringify({
      name: "ambiguous-manager",
      lockfileVersion: 3,
      packages: { "node_modules/shared": { version: "1.0.0" } },
    })),
    writeFile(path.join(root, "yarn.lock"), 'shared@1.0.0:\n  version "2.0.0"\n'),
  ]);

  const result = await run("ambiguous-manager", root);
  assert.equal(result.events.find((event) => event.event === "profile_declared")?.profile.properties.package_manager, "ambiguous");
  const diagnostics = result.events.filter((event) => event.diagnostic?.code === "web.package_manager_ambiguous");
  assert.deepEqual(diagnostics.map((event) => event.diagnostic.path).sort(), ["package-lock.json", "yarn.lock"]);
  for (const lockfile of ["package-lock.json", "yarn.lock"]) {
    const ledger = result.events.find((event) => event.event === "file_completed" && event.path === lockfile);
    assert.equal(ledger?.skipped, true, lockfile);
  }
  const site = result.events.find((event) => event.site?.kind === "package_dependency" && event.site?.specifier === "shared")?.site;
  assert.equal(site?.resolution_status, "external");
  assert.equal(site?.precision, "heuristic");
  assert.match(site?.reason ?? "", /version_from_manifest_range/u);
  assert.deepEqual(result.events.at(-1)?.coverage.completeness, []);
});

test("malformed TypeScript source increments unsupported syntax coverage", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-broken-source-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "broken-source", version: "1.0.0" })),
    writeFile(path.join(root, "broken.ts"), "import {"),
  ]);

  const result = await run("broken-source", root);
  assert.ok(result.events.some((event) => event.diagnostic?.code === "web.unsupported_syntax" && event.diagnostic?.path === "broken.ts"));
  const semanticIssue = result.events.find((event) => (
    event.diagnostic?.code === "web.typescript_semantic_syntax_invalid"
  ))?.diagnostic;
  assert.equal(semanticIssue?.properties?.typescript_definition_issue, true);
  const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
  assert.equal(profile?.properties.typescript_definition_graph_status, "ready");
  assert.equal(profile?.properties.typescript_semantic_node_count, "0");
  assert.equal(profile?.properties.typescript_semantic_relation_count, "1");
  assert.equal(profile?.properties.typescript_semantic_site_count, "1");
  assert.equal(profile?.properties.typescript_semantic_call_site_count, "0");
  assert.equal(profile?.properties.typescript_semantic_issue_count, "1");
  const recovered = result.events.find((event) => (
    event.site?.evidence[0]?.kind === "semantic"
    && event.site?.evidence[0]?.properties.occurrence_kind === "empty_import"
  ))?.site;
  assert.equal(recovered?.resolution_status, "unresolved");
  assert.equal(recovered?.reason, "syntax_invalid");
  assert.equal(recovered?.target_ids.length, 1);
  assert.equal(result.events.find((event) => event.node?.id === recovered?.target_ids[0])?.node.kind, "unknown_target");
  assert.ok(result.events.at(-1)?.coverage.unsupported_syntax > 0);
  assert.deepEqual(result.events.at(-1)?.coverage.completeness, []);
  assert.ok(result.events.at(-1)?.coverage.reasons.includes("unsupported_syntax"));
  assert.ok(result.events.at(-1)?.coverage.reasons.includes("typescript_definition_graph_incomplete"));
});

test("balanced malformed TypeScript cannot report syntax-complete coverage", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-balanced-broken-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "balanced-broken", version: "1.0.0" })),
    writeFile(path.join(root, "broken.ts"), 'import { x } "./missing"; const = 1'),
  ]);

  const result = await run("balanced-broken", root);
  const diagnostics = result.events.filter((event) => event.diagnostic).map((event) => event.diagnostic);
  assert.ok(diagnostics.some((diagnostic) => diagnostic.code === "web.unsupported_syntax" && /FromKeyword expected/u.test(diagnostic.message)));
  assert.ok(diagnostics.some((diagnostic) => diagnostic.code === "web.unsupported_syntax" && /variable declaration name/u.test(diagnostic.message)));
  assert.ok(result.events.at(-1)?.coverage.unsupported_syntax >= 2);
  assert.deepEqual(result.events.at(-1)?.coverage.completeness, []);
});

test("native TypeScript 7 parser covers every TS and JS extension without loading project config code", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-native-syntax-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const marker = path.join(root, "PROJECT_PLUGIN_EXECUTED");
  const invalid = new Map([
    ["invalid.ts", "let x: = 1"],
    ["invalid.tsx", "interface X { foo: }"],
    ["invalid.mts", 'import {x as} from "./x"'],
    ["invalid.cts", "type X = ;"],
    ["invalid.js", "const x = ;"],
    ["invalid.jsx", "function f(,) {}"],
    ["invalid.mjs", "const x = ;"],
    ["invalid.cjs", "const x = ;"],
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "native-syntax", version: "1.0.0" })),
    writeFile(path.join(root, "tsconfig.json"), JSON.stringify({
      extends: "dangerous-config-package",
      compilerOptions: { plugins: [{ name: "./dangerous-plugin.cjs" }] },
    })),
    writeFile(
      path.join(root, "dangerous-plugin.cjs"),
      `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "executed");\n`,
    ),
    writeFile(path.join(root, "semantic-only.ts"), "const value: string = 1; missingName();\n"),
    ...[...invalid].map(([file, source]) => writeFile(path.join(root, file), source)),
  ]);

  const result = await run("native-syntax", root);
  const diagnostics = result.events
    .filter((event) => event.diagnostic?.code === "web.unsupported_syntax" && event.diagnostic?.message.startsWith("TypeScript native parser"))
    .map((event) => event.diagnostic);
  assert.deepEqual(
    [...new Set(diagnostics.map((diagnostic) => diagnostic.path))].sort(),
    [...invalid.keys()].sort(),
  );
  assert.ok(diagnostics.every((diagnostic) => diagnostic.evidence?.[0]?.extractor === "typescript-native-syntax"));
  assert.ok(!diagnostics.some((diagnostic) => diagnostic.path === "semantic-only.ts"));
  assert.ok(result.events.at(-1)?.coverage.unsupported_syntax >= invalid.size);
  assert.deepEqual(result.events.at(-1)?.coverage.completeness, []);
  assert.ok(result.events.some((event) => (
    event.diagnostic?.code === "web.static_config_unresolved"
    && /package-based config extends was not loaded/u.test(event.diagnostic.message)
  )));
  await assert.rejects(import("node:fs/promises").then(({ stat }) => stat(marker)));
});

test("TypeChecker resolves inventory, bundled stdlib, and bounded package declarations without executing packages", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-typechecker-scaffold-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const packageRoot = path.join(root, "node_modules", "ambient-secret");
  const marker = path.join(root, "PROJECT_PACKAGE_EXECUTED");
  await mkdir(packageRoot, { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "typechecker-scaffold",
      version: "1.0.0",
      dependencies: { "ambient-secret": "1.0.0" },
    })),
    writeFile(path.join(root, "tsconfig.json"), `{
      // Only paths are admitted into the worker-owned config; baseUrl is ignored.
      "compilerOptions": {
        "baseUrl": ".",
        "paths": { "@models/*": ["*"] },
        "plugins": [{ "name": "ambient-secret" }]
      }
    }`),
    writeFile(path.join(root, "model.ts"), [
      "export interface User { name: string }",
      "export const users: Array<User> = [];",
      "",
    ].join("\n")),
    writeFile(path.join(root, "main.ts"), [
      'import { users } from "@models/model";',
      'import { secret } from "ambient-secret";',
      'export const first: Promise<string> = Promise.resolve(users[0]?.name ?? secret);',
      "const firstMismatch: string = 1;",
      "const secondMismatch: string = 1;",
      "",
    ].join("\n")),
    writeFile(path.join(packageRoot, "package.json"), JSON.stringify({
      name: "ambient-secret",
      version: "1.0.0",
      types: "index.d.ts",
      main: "index.cjs",
    })),
    writeFile(path.join(packageRoot, "index.d.ts"), "export declare const secret: string;\n"),
    writeFile(
      path.join(packageRoot, "index.cjs"),
      `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "executed");\n`,
    ),
  ]);

  const result = await run("typechecker-scaffold", root);
  const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
  const semanticDiagnostics = result.events
    .filter((event) => event.diagnostic?.code === "web.typescript_semantic_scaffold_diagnostic")
    .map((event) => event.diagnostic);
  const semanticNodes = result.events
    .filter((event) => event.node?.kind === "symbol" || event.node?.kind === "type")
    .map((event) => event.node);
  const semanticEdges = result.events
    .filter((event) => event.edge?.phase === "semantic")
    .map((event) => event.edge);
  assert.equal(profile?.properties.typescript_project_model_status, "ready");
  assert.equal(profile?.properties.typescript_typechecker_status, "definition-import-type-call-graph-emitted");
  assert.equal(profile?.properties.typescript_definition_graph_status, "ready");
  assert.equal(profile?.properties.typescript_semantic_graph_emission, "definition-import-type-call-graph-v2");
  assert.equal(profile?.properties.typescript_project_root_files, "2");
  assert.ok(Number(profile?.properties.typescript_typechecker_queries) > 1);
  assert.equal(profile?.properties.typescript_static_config_files, "1");
  assert.equal(profile?.properties.typescript_path_mappings, "1");
  assert.ok(Number(profile?.properties.typescript_standard_library_files) > 0);
  assert.equal(
    semanticDiagnostics.filter((diagnostic) => diagnostic.path === "main.ts" && /TS2322/u.test(diagnostic.message)).length,
    2,
  );
  assert.equal(Number(profile?.properties.typescript_emitted_semantic_diagnostics), semanticDiagnostics.length);
  assert.ok(!semanticDiagnostics.some((diagnostic) => diagnostic.path === "main.ts" && /TS2307.*ambient-secret/u.test(diagnostic.message)));
  assert.ok(!semanticDiagnostics.some((diagnostic) => /TS2307.*@models\/model/u.test(diagnostic.message)));
  assert.ok(!semanticDiagnostics.some((diagnostic) => /Cannot find global type|Promise only refers to a type/u.test(diagnostic.message)));
  assert.ok(semanticDiagnostics.every((diagnostic) => (
    diagnostic.path === null || diagnostic.evidence?.[0]?.extractor === "typescript-native-typechecker"
  )));
  assert.ok(semanticNodes.some((node) => node.kind === "type" && node.display_name === "User"));
  assert.ok(semanticEdges.some((edge) => edge.kind === "declares"));
  assert.equal(Number(profile?.properties.typescript_semantic_node_count), semanticNodes.length);
  assert.equal(Number(profile?.properties.typescript_semantic_relation_count), semanticEdges.length);
  assert.equal(profile?.properties.typescript_semantic_issue_count, "0");
  assert.ok(semanticEdges.filter((edge) => edge.site_id === null).every((edge) => edge.precision === "exact"));
  assert.ok(!result.events.at(-1)?.coverage.completeness.includes("semantic-complete"));
  assert.ok(result.events.at(-1)?.coverage.reasons.includes("typescript_semantic_diagnostics_present"));
  assert.ok(result.events.at(-1)?.coverage.reasons.includes("typescript_emitted_semantic_diagnostics_present"));
  await assert.rejects(import("node:fs/promises").then(({ stat }) => stat(marker)));
});

test("generic type arguments use the referenced workspace package identity", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-generic-package-identity-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const baseRoot = path.join(root, "packages", "base");
  const argumentRoot = path.join(root, "packages", "argument");
  const appRoot = path.join(root, "packages", "app");
  await Promise.all([
    mkdir(path.join(baseRoot, "src"), { recursive: true }),
    mkdir(path.join(argumentRoot, "src"), { recursive: true }),
    mkdir(path.join(appRoot, "src"), { recursive: true }),
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "generic-package-workspace",
      private: true,
      version: "1.0.0",
      workspaces: ["packages/*"],
    })),
    writeFile(path.join(baseRoot, "package.json"), JSON.stringify({ name: "generic-base", version: "1.0.0" })),
    writeFile(path.join(argumentRoot, "package.json"), JSON.stringify({ name: "generic-argument", version: "1.0.0" })),
    writeFile(path.join(appRoot, "package.json"), JSON.stringify({ name: "generic-app", version: "1.0.0" })),
    writeFile(path.join(baseRoot, "src", "base.ts"), "export class Base<T> {}\n"),
    writeFile(path.join(argumentRoot, "src", "argument.ts"), "export class Argument {}\n"),
    writeFile(path.join(appRoot, "src", "app.ts"), [
      "import { Base } from '../../base/src/base';",
      "import { Argument } from '../../argument/src/argument';",
      "export class App extends Base<Argument> {}",
      "",
    ].join("\n")),
  ]);

  const semanticTypes = (events: Array<Record<string, any>>): Array<Record<string, any>> => events
    .filter((event) => event.node?.kind === "type")
    .map((event) => event.node);
  const first = await run("generic-package-identity-v1", root);
  const firstTypes = semanticTypes(first.events);
  const firstArgument = firstTypes.find((node) => node.display_name === "Argument");
  const firstInstance = firstTypes.find((node) => node.properties.type_kind === "generic_instance");
  assert.ok(firstArgument);
  assert.ok(firstInstance);
  assert.equal(
    firstInstance.properties.canonical_identity.type_arguments[0].resolver_identity,
    firstArgument.properties.resolver_identity,
  );
  assert.match(firstArgument.properties.resolver_identity, /generic-argument@1\.0\.0/u);

  await writeFile(path.join(argumentRoot, "package.json"), JSON.stringify({ name: "generic-argument", version: "2.0.0" }));
  const second = await run("generic-package-identity-v2", root);
  const secondTypes = semanticTypes(second.events);
  const secondArgument = secondTypes.find((node) => node.display_name === "Argument");
  const secondInstance = secondTypes.find((node) => node.properties.type_kind === "generic_instance");
  assert.ok(secondArgument);
  assert.ok(secondInstance);
  assert.match(secondArgument.properties.resolver_identity, /generic-argument@2\.0\.0/u);
  assert.notEqual(secondArgument.id, firstArgument.id);
  assert.notEqual(secondInstance.id, firstInstance.id);
});

test("TypeScript path mappings normalize Windows separators before repository confinement", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-portable-paths-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "portable-paths", version: "1.0.0" })),
    writeFile(path.join(root, "tsconfig.json"), JSON.stringify({
      compilerOptions: {
        baseUrl: ".",
        paths: { "@outside/*": ["..\\outside\\*"] },
      },
    })),
    writeFile(path.join(root, "index.ts"), 'import value from "@outside/value";\nexport default value;\n'),
  ]);

  const result = await run("portable-paths", root);
  const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
  assert.equal(profile?.properties.typescript_path_mappings, "0");
  assert.ok(result.events.some((event) => (
    event.diagnostic?.code === "web.static_config_unresolved"
    && event.diagnostic?.path === "tsconfig.json"
    && /path alias replacement escapes the repository/u.test(event.diagnostic.message)
  )));
});

test("references to a workspace package without a located file name the package in their evidence", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-unlocated-package-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const longOutputs = Array.from({ length: 450 }, (_, index) => `${"d".repeat(600)}${index + 100}.d.ts`);
  const sources: Record<string, string> = {
    "package.json": JSON.stringify({ name: "root", private: true, workspaces: ["packages/*", "packages/lib/nested", "packages/app/config"] }),
    "packages/app/package.json": JSON.stringify({
      name: "app",
      version: "1.0.0",
      dependencies: { "@demo/lib": "workspace:*", "@demo/legacy": "workspace:*", "@demo/ranged": "^1.0.0", published: "1.0.0", sealed: "1.0.0", config: "^3.3.9", "alias-published": "^1.0.0", linked: "link:../linked", renamed: "link:../lib", aliased: "workspace:@demo/lib@*", unbuilt: "link:../lib/dist", packed: "file:./vendor/packed-1.0.0.TAR", neighbor: "link:../../../neighbor", unnamed: "workspace:../unnamed" },
      imports: {
        "#lib": "@demo/lib",
        "#own": "./dist/own.js",
        "#card": "./dist/card.json",
        "#cycle": "#cycle-back",
        "#cycle-back": "#cycle",
        "#published": "sealed/private",
        "#published-again": "#published",
        "#fallback": ["./dist/own.js", "./src/own.ts"],
        "#partial": { browser: "@demo/source", default: "@demo/lib" },
        "#browser": { browser: "@demo/source" },
        // Following every dropped target of the chain would take 2^40 lookups.
        ...Object.fromEntries(Array.from({ length: 40 }, (_, level) => ["a", "b"].map((side) => [
          `#${side}${level}`,
          { first: level === 39 ? "@demo/lib" : `#a${level + 1}`, second: `#b${level + 1}`, default: null },
        ])).flat()),
        // The search gives up before the end of this chain.
        ...Object.fromEntries(Array.from({ length: 30 }, (_, level) => (
          [`#c${level}`, level === 29 ? "@demo/lib" : `#c${level + 1}`]
        ))),
        "#deep": {
          browser: "@demo/source",
          default: Array.from({ length: 100 }).reduce<unknown>((value) => ({ default: value }), "@demo/lib"),
        },
      },
    }),
    "packages/app/tsconfig.json": JSON.stringify({
      compilerOptions: {
        paths: {
          "@demo/undeclared": ["./gone.ts"],
          "alias-own": ["./gone.ts"],
          "alias-only": ["../lib/generated/index.ts"],
          "alias-published": ["../lib/generated/published.ts"],
          sealed: ["../lib/generated/sealed.ts"],
          versionless: ["../lib/generated/versionless.ts"],
          "alias-config": ["./config/gone.ts"],
          "alias-installed": ["../../node_modules/@types/react/index.d.ts"],
          "@app/*": ["./src/*"],
          "*": ["../lib/types/*"],
        },
      },
    }),
    "packages/app/node_modules/sealed/package.json": JSON.stringify({ name: "sealed", version: "1.0.0", exports: { ".": "./index.js" } }),
    "packages/app/node_modules/versionless/package.json": JSON.stringify({ name: "versionless" }),
    "packages/app/node_modules/versionless/index.js": "export {};\n",
    "packages/app/node_modules/sealed/index.js": "export {};\n",
    "packages/app/config/package.json": JSON.stringify({ type: "commonjs" }),
    "packages/app/src/own.ts": "export const own = 1;\n",
    "packages/app/src/main.ts": [
      'import "@demo/lib";',
      'import "@demo/lib/conditional";',
      'import "@demo/lib/fallback";',
      'import "@demo/lib/source";',
      'import "@demo/lib/private";',
      'import "@demo/lib/mixed";',
      'import "@demo/lib/browser";',
      'import "@demo/ranged";',
      'import "@demo/legacy";',
      'import type { Legacy } from "@demo/legacy/types";',
      'import "@demo/legacy/generated";',
      'import "@demo/legacy/styles";',
      'import type { Card } from "@demo/legacy/component";',
      'import type { Unbuilt } from "@demo/legacy/unbuilt-component";',
      'import type { OwnCard } from "#card";',
      'import type { Theme } from "@demo/legacy/theme";',
      'import "config";',
      'import "linked";',
      'import "renamed/browser";',
      'import "aliased";',
      'import "unbuilt";',
      'import "packed";',
      'import "neighbor";',
      'import "unnamed";',
      'import "@demo/undeclared";',
      'import "@demo/ranged/button";',
      'import "@demo/ranged/dist/worker.js?worker";',
      'import "@demo/ranged/menu";',
      'import type { Many } from "@demo/lib/many";',
      'import "#lib";',
      'import "#own";',
      'import "#fallback";',
      'import "#partial";',
      'import "#browser";',
      'import "#deep";',
      'import "#a0";',
      'import "#published";',
      'import "#published-again";',
      'import "#c0";',
      'import "#a39";',
      'import "@demo/outside";',
      'import "@demo/unbuilt-outside";',
      'import "@demo/lib/nested";',
      'import "@demo/lib/nested-source";',
      'import "@demo/dotted.root";',
      'import type { Typed } from "@demo/lib/typed";',
      'import "alias-only";',
      'import "alias-published";',
      'import "sealed";',
      'import "versionless";',
      'import "alias-config";',
      'import "alias-installed";',
      'import "@app/../../../../outside";',
      'import "#cycle";',
      'import "alias-own";',
      'import "./missing";',
      'import "published";',
    ].join("\n"),
    "packages/lib/package.json": JSON.stringify({
      name: "@demo/lib",
      version: "1.0.0",
      exports: {
        ".": { types: "./dist/index.d.ts", default: "./dist/index.js" },
        "./conditional": { browser: "./dist/browser.js", default: "./dist/server.js" },
        "./fallback": ["./dist/fallback.js", "./src/index.ts"],
        "./source": "./src/index.ts",
        "./mixed": { browser: "./src/index.ts", default: "./dist/server.js" },
        "./browser": { browser: "./dist/browser.js" },
        "./typed": ["./dist/typed.d.ts", "./src/typed.ts"],
        "./nested": "./nested/dist/index.js",
        "./nested-source": { browser: "./nested/src/index.ts", default: "./dist/server.js" },
        "./many": longOutputs.map((output) => `./dist/${output}`),
      },
    }),
    "packages/lib/nested/src/index.ts": "export const value = 1;\n",
    "packages/lib/nested/package.json": JSON.stringify({ name: "@demo/nested", version: "1.0.0" }),
    "packages/lib/src/index.ts": "export const value = 1;\n",
    "packages/lib/src/typed.ts": "export type Typed = number;\n",
    "packages/ranged/package.json": JSON.stringify({ name: "@demo/ranged", version: "1.0.0", main: "dist/index.js" }),
    "packages/ranged/button/package.json": JSON.stringify({ main: "../dist/button.js" }),
    // The manifests of two directories lead to the file and back.
    "packages/ranged/menu/package.json": JSON.stringify({ main: "./nested" }),
    "packages/ranged/menu/nested/package.json": JSON.stringify({ types: "..", main: "../../dist/menu.js" }),
    "packages/ranged/src/index.ts": "export const value = 1;\n",
    "packages/legacy/package.json": JSON.stringify({
      name: "@demo/legacy",
      version: "1.0.0",
      exports: {
        ".": "./dist/main",
        "./types": "./dist/types",
        "./generated": "./dist/routes.gen",
        "./styles": "./dist/lib.css",
        "./component": "./src/Card.astro",
        "./theme": "./src/theme.css",
        "./unbuilt-component": "./dist/Card.astro",
      },
    }),
    "packages/legacy/src/Card.astro": "<p />\n",
    "packages/legacy/src/theme.css": "p {}\n",
    "packages/undeclared/package.json": JSON.stringify({ name: "@demo/undeclared", version: "1.0.0", exports: "./dist/index.js" }),
    "packages/outside/package.json": JSON.stringify({ name: "@demo/outside", version: "1.0.0", main: "../../output/built.js" }),
    "packages/unbuilt-outside/package.json": JSON.stringify({ name: "@demo/unbuilt-outside", version: "1.0.0", main: "../../output/gone.js" }),
    "output/built.js": "export const value = 1;\n",
    "packages/unnamed/package.json": JSON.stringify({ private: true }),
    "packages/linked/package.json": JSON.stringify({ scripts: { build: "tsc" }, main: "./dist/index.js" }),
    "packages/dotted.root/package.json": JSON.stringify({ name: "@demo/dotted.root", version: "1.0.0", main: ".", types: "../../output/root.d.ts" }),
    "packages/source/package.json": JSON.stringify({ name: "@demo/source", version: "1.0.0", exports: "./index.ts" }),
    "packages/source/index.ts": "export const value = 1;\n",
  };
  for (const [relative, source] of Object.entries(sources)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }

  const { events } = await run("unlocated-package", root);
  const packageNode = (name: string) => {
    const node = events.find((event) => event.node?.kind === "package_instance" && event.node.display_name === name)?.node;
    assert.ok(node, name);
    return node;
  };
  const scriptSuffixes = ["ts", "tsx", "d.ts", "js", "jsx"];
  // The lookup also accepts the source or declaration of a script (`.js`), and
  // completes a path without an extension (`.*`).
  const lookedFor = (file: string) => {
    const suffixes = file.endsWith(".js") ? scriptSuffixes : file.endsWith(".*") ? [...scriptSuffixes, "json", "astro"] : [];
    return suffixes.length === 0 ? [file] : suffixes.map((suffix) => file.replace(/(js|\*)$/u, suffix));
  };
  const target = (name: string, ...missingPaths: string[]) => ({
    package_id: packageNode(name).id,
    missing_paths: missingPaths.flatMap(lookedFor).sort(),
  });
  const lib = target("@demo/lib", "packages/lib/dist/index.js");
  // Each of these searches meets a limit, a `#` target that it does not follow,
  // or a local dependency on an unknown package.
  const incompleteSearches = new Set(["@demo/lib/many", "unbuilt", "#a0", "#a39", "#c0", "#deep"]);
  // One missing condition drops the edge to the file of another one as well.
  const filesWithoutEdge: Record<string, string[]> = {
    "#partial": ["packages/source/index.ts"],
    "#browser": ["packages/source/index.ts"],
    "#deep": ["packages/source/index.ts"],
    "@demo/lib/mixed": ["packages/lib/src/index.ts"],
    "@demo/lib/nested-source": ["packages/lib/nested/src/index.ts"],
    "@demo/legacy/component": ["packages/legacy/src/Card.astro"],
    "@demo/legacy/theme": ["packages/legacy/src/theme.css"],
    "@demo/outside": ["output/built.js"],
  };
  const expected: Record<string, unknown[] | undefined> = {
    "@demo/lib": [lib],
    "@demo/lib/conditional": [target("@demo/lib", "packages/lib/dist/browser.js", "packages/lib/dist/server.js")],
    // Node takes the first runtime entry even when its file is absent;
    // TypeScript moves on to the next one.
    "@demo/lib/fallback": [target("@demo/lib", "packages/lib/dist/fallback.js")],
    "@demo/lib/typed": undefined,
    "@demo/lib/source": undefined,
    "@demo/lib/private": [target("@demo/lib")],
    // Both conditions lose their edge when the target of one is missing.
    "@demo/lib/mixed": [target("@demo/lib", "packages/lib/dist/server.js")],
    "@demo/lib/browser": [target("@demo/lib", "packages/lib/dist/browser.js")],
    // The range could also select a published package, which stays a candidate.
    "@demo/ranged": [target("@demo/ranged", "packages/ranged/dist/index.js", "packages/ranged/index.*", "packages/ranged/index/index.*")],
    "@demo/legacy": [target("@demo/legacy", "packages/legacy/dist/main.*", "packages/legacy/dist/main/index.*")],
    "@demo/legacy/types": [target("@demo/legacy", "packages/legacy/dist/types.js", "packages/legacy/dist/types/index.js")],
    // The suffix can belong to the module name or name an asset.
    "@demo/legacy/generated": [target(
      "@demo/legacy",
      "packages/legacy/dist/routes.gen",
      "packages/legacy/dist/routes.gen.*",
      "packages/legacy/dist/routes.gen/index.*",
    )],
    "@demo/legacy/styles": [target(
      "@demo/legacy",
      "packages/legacy/dist/lib.css",
      "packages/legacy/dist/lib.css.*",
      "packages/legacy/dist/lib.css/index.*",
    )],
    // The file exists, but a type-only import cannot load it.
    "@demo/legacy/component": [],
    "@demo/legacy/unbuilt-component": [target("@demo/legacy", "packages/legacy/dist/Card.astro")],
    "@demo/legacy/theme": [target("@demo/legacy", "packages/legacy/src/theme.css.js", "packages/legacy/src/theme.css/index.js")],
    // A manifest without a name matches by its directory name, which no import
    // means. A dependency that is declared as local does select it.
    config: undefined,
    linked: [target("linked", "packages/linked/dist/index.js", "packages/linked/index.*", "packages/linked/index/index.*")],
    unnamed: [target("unnamed", "packages/unnamed/index.*", "packages/unnamed/index/index.*")],
    // The dependency has another name than the package at its path.
    "renamed/browser": [target("@demo/lib", "packages/lib/dist/browser.js")],
    aliased: [lib],
    // No package is at the path yet.
    unbuilt: [],
    packed: undefined,
    // The path is outside the repository.
    neighbor: undefined,
    "#card": [target("app", "packages/app/dist/card.json")],
    "@demo/ranged/dist/worker.js?worker": [target("@demo/ranged", "packages/ranged/dist/worker.js")],
    // A path alias can name a file of another package. Whether the fallback is
    // published is unknown until it is installed.
    "alias-only": [target("@demo/lib", "packages/lib/generated/index.ts")],
    "alias-published": [target("@demo/lib", "packages/lib/generated/published.ts")],
    sealed: undefined,
    versionless: undefined,
    // These lead into the package of the importer, to a published package, and
    // out of the repository.
    "alias-own": undefined,
    "alias-config": undefined,
    "alias-installed": undefined,
    "@app/../../../../outside": undefined,
    "@demo/undeclared": [target("@demo/undeclared", "packages/undeclared/dist/index.js")],
    // A nested manifest names the file of a directory import.
    "@demo/ranged/button": [target(
      "@demo/ranged",
      "packages/ranged/button.*",
      "packages/ranged/button/index.*",
      "packages/ranged/dist/button.js",
    )],
    "@demo/ranged/menu": [target(
      "@demo/ranged",
      "packages/ranged/menu.*",
      "packages/ranged/menu/index.*",
      "packages/ranged/menu/nested.*",
      "packages/ranged/menu/nested/index.*",
      "packages/ranged/dist/menu.js",
    )],
    // The paths of one site are cut at 16 KiB, far below the limit of an event line.
    "@demo/lib/many": [target("@demo/lib", ...longOutputs.slice(0, 26).map((output) => `packages/lib/dist/${output}`))],
    "#lib": [lib],
    // One missing condition drops the edge to the located package as well.
    "#partial": [lib],
    "#own": [target("app", "packages/app/dist/own.js")],
    "#fallback": [target("app", "packages/app/dist/own.js")],
    // The server environment has no target, which drops the browser one.
    "#browser": [],
    // The search of the server conditions stops at its depth limit.
    "#deep": [],
    "#a0": [],
    "#cycle": undefined,
    // Only a published package is involved.
    "#published": undefined,
    "#published-again": undefined,
    "#c0": [],
    "#a39": [lib],
    "@demo/lib/nested": [target("@demo/lib", "packages/lib/nested/dist/index.js")],
    "@demo/lib/nested-source": [target("@demo/lib", "packages/lib/dist/server.js")],
    // A main entry outside its package gets no edge, built or not.
    "@demo/outside": [],
    "@demo/unbuilt-outside": [target(
      "@demo/unbuilt-outside",
      "output/gone.js",
      "packages/unbuilt-outside/index.*",
      "packages/unbuilt-outside/index/index.*",
    )],
    // The entry `.` names the directory of the package, not the files beside it.
    "@demo/dotted.root": [target("@demo/dotted.root", "output/root.d.ts", "packages/dotted.root/index.*", "packages/dotted.root/index/index.*")],
    "./missing": undefined,
    published: undefined,
  };
  const sites = events
    .filter((event) => event.site?.evidence[0].kind === "source" && event.site.evidence[0].path === "packages/app/src/main.ts")
    .map((event) => event.site);
  assert.deepEqual(sites.map((site) => site.specifier).sort(), Object.keys(expected).sort());
  for (const site of sites) {
    const packages = expected[site.specifier];
    assert.deepEqual(
      site.evidence[0].properties?.unlocated_targets,
      packages && { packages, files: filesWithoutEdge[site.specifier] ?? [], complete: !incompleteSearches.has(site.specifier) },
      site.specifier,
    );
  }
  const statusOf = (specifier: string) => sites.find((site) => site.specifier === specifier)?.resolution_status;
  assert.equal(statusOf("@demo/ranged"), "candidates");
  assert.equal(statusOf("#published-again"), "unresolved");
  const directoryManifests = events.flatMap(({ edge }) => (
    edge?.evidence.flatMap((item: any) => item.properties?.directory_manifest === true ? [path.posix.dirname(item.path)] : []) ?? []
  ));
  assert.deepEqual(directoryManifests.sort(), ["packages/app/config", "packages/ranged/button", "packages/ranged/menu", "packages/ranged/menu/nested"]);
});

test("external package exports reject private and missing subpaths", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-external-exports-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const packageRoot = path.join(root, "node_modules", "published-package");
  await mkdir(path.join(packageRoot, "dist"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "external-exports",
      version: "1.0.0",
      dependencies: { "published-package": "1.2.3" },
    })),
    writeFile(path.join(root, "index.ts"), [
      'import "published-package/public";',
      'import "published-package/private";',
      'import "published-package/missing";',
    ].join("\n")),
    writeFile(path.join(packageRoot, "package.json"), JSON.stringify({
      name: "published-package",
      version: "1.2.3",
      exports: {
        ".": "./dist/index.js",
        "./public": "./dist/public.js",
        "./missing": "./dist/does-not-exist.js",
      },
    })),
    writeFile(path.join(packageRoot, "dist", "index.js"), "export const root = true;\n"),
    writeFile(path.join(packageRoot, "dist", "public.js"), "export const value = true;\n"),
    writeFile(path.join(packageRoot, "private.js"), "export const secret = true;\n"),
  ]);

  const result = await run("external-exports", root);
  const sites = result.events.filter((event) => event.site?.kind === "side_effect_import").map((event) => event.site);
  const publicSite = sites.find((site) => site.specifier === "published-package/public");
  const privateSite = sites.find((site) => site.specifier === "published-package/private");
  const missingSite = sites.find((site) => site.specifier === "published-package/missing");
  assert.equal(publicSite?.resolution_status, "external");
  assert.equal(publicSite?.precision, "exact");
  assert.equal(privateSite?.resolution_status, "unresolved");
  assert.match(privateSite?.reason ?? "", /package_subpath_not_exported/u);
  assert.equal(missingSite?.resolution_status, "unresolved");
  assert.match(missingSite?.reason ?? "", /package_export_target_not_found/u);
});

test("external subpath resolution is bound to the nearest installed package", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-external-lock-candidates-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const packageRoot = path.join(root, "node_modules", "multi-export");
  await mkdir(path.join(packageRoot, "dist"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "external-lock-candidates",
      dependencies: { "multi-export": "^1.0.0 || ^2.0.0" },
    })),
    writeFile(path.join(root, "package-lock.json"), JSON.stringify({
      name: "external-lock-candidates",
      lockfileVersion: 3,
      packages: {
        "": { name: "external-lock-candidates" },
        "node_modules/multi-export": { version: "1.0.0" },
        "node_modules/nested/node_modules/multi-export": { version: "2.0.0" },
      },
    })),
    writeFile(path.join(root, "index.ts"), 'import "multi-export/public";\nimport "multi-export/private";\n'),
    writeFile(path.join(packageRoot, "package.json"), JSON.stringify({
      name: "multi-export",
      version: "1.0.0",
      exports: { "./public": "./dist/public.js" },
    })),
    writeFile(path.join(packageRoot, "dist", "public.js"), "export const value = true;\n"),
  ]);

  const result = await run("external-lock-candidates", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const sites = result.events.filter((event) => event.site?.kind === "side_effect_import").map((event) => event.site);
  const publicSite = sites.find((site) => site.specifier === "multi-export/public");
  const privateSite = sites.find((site) => site.specifier === "multi-export/private");
  assert.equal(publicSite?.resolution_status, "external");
  assert.deepEqual(publicSite?.target_ids.map((id: string) => nodes.get(id)?.properties.version), ["1.0.0"]);
  assert.equal(privateSite?.resolution_status, "unresolved");
  assert.match(privateSite?.reason ?? "", /package_subpath_not_exported/u);
});

test("workspace package exports do not fall back to private files", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-workspace-exports-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const shared = path.join(root, "packages", "shared");
  await mkdir(path.join(shared, "src"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "workspace-exports",
      workspaces: ["packages/*"],
      dependencies: { "shared-package": "workspace:*" },
    })),
    writeFile(path.join(root, "index.ts"), 'import "shared-package/public";\nimport "shared-package/private";\n'),
    writeFile(path.join(shared, "package.json"), JSON.stringify({
      name: "shared-package",
      version: "1.0.0",
      exports: { "./public": "./src/public.ts" },
    })),
    writeFile(path.join(shared, "src", "public.ts"), "export const value = true;\n"),
    writeFile(path.join(shared, "private.ts"), "export const secret = true;\n"),
  ]);

  const result = await run("workspace-exports", root);
  const sites = result.events.filter((event) => event.site?.kind === "side_effect_import").map((event) => event.site);
  assert.equal(sites.find((site) => site.specifier === "shared-package/public")?.resolution_status, "resolved");
  const privateSite = sites.find((site) => site.specifier === "shared-package/private");
  assert.equal(privateSite?.resolution_status, "unresolved");
  assert.match(privateSite?.reason ?? "", /package_subpath_not_exported/u);
});

test("semantic Node builtins are exact for known prefixed and bare module names only", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-node-builtins-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "node-builtins", version: "1.0.0" })),
    writeFile(path.join(root, "tsconfig.json"), JSON.stringify({
      compilerOptions: { paths: { "node:*": ["src/*"] } },
    })),
    writeFile(path.join(root, "src", "fs.ts"), "export const readFile = 'shadowed';\n"),
    writeFile(path.join(root, "src", "not-a-real-builtin.ts"), "export const nonexistent = 'shadowed';\n"),
    writeFile(path.join(root, "index.ts"), [
      'import { readFile } from "node:fs";',
      'import { join } from "path";',
      'import { readFile as readFilePromise } from "fs/promises";',
      'import { nonexistent } from "node:not-a-real-builtin";',
      'const bareFs = require("fs");',
      "void readFile;",
      "void join;",
      "void readFilePromise;",
      "void bareFs;",
      "void nonexistent;",
      "",
    ].join("\n")),
  ]);

  const result = await run("node-builtins", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const semanticImports = result.events
    .filter((event) => event.site?.kind === "web_import" && event.site.evidence[0]?.kind === "semantic")
    .map((event) => event.site);
  const known = semanticImports.find((site) => site.specifier === "node:fs");
  assert.equal(known?.resolution_status, "external");
  assert.equal(known?.precision, "exact");
  assert.equal(known?.reason, null);
  assert.equal(known?.evidence[0]?.properties.occurrence_kind, "named_import");
  assert.equal(known?.evidence[0]?.properties.imported_name, "readFile");
  const knownTarget = nodes.get(known?.target_ids[0]);
  assert.equal(knownTarget?.kind, "external_system");
  assert.equal(knownTarget?.locator, "external://typescript/node%3Afs");
  assert.deepEqual(knownTarget?.properties.canonical_identity, {
    language: "typescript",
    compiler_version: "7.0.2",
    locator: "node:fs",
  });

  const bareImport = semanticImports.find((site) => site.specifier === "path");
  assert.equal(bareImport?.resolution_status, "external");
  assert.equal(bareImport?.precision, "exact");
  assert.equal(bareImport?.reason, null);
  assert.equal(bareImport?.evidence[0]?.properties.occurrence_kind, "named_import");
  assert.equal(nodes.get(bareImport?.target_ids[0])?.locator, "external://typescript/node%3Apath");

  const bareRequire = semanticImports.find((site) => (
    site.specifier === "fs" && site.evidence[0]?.properties.occurrence_kind === "require_call"
  ));
  assert.equal(bareRequire?.resolution_status, "external");
  assert.equal(bareRequire?.precision, "exact");
  assert.equal(bareRequire?.reason, null);
  assert.equal(nodes.get(bareRequire?.target_ids[0])?.locator, "external://typescript/node%3Afs");
  assert.equal(bareRequire?.target_ids[0], known?.target_ids[0]);

  const bareSubpath = semanticImports.find((site) => site.specifier === "fs/promises");
  assert.equal(bareSubpath?.resolution_status, "external");
  assert.equal(bareSubpath?.precision, "exact");
  assert.equal(bareSubpath?.reason, null);
  assert.equal(nodes.get(bareSubpath?.target_ids[0])?.locator, "external://typescript/node%3Afs%2Fpromises");

  const unknown = semanticImports.find((site) => site.specifier === "node:not-a-real-builtin");
  assert.equal(unknown?.resolution_status, "unresolved");
  assert.equal(unknown?.precision, "heuristic");
  assert.equal(unknown?.reason, "unknown_node_builtin");
  assert.equal(nodes.get(unknown?.target_ids[0])?.kind, "unknown_target");
  assert.notEqual(nodes.get(known?.target_ids[0])?.properties.path, "src/fs.ts");
  assert.notEqual(nodes.get(unknown?.target_ids[0])?.properties.path, "src/not-a-real-builtin.ts");
});

test("semantic package resolution uses TypeScript's neutral Bundler conditions", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-phase-exports-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const packageRoot = path.join(root, "packages", "phase-package");
  await mkdir(path.join(packageRoot, "src"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "phase-exports",
      workspaces: ["packages/*"],
      dependencies: { "phase-package": "workspace:*" },
    })),
    writeFile(path.join(root, "index.ts"), [
      'import type { Branch as BranchType } from "phase-package";',
      'import { Branch as RuntimeBranch } from "phase-package";',
      'import { RuntimeBranch as ImportBranch } from "phase-package/runtime";',
      'const requiredBranch = require("phase-package/runtime");',
      "export interface UsesBranch { readonly branch: BranchType }",
      "export const runtimeBranch = new RuntimeBranch();",
      "export const importBranch = new ImportBranch();",
      "void requiredBranch;",
      "",
    ].join("\n")),
    writeFile(path.join(packageRoot, "package.json"), JSON.stringify({
      name: "phase-package",
      version: "1.0.0",
      exports: {
        ".": {
          types: "./src/types.d.ts",
          browser: "./src/browser.ts",
          node: "./src/node.ts",
          import: "./src/import.ts",
          require: "./src/require.ts",
          default: "./src/default.ts",
        },
        "./runtime": {
          browser: "./src/browser-runtime.ts",
          node: "./src/node-runtime.ts",
          import: "./src/import.ts",
          require: "./src/require.ts",
          default: "./src/default.ts",
        },
      },
    })),
    writeFile(path.join(packageRoot, "src", "types.d.ts"), "export declare class Branch { readonly declared: true }\n"),
    writeFile(path.join(packageRoot, "src", "browser.ts"), "export class Branch { browser = true; }\n"),
    writeFile(path.join(packageRoot, "src", "node.ts"), "export class Branch { node = true; }\n"),
    writeFile(path.join(packageRoot, "src", "browser-runtime.ts"), "export class RuntimeBranch { browser = true; }\n"),
    writeFile(path.join(packageRoot, "src", "node-runtime.ts"), "export class RuntimeBranch { node = true; }\n"),
    writeFile(path.join(packageRoot, "src", "import.ts"), "export class RuntimeBranch { imported = true; }\n"),
    writeFile(path.join(packageRoot, "src", "require.ts"), "export const requiredBranch = 'require';\n"),
    writeFile(path.join(packageRoot, "src", "default.ts"), "export class RuntimeBranch { fallback = true; }\n"),
  ]);

  const result = await run("phase-exports", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const sites = result.events
    .filter((event) => event.site?.kind === "web_import" && event.site.evidence[0]?.kind === "semantic")
    .map((event) => event.site)
    .filter((site) => site.specifier === "phase-package" || site.specifier === "phase-package/runtime");
  const edges = result.events.filter((event) => event.edge?.phase === "semantic").map((event) => event.edge);
  const typeImport = sites.find((site) => (
    site.evidence[0]?.properties.occurrence_kind === "named_import"
    && site.evidence[0]?.properties.imported_name === "Branch"
    && site.evidence[0]?.properties.type_only === true
  ));
  const runtimeImport = sites.find((site) => (
    site.specifier === "phase-package"
    && site.evidence[0]?.properties.occurrence_kind === "named_import"
    && site.evidence[0]?.properties.imported_name === "Branch"
    && site.evidence[0]?.properties.type_only === false
  ));
  const importBranch = sites.find((site) => (
    site.specifier === "phase-package/runtime"
    && site.evidence[0]?.properties.occurrence_kind === "named_import"
    && site.evidence[0]?.properties.imported_name === "RuntimeBranch"
    && site.evidence[0]?.properties.type_only === false
  ));
  const requireImport = sites.find((site) => (
    site.specifier === "phase-package/runtime"
    && site.evidence[0]?.properties.occurrence_kind === "require_call"
  ));
  const targetPath = (targetId: string): string => (
    nodes.get(targetId)?.properties.source_path ?? nodes.get(targetId)?.display_name
  );
  const neutralCondition = {
    op: "all",
    conditions: [
      { op: "eq", key: "mode", value: "production" },
      { op: "in", key: "environment", values: ["browser", "server"] },
    ],
  };
  for (const site of [typeImport, runtimeImport, importBranch, requireImport]) {
    assert.equal(site?.resolution_status, "resolved");
    assert.equal(site?.precision, "exact");
    assert.equal(site?.target_ids.length, 1);
    const linked = edges.filter((edge) => edge.site_id === site?.id);
    assert.equal(linked.length, 1);
    assert.deepEqual(linked[0]?.condition, site?.condition);
    assert.deepEqual(site?.condition, neutralCondition);
    assert.doesNotMatch(JSON.stringify(site?.condition), /package\.exports\.condition/u);
  }
  assert.equal(targetPath(typeImport?.target_ids[0]), "packages/phase-package/src/types.d.ts");
  assert.equal(targetPath(runtimeImport?.target_ids[0]), "packages/phase-package/src/types.d.ts");
  assert.equal(targetPath(importBranch?.target_ids[0]), "packages/phase-package/src/import.ts");
  assert.equal(targetPath(requireImport?.target_ids[0]), "packages/phase-package/src/require.ts");
});

test("overlapping TypeScript paths preserve declaration-order ties within the owning workspace", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-owned-paths-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const packages = ["a", "b"];
  await Promise.all(packages.flatMap((owner) => [
    mkdir(path.join(root, "packages", owner, "src", "special"), { recursive: true }),
    mkdir(path.join(root, "packages", owner, "src", "general"), { recursive: true }),
  ]));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "owned-paths",
      workspaces: ["packages/*"],
    })),
    ...packages.flatMap((owner) => [
      writeFile(path.join(root, "packages", owner, "package.json"), JSON.stringify({
        name: `owned-paths-${owner}`,
        version: "1.0.0",
      })),
      writeFile(path.join(root, "packages", owner, "tsconfig.json"), JSON.stringify({
        compilerOptions: {
          baseUrl: ".",
          paths: {
            "@owned/*ä": ["src/general/*"],
            "@owned/*zä": ["src/special/*"],
          },
        },
      })),
      writeFile(
        path.join(root, "packages", owner, "src", "special", "z.ts"),
        `export interface Selected { readonly owner: '${owner}-special' }\n`,
      ),
      writeFile(
        path.join(root, "packages", owner, "src", "general", "zz.ts"),
        `export interface Selected { readonly owner: '${owner}-general' }\n`,
      ),
    ]),
    writeFile(path.join(root, "packages", "b", "src", "index.ts"), [
      'import type { Selected } from "@owned/zzä";',
      "export interface UsesSelected { readonly selected: Selected }",
      "",
    ].join("\n")),
  ]);

  const result = await run("owned-paths", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const sites = result.events.filter((event) => event.site?.evidence[0]?.kind === "semantic").map((event) => event.site);
  const ownedImport = sites.find((site) => (
    site.kind === "web_import"
    && site.specifier === "@owned/zzä"
    && site.evidence[0]?.properties.occurrence_kind === "named_import"
  ));
  const ownedTypeUse = sites.find((site) => (
    site.kind === "type_use"
    && site.specifier === "Selected"
    && site.evidence[0]?.properties.module_specifier === "@owned/zzä"
  ));
  for (const site of [ownedImport, ownedTypeUse]) {
    assert.equal(site?.resolution_status, "resolved");
    assert.equal(site?.precision, "exact");
    assert.equal(site?.target_ids.length, 1);
    assert.equal(nodes.get(site?.target_ids[0])?.properties.source_path, "packages/b/src/general/zz.ts");
  }
});

test("neutral TypeScript paths fail closed when owners reverse equal-prefix pattern order", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-neutral-path-order-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "a", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "a", "shared"), { recursive: true }),
    mkdir(path.join(root, "packages", "b", "src"), { recursive: true }),
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "neutral-path-order",
      workspaces: ["packages/*"],
    })),
    writeFile(path.join(root, "packages", "a", "package.json"), JSON.stringify({
      name: "neutral-path-order-a",
      version: "1.0.0",
    })),
    writeFile(path.join(root, "packages", "a", "tsconfig.json"), JSON.stringify({
      compilerOptions: {
        paths: {
          "@/*suffix": ["shared/*"],
          "@/*": ["shared/*"],
        },
      },
    })),
    writeFile(path.join(root, "packages", "a", "src", "index.ts"), [
      'import Alias = require("@/valuesuffix");',
      "export type UsesAlias = Alias;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "packages", "a", "shared", "value.ts"), [
      "class Specific { readonly selected = 'specific' }",
      "export = Specific;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "packages", "a", "shared", "valuesuffix.ts"), [
      "class Broad { readonly selected = 'broad' }",
      "export = Broad;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "packages", "b", "package.json"), JSON.stringify({
      name: "neutral-path-order-b",
      version: "1.0.0",
    })),
    writeFile(path.join(root, "packages", "b", "tsconfig.json"), JSON.stringify({
      compilerOptions: {
        paths: {
          "@/*": ["../a/shared/*"],
          "@/*suffix": ["../a/shared/*"],
        },
      },
    })),
    writeFile(path.join(root, "packages", "b", "src", "index.ts"), [
      'import Alias = require("@/valuesuffix");',
      "export type UsesAlias = Alias;",
      "",
    ].join("\n")),
  ]);

  const result = await run("neutral-path-order", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const sites = result.events
    .filter((event) => event.site?.evidence[0]?.kind === "semantic")
    .map((event) => event.site);
  const expectedTargets = new Map([
    ["packages/a/src/index.ts", "packages/a/shared/value.ts"],
    ["packages/b/src/index.ts", "packages/a/shared/valuesuffix.ts"],
  ]);
  for (const [sourcePath, expectedTarget] of expectedTargets) {
    const moduleImport = sites.find((site) => (
      site.kind === "web_import"
      && site.specifier === "@/valuesuffix"
      && site.evidence[0]?.path === sourcePath
      && site.evidence[0]?.properties.occurrence_kind === "import_equals"
    ));
    assert.equal(moduleImport?.resolution_status, "resolved");
    assert.equal(moduleImport?.precision, "exact");
    assert.equal(moduleImport?.target_ids.length, 1);
    assert.equal(nodes.get(moduleImport?.target_ids[0])?.properties.path, expectedTarget);

    const rootTypeUse = sites.find((site) => (
      site.kind === "type_use"
      && site.specifier === "="
      && site.evidence[0]?.path === sourcePath
      && site.evidence[0]?.properties.module_specifier === "@/valuesuffix"
    ));
    assert.equal(rootTypeUse?.resolution_status, "resolved");
    assert.equal(rootTypeUse?.precision, "exact");
    assert.equal(rootTypeUse?.reason, null);
    assert.equal(nodes.get(rootTypeUse?.target_ids[0])?.kind, "type");
    assert.equal(nodes.get(rootTypeUse?.target_ids[0])?.properties.source_path, expectedTarget);
  }
  const unresolvedCompilerPaths = result.events
    .filter((event) => (
      event.diagnostic?.code === "web.typescript_semantic_scaffold_diagnostic"
      && /TS2307.*@\/valuesuffix/u.test(event.diagnostic.message)
    ))
    .map((event) => event.diagnostic.path)
    .sort();
  assert.deepEqual(unresolvedCompilerPaths, ["packages/a/src/index.ts", "packages/b/src/index.ts"]);
});

test("workspace hints overlapping owner aliases stay out of the neutral import-equals program", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-path-workspace-overlap-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "a", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "a", "local"), { recursive: true }),
    mkdir(path.join(root, "packages", "b", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "shared"), { recursive: true }),
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "path-workspace-overlap",
      workspaces: ["packages/*"],
    })),
    writeFile(path.join(root, "packages", "a", "package.json"), JSON.stringify({
      name: "path-workspace-overlap-a",
      version: "1.0.0",
      dependencies: { shared: "workspace:*" },
    })),
    writeFile(path.join(root, "packages", "a", "tsconfig.json"), JSON.stringify({
      compilerOptions: { paths: { "*": ["./local/*"] } },
    })),
    writeFile(path.join(root, "packages", "a", "src", "index.ts"), [
      'import Shared = require("shared");',
      "export type UsesShared = Shared;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "packages", "a", "local", "shared.ts"), [
      "class LocalShared { readonly owner = 'local' }",
      "export = LocalShared;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "packages", "b", "package.json"), JSON.stringify({
      name: "path-workspace-overlap-b",
      version: "1.0.0",
      dependencies: { shared: "workspace:*" },
    })),
    writeFile(path.join(root, "packages", "b", "src", "index.ts"), [
      'import Shared = require("shared");',
      "export type UsesShared = Shared;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "packages", "shared", "package.json"), JSON.stringify({
      name: "shared",
      version: "1.0.0",
      exports: "./index.ts",
    })),
    writeFile(path.join(root, "packages", "shared", "index.ts"), [
      "class WorkspaceShared { readonly owner = 'workspace' }",
      "export = WorkspaceShared;",
      "",
    ].join("\n")),
  ]);

  const result = await run("path-workspace-overlap", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const sites = result.events
    .filter((event) => event.site?.evidence[0]?.kind === "semantic")
    .map((event) => event.site);
  const expectedTargets = new Map([
    ["packages/a/src/index.ts", "packages/a/local/shared.ts"],
    ["packages/b/src/index.ts", "packages/shared/index.ts"],
  ]);
  for (const [sourcePath, expectedTarget] of expectedTargets) {
    const moduleImport = sites.find((site) => (
      site.kind === "web_import"
      && site.specifier === "shared"
      && site.evidence[0]?.path === sourcePath
      && site.evidence[0]?.properties.occurrence_kind === "import_equals"
    ));
    assert.equal(moduleImport?.resolution_status, "resolved");
    assert.equal(moduleImport?.precision, "exact");
    assert.equal(nodes.get(moduleImport?.target_ids[0])?.properties.path, expectedTarget);
    const rootTypeUse = sites.find((site) => (
      site.kind === "type_use"
      && site.specifier === "="
      && site.evidence[0]?.path === sourcePath
      && site.evidence[0]?.properties.module_specifier === "shared"
    ));
    assert.equal(rootTypeUse?.resolution_status, "resolved");
    assert.equal(rootTypeUse?.precision, "exact");
    assert.equal(rootTypeUse?.reason, null);
    assert.equal(nodes.get(rootTypeUse?.target_ids[0])?.kind, "type");
    assert.equal(nodes.get(rootTypeUse?.target_ids[0])?.properties.source_path, expectedTarget);
  }
  const unresolvedCompilerPaths = result.events
    .filter((event) => (
      event.diagnostic?.code === "web.typescript_semantic_scaffold_diagnostic"
      && /TS2307.*shared/u.test(event.diagnostic.message)
    ))
    .map((event) => event.diagnostic.path)
    .sort();
  assert.deepEqual(unresolvedCompilerPaths, ["packages/a/src/index.ts", "packages/b/src/index.ts"]);
});

test("phase-specific workspace type exports stay out of the neutral import-equals program", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-workspace-phase-hint-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "consumer", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "phase-split"), { recursive: true }),
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "workspace-phase-hint",
      workspaces: ["packages/*"],
    })),
    writeFile(path.join(root, "packages", "consumer", "package.json"), JSON.stringify({
      name: "workspace-phase-consumer",
      version: "1.0.0",
      dependencies: { "phase-split": "workspace:*" },
    })),
    writeFile(path.join(root, "packages", "consumer", "src", "index.ts"), [
      'import Phase = require("phase-split");',
      "export type UsesPhase = Phase;",
      "export type UsesMember = Phase.Member;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "packages", "phase-split", "package.json"), JSON.stringify({
      name: "phase-split",
      version: "1.0.0",
      exports: {
        import: { types: "./import.ts", default: "./import.ts" },
        require: { types: "./require.ts", default: "./require.ts" },
      },
    })),
    writeFile(path.join(root, "packages", "phase-split", "import.ts"), [
      "class ImportPhase { readonly phase = 'import' }",
      "namespace ImportPhase { export interface Member { readonly phase: 'import' } }",
      "export = ImportPhase;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "packages", "phase-split", "require.ts"), [
      "class RequirePhase { readonly phase = 'require' }",
      "namespace RequirePhase { export interface Member { readonly phase: 'require' } }",
      "export = RequirePhase;",
      "",
    ].join("\n")),
  ]);

  const result = await run("workspace-phase-hint", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const sites = result.events
    .filter((event) => event.site?.evidence[0]?.kind === "semantic")
    .map((event) => event.site);
  const moduleImport = sites.find((site) => (
    site.kind === "web_import"
    && site.specifier === "phase-split"
    && site.evidence[0]?.properties.occurrence_kind === "import_equals"
  ));
  assert.equal(moduleImport?.resolution_status, "resolved");
  assert.equal(moduleImport?.precision, "exact");
  assert.equal(nodes.get(moduleImport?.target_ids[0])?.properties.path, "packages/phase-split/require.ts");
  const rootTypeUse = sites.find((site) => (
    site.kind === "type_use"
    && site.specifier === "="
    && site.evidence[0]?.properties.module_specifier === "phase-split"
  ));
  assert.equal(rootTypeUse?.resolution_status, "resolved");
  assert.equal(rootTypeUse?.precision, "exact");
  assert.equal(rootTypeUse?.reason, null);
  assert.equal(nodes.get(rootTypeUse?.target_ids[0])?.kind, "type");
  assert.equal(nodes.get(rootTypeUse?.target_ids[0])?.properties.source_path, "packages/phase-split/require.ts");
  const qualifiedTypeUse = sites.find((site) => (
    site.kind === "type_use"
    && site.specifier === "Member"
    && site.evidence[0]?.properties.module_specifier === "phase-split"
  ));
  assert.equal(qualifiedTypeUse?.resolution_status, "resolved");
  assert.equal(qualifiedTypeUse?.precision, "exact");
  assert.equal(qualifiedTypeUse?.reason, null);
  assert.ok(!Object.hasOwn(qualifiedTypeUse?.evidence[0]?.properties ?? {}, "resolution_mode"));
  assert.equal(nodes.get(qualifiedTypeUse?.target_ids[0])?.kind, "type");
  assert.equal(nodes.get(qualifiedTypeUse?.target_ids[0])?.display_name, "Member");
  assert.equal(nodes.get(qualifiedTypeUse?.target_ids[0])?.properties.source_path, "packages/phase-split/require.ts");
  assert.ok(result.events.some((event) => (
    event.diagnostic?.code === "web.typescript_semantic_scaffold_diagnostic"
    && event.diagnostic.path === "packages/consumer/src/index.ts"
    && /TS2307.*phase-split/u.test(event.diagnostic.message)
  )));
});

test("export-equals object properties and forwarding aliases retain exact qualified type proof", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-export-equals-properties-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "export-equals-properties",
      version: "1.0.0",
    })),
    writeFile(path.join(root, "src", "api.ts"), [
      "class PropertyMember { readonly value = 1 }",
      "const API = { PropertyMember };",
      "export = API;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "src", "bridge.ts"), [
      'import API = require("./api");',
      "export = API;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "src", "factory.ts"), [
      "class FactoryMember { readonly value = 2 }",
      "function makeAPI() { return { FactoryMember }; }",
      "export = makeAPI();",
      "",
    ].join("\n")),
    writeFile(path.join(root, "src", "wrapped.ts"), [
      "class Wrapped { readonly value = 3 }",
      "export = (Wrapped);",
      "",
    ].join("\n")),
    writeFile(path.join(root, "src", "consumer.ts"), [
      'import Direct = require("./api");',
      'import Forwarded = require("./bridge");',
      'import Factory = require("./factory");',
      'import Wrapped = require("./wrapped");',
      "export type DirectUse = typeof Direct.PropertyMember;",
      "export type ForwardedUse = typeof Forwarded.PropertyMember;",
      "export type FactoryUse = typeof Factory.FactoryMember;",
      "export type WrappedUse = Wrapped;",
      "",
    ].join("\n")),
  ]);

  const result = await run("export-equals-properties", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const propertyUses = result.events
    .filter((event) => (
      event.site?.kind === "type_use"
      && event.site.specifier === "PropertyMember"
      && event.site.evidence[0]?.path === "src/consumer.ts"
    ))
    .map((event) => event.site);
  assert.equal(propertyUses.length, 2, JSON.stringify(propertyUses));
  for (const site of propertyUses) {
    assert.equal(site.resolution_status, "resolved");
    assert.equal(site.precision, "exact");
    assert.equal(site.reason, null);
    assert.equal(site.target_ids.length, 1);
    assert.equal(nodes.get(site.target_ids[0])?.kind, "type");
    assert.equal(nodes.get(site.target_ids[0])?.display_name, "PropertyMember");
    assert.equal(nodes.get(site.target_ids[0])?.properties.source_path, "src/api.ts");
    assert.ok(!Object.hasOwn(site.evidence[0]?.properties ?? {}, "resolution_mode"));
    assert.ok(!Object.hasOwn(site.evidence[0]?.properties ?? {}, "binding_origin"));
  }
  const factoryUse = result.events.find((event) => (
    event.site?.kind === "type_use"
    && event.site.specifier === "FactoryMember"
    && event.site.evidence[0]?.path === "src/consumer.ts"
  ))?.site;
  assert.equal(factoryUse?.resolution_status, "resolved");
  assert.equal(factoryUse?.precision, "exact");
  assert.equal(factoryUse?.reason, null);
  assert.equal(factoryUse?.target_ids.length, 1);
  assert.equal(nodes.get(factoryUse?.target_ids[0])?.kind, "type");
  assert.equal(nodes.get(factoryUse?.target_ids[0])?.display_name, "FactoryMember");
  assert.equal(nodes.get(factoryUse?.target_ids[0])?.properties.source_path, "src/factory.ts");
  const wrappedUse = result.events.find((event) => (
    event.site?.kind === "type_use"
    && event.site.specifier === "="
    && event.site.evidence[0]?.properties.module_specifier === "./wrapped"
  ))?.site;
  assert.equal(wrappedUse?.resolution_status, "resolved");
  assert.equal(wrappedUse?.precision, "exact");
  assert.equal(wrappedUse?.reason, null);
  assert.equal(wrappedUse?.target_ids.length, 1);
  assert.equal(nodes.get(wrappedUse?.target_ids[0])?.kind, "type");
  assert.equal(nodes.get(wrappedUse?.target_ids[0])?.display_name, "Wrapped");
  assert.equal(nodes.get(wrappedUse?.target_ids[0])?.properties.source_path, "src/wrapped.ts");
});

test("foreign-owner JSDoc requests prevent owner alias exact hints", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-foreign-jsdoc-alias-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "a", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "b", "src"), { recursive: true }),
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "foreign-jsdoc-alias",
      private: true,
      packageManager: "npm@11.0.0",
      workspaces: ["packages/*"],
    })),
    writeFile(path.join(root, "package-lock.json"), JSON.stringify({
      name: "foreign-jsdoc-alias",
      lockfileVersion: 3,
      packages: {
        "": { name: "foreign-jsdoc-alias" },
        "node_modules/@private/value": { version: "1.0.0" },
      },
    })),
    writeFile(path.join(root, "packages", "a", "package.json"), JSON.stringify({
      name: "foreign-jsdoc-alias-a",
      version: "1.0.0",
    })),
    writeFile(path.join(root, "packages", "a", "tsconfig.json"), JSON.stringify({
      compilerOptions: { paths: { "@private/*": ["src/*"] } },
    })),
    writeFile(path.join(root, "packages", "a", "src", "index.ts"), [
      'import type { Value } from "@private/value";',
      "export type LocalUse = Value;",
      "",
    ].join("\n")),
    writeFile(
      path.join(root, "packages", "a", "src", "value.ts"),
      "export interface Value { readonly owner: 'a' }\n",
    ),
    writeFile(path.join(root, "packages", "b", "package.json"), JSON.stringify({
      name: "foreign-jsdoc-alias-b",
      version: "1.0.0",
      dependencies: { "@private/value": "1.0.0" },
    })),
    writeFile(path.join(root, "packages", "b", "src", "index.js"), [
      "// @ts-check",
      '/** @type {import("@private/value").Value} */',
      "export const foreign = {};",
      "",
    ].join("\n")),
  ]);

  const result = await run("foreign-jsdoc-alias", root);
  const unresolvedCompilerPaths = result.events
    .filter((event) => (
      event.diagnostic?.code === "web.typescript_semantic_scaffold_diagnostic"
      && /TS2307.*@private\/value/u.test(event.diagnostic.message)
    ))
    .map((event) => event.diagnostic.path)
    .sort();
  assert.deepEqual(unresolvedCompilerPaths, ["packages/a/src/index.ts", "packages/b/src/index.js"]);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const foreignTypeUse = result.events
    .filter((event) => event.site?.kind === "type_use" && event.site.evidence[0]?.kind === "semantic")
    .map((event) => event.site)
    .find((site) => (
      site.evidence[0]?.path === "packages/b/src/index.js"
      && site.evidence[0]?.properties.module_specifier === "@private/value"
  ));
  assert.equal(foreignTypeUse?.resolution_status, "external");
  assert.ok(foreignTypeUse?.precision === "exact" || foreignTypeUse?.precision === "heuristic");
  assert.equal(nodes.get(foreignTypeUse?.target_ids[0])?.kind, "external_system");
  assert.match(JSON.stringify(nodes.get(foreignTypeUse?.target_ids[0])), /1\.0\.0/u);
  assert.notEqual(nodes.get(foreignTypeUse?.target_ids[0])?.properties.source_path, "packages/a/src/value.ts");
});

test("a package-scoped TypeScript path cannot resolve imports from a different workspace", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-path-isolation-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    mkdir(path.join(root, "packages", "a", "src"), { recursive: true }),
    mkdir(path.join(root, "packages", "b", "src"), { recursive: true }),
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "worker-path-isolation",
      workspaces: ["packages/*"],
    })),
    writeFile(path.join(root, "packages", "a", "package.json"), JSON.stringify({
      name: "worker-path-isolation-a",
      version: "1.0.0",
    })),
    writeFile(path.join(root, "packages", "a", "tsconfig.json"), JSON.stringify({
      compilerOptions: { paths: { "@private/*": ["src/*"] } },
    })),
    writeFile(
      path.join(root, "packages", "a", "src", "private.ts"),
      "export interface PrivateType { readonly owner: 'a' }\n",
    ),
    writeFile(path.join(root, "packages", "b", "package.json"), JSON.stringify({
      name: "worker-path-isolation-b",
      version: "1.0.0",
      dependencies: { "@private/private": "1.0.0" },
    })),
    writeFile(path.join(root, "packages", "b", "src", "index.ts"), [
      'import type { PrivateType } from "@private/private";',
      "export interface UsesPrivate { readonly value: PrivateType }",
      "",
    ].join("\n")),
  ]);

  const result = await run("path-isolation", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const sites = result.events
    .filter((event) => event.site?.evidence[0]?.kind === "semantic")
    .map((event) => event.site);
  const foreignSites = sites.filter((site) => (
    site.specifier === "@private/private"
    || site.evidence[0]?.properties.module_specifier === "@private/private"
  ));
  assert.ok(foreignSites.some((site) => (
    site.kind === "web_import"
    && site.evidence[0]?.properties.occurrence_kind === "named_import"
  )));
  for (const site of foreignSites) {
    assert.equal(site.resolution_status, "external");
    assert.equal(site.target_ids.length, 1);
    assert.equal(nodes.get(site.target_ids[0])?.kind, "external_system");
    assert.notEqual(nodes.get(site.target_ids[0])?.properties.source_path, "packages/a/src/private.ts");
  }
});

test("a hyphenated name in a JSDoc tag keeps the TypeScript semantic graph", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-jsdoc-hyphen-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "jsdoc-hyphen", version: "1.0.0" })),
    writeFile(path.join(root, "button.ts"), "/** @see aria-pressed */\nexport function press(): void {}\n"),
    writeFile(path.join(root, "index.ts"), 'import { press } from "./button";\npress();\n'),
  ]);

  const { events } = await run("jsdoc-hyphen", root);
  assert.deepEqual(events.flatMap((event) => event.diagnostic?.code ?? []).filter((code) => code.endsWith("_discarded")), []);
  const calls = events.filter((event) => event.site?.kind === "call").map((event) => event.site);
  assert.deepEqual(calls.map((site) => [site.specifier, site.resolution_status]), [["press", "resolved"]]);
});

test("quoted star and equals exports and binding-scheme modules survive semantic refinement", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-quoted-bindings-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "quoted-bindings",
      version: "1.0.0",
    })),
    writeFile(path.join(root, "dep.ts"), [
      "interface StarType { readonly star: true }",
      "interface EqualsType { readonly equals: true }",
      'export { StarType as "*", EqualsType as "=" };',
      "",
    ].join("\n")),
    writeFile(path.join(root, "index.ts"), [
      'import type { "*" as LocalStar, "=" as LocalEquals } from "./dep";',
      'export type { "*" as ForwardStar, "=" as ForwardEquals } from "./dep";',
      'import \'binding:["pkg","X"]\';',
      "export interface UsesQuoted { readonly star: LocalStar; readonly equals: LocalEquals }",
      "",
    ].join("\n")),
  ]);

  const result = await run("quoted-bindings", root);
  const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
  assert.equal(profile?.properties.typescript_definition_graph_status, "ready");
  assert.ok(!result.events.some((event) => event.diagnostic?.code === "web.typescript_semantic_delta_discarded"));
  const sites = result.events
    .filter((event) => event.site?.evidence[0]?.kind === "semantic")
    .map((event) => event.site);
  for (const remoteName of ["*", "="]) {
    const quotedImport = sites.find((site) => (
      site.kind === "web_import"
      && site.evidence[0]?.properties.occurrence_kind === "named_import"
      && site.evidence[0]?.properties.imported_name === remoteName
    ));
    assert.equal(quotedImport?.resolution_status, "resolved");
    assert.equal(quotedImport?.precision, "exact");
    const quotedReexport = sites.find((site) => (
      site.kind === "web_reexport"
      && site.evidence[0]?.properties.occurrence_kind === "named_reexport"
      && site.evidence[0]?.properties.imported_name === remoteName
    ));
    assert.equal(quotedReexport?.resolution_status, "resolved");
    assert.equal(quotedReexport?.precision, "exact");
    const quotedUse = sites.find((site) => (
      site.kind === "type_use"
      && site.evidence[0]?.properties.imported_name === remoteName
    ));
    assert.equal(quotedUse?.resolution_status, "resolved");
    assert.equal(quotedUse?.precision, "exact");
    assert.ok(!Object.hasOwn(quotedUse?.evidence[0]?.properties ?? {}, "resolution_mode"));
  }
  const bindingScheme = sites.find((site) => (
    site.kind === "web_import"
    && site.specifier === 'binding:["pkg","X"]'
    && site.evidence[0]?.properties.occurrence_kind === "side_effect_import"
  ));
  assert.equal(bindingScheme?.evidence[0]?.properties.module_specifier, 'binding:["pkg","X"]');
  assert.equal(bindingScheme?.resolution_status, "unresolved");
  assert.equal(bindingScheme?.reason, "virtual_module_unresolved");
});

test("calls on long expressions keep the TypeScript semantic graph and separate bounded targets", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-long-calls-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const maxChars = 2_048;
  const prefix = "typescript:stdlib:";
  const digestLength = "…sha256:".length + 64;
  const emoji = "\u{1f600}";
  const joinOf = (length: number): string => `["${"x".repeat(length - '[""].join'.length)}"].join`;
  const longestUncut = joinOf(maxChars - prefix.length);
  const oneCharOver = joinOf(maxChars - prefix.length + 1);
  const sameStart = `${oneCharOver.slice(0, -".join".length)}.concat`;
  // The limits fall inside the emoji: for the specifier here, and for the target of the next one.
  const cutInSpecifier = `["${"x".repeat(maxChars - 3)}${emoji}"].join`;
  const cutInTarget = `["${"x".repeat(maxChars - digestLength - prefix.length - 3)}${emoji}${"x".repeat(digestLength)}"].join`;
  const callees = [longestUncut, oneCharOver, sameStart, cutInSpecifier, cutInTarget];
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "long-calls", version: "1.0.0" })),
    writeFile(path.join(root, "text.ts"), callees
      .map((callee, index) => `export const text${index} = ${callee}("");\n`).join("")),
  ]);

  const { events } = await run("long-calls", root);
  assert.deepEqual(events.flatMap((event) => event.diagnostic?.code ?? []).filter((code) => code.endsWith("_discarded")), []);
  const names = new Map(events.filter((event) => event.node).map((event) => [event.node.id, event.node.display_name]));
  const calls = events.filter((event) => event.site?.kind === "call").map((event) => event.site)
    .sort((left, right) => left.evidence[0].start_line - right.evidence[0].start_line);
  assert.deepEqual(calls.map((site) => site.specifier), [
    longestUncut,
    oneCharOver,
    sameStart,
    `${cutInSpecifier.slice(0, maxChars - 1)}\ufffd`,
    cutInTarget.slice(0, maxChars),
  ]);

  const targets: string[] = calls.map((site) => names.get(site.target_ids[0]));
  assert.equal(new Set(targets).size, callees.length);
  assert.equal(targets[0], `${prefix}${longestUncut}`);
  for (const target of targets.slice(1)) {
    assert.equal(target.length, maxChars);
    assert.match(target.slice(-digestLength), /^…sha256:[0-9a-f]{64}$/u);
  }
  assert.ok(targets[4]!.slice(0, -digestLength).endsWith("x\ufffd"));
});

test("imports of specifiers over the limit keep the TypeScript semantic graph and stay apart", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-long-specifiers-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const url = `data:text/javascript,${"x".repeat(3_000)}`;
  const detour = `./${"own/../".repeat(600)}dep`;
  await mkdir(path.join(root, "own"));
  const lines: Array<[source: string, kind: string, written: string]> = [
    [`import first from "${url}1";`, "web_import", `${url}1`],
    [`import { named } from "${url}2";`, "web_import", `${url}2`],
    [`import * as all from "${url}3";`, "web_import", `${url}3`],
    [`import "${url}4";`, "web_import", `${url}4`],
    [`export { again } from "${url}5";`, "web_reexport", `${url}5`],
    [`export * from "${url}6";`, "web_reexport", `${url}6`],
    [`export * as scope from "${url}7";`, "web_reexport", `${url}7`],
    [`export type Imported = import("${url}8").Name;`, "web_import", `${url}8`],
    [`export const lazy = () => import("${url}9");`, "web_import", `${url}9`],
    [`export const computed = () => import("${url}10" + value);`, "web_import", `"${url}10" + value`],
    [`import { value as far } from "${detour}";`, "web_import", detour],
    [`/** @import { Doc } from "${url}12" */`, "web_import", `${url}12`],
    [`import old = require("${url}13");`, "web_import", `${url}13`],
    [`export const loaded = require("${url}14");`, "web_import", `${url}14`],
    [`import { value as aliased } from "@app/${detour.slice(2)}";`, "web_import", `@app/${detour.slice(2)}`],
    [`import bare from "data:,${"x".repeat(3_000)}";`, "web_import", `data:,${"x".repeat(3_000)}`],
  ];
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "long-specifiers", version: "1.0.0" })),
    writeFile(path.join(root, "tsconfig.json"), JSON.stringify({ compilerOptions: { paths: { "@app/*": ["./*"] } } })),
    writeFile(path.join(root, "own/kept.ts"), "export const kept = 1;\n"),
    writeFile(path.join(root, "dep.ts"), "export const value = 1;\nexport function read(): number { return value; }\n"),
    writeFile(path.join(root, "near.ts"), 'import { read } from "./dep";\nexport const result = read();\n'),
    writeFile(path.join(root, "long.ts"), `${lines.map(([source]) => source).join("\n")}\nimport { value } from "./dep";\nfirst(named, all, far, old, aliased, bare());\n`),
  ]);

  const { events } = await run("long-specifiers", root);
  assert.deepEqual(events.flatMap((event) => event.diagnostic?.code ?? []).filter((code) => code.endsWith("_discarded")), []);
  const sites = events.flatMap((event) => event.site ?? []);
  const siteOn = (file: string, line: number, kind: string) => {
    const found = sites.find((site) => site.kind === kind && site.evidence[0].path === file && site.evidence[0].start_line === line);
    assert.ok(found, `${kind} in ${file}:${line}`);
    return found;
  };
  const recorded = lines.map(([, kind, written], index) => {
    const site = siteOn("long.ts", index + 1, kind);
    assert.equal(site.specifier.length, 2_048);
    assert.match(site.specifier, /…sha256:[0-9a-f]{64}$/u);
    assert.ok(written.startsWith(site.specifier.slice(0, -"…sha256:".length - 64)));
    assert.equal(site.evidence[0].properties.module_specifier, site.specifier);
    return site;
  });
  assert.equal(new Set(recorded.map((site) => site.specifier)).size, lines.length);
  // An import still leads to the file that its whole specifier names.
  for (const line of [11, 15]) assert.equal(siteOn("long.ts", line, "web_import").resolution_status, "resolved");
  assert.equal(siteOn("near.ts", 2, "call").resolution_status, "resolved");
});

test("qualified namespace and import-type references resolve the same canonical nested type", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-qualified-types-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "qualified-types", version: "1.0.0" })),
    writeFile(path.join(root, "models.ts"), [
      "export namespace Nested {",
      "  export interface User { readonly id: string }",
      "}",
      "",
    ].join("\n")),
    writeFile(path.join(root, "index.ts"), [
      'import type * as Models from "./models";',
      "export interface NamespaceUse { readonly user: Models.Nested.User }",
      "export interface ImportTypeUse { readonly user: import('./models').Nested.User }",
      "",
    ].join("\n")),
  ]);

  const result = await run("qualified-types", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const userSites = result.events
    .filter((event) => (
      event.site?.kind === "type_use"
      && event.site.evidence[0]?.kind === "semantic"
      && event.site.specifier === "User"
      && event.site.evidence[0]?.properties.module_specifier === "./models"
      && event.site.evidence[0]?.properties.imported_name === "User"
    ))
    .map((event) => event.site)
    .sort((left, right) => left.evidence[0].start_line - right.evidence[0].start_line);
  assert.equal(userSites.length, 2);
  assert.deepEqual(userSites.map((site) => site.evidence[0].start_line), [2, 3]);
  assert.ok(userSites.every((site) => (
    site.resolution_status === "resolved"
    && site.precision === "exact"
    && site.reason === null
    && site.target_ids.length === 1
  )));
  assert.equal(userSites[0]?.target_ids[0], userSites[1]?.target_ids[0]);
  const userType = nodes.get(userSites[0]?.target_ids[0]);
  assert.equal(userType?.kind, "type");
  assert.equal(userType?.display_name, "User");
  assert.equal(userType?.properties.source_path, "models.ts");
});

test("TypeScript paths replacements retain declaration-order fallback semantics", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-path-order-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "path-order", version: "1.0.0" })),
    writeFile(path.join(root, "tsconfig.json"), JSON.stringify({
      compilerOptions: {
        baseUrl: ".",
        paths: { "@pick": ["src/z-first.ts", "src/a-second.ts"] },
      },
    })),
    writeFile(path.join(root, "index.ts"), [
      'import type { Picked } from "@pick";',
      "export interface UsesPicked { readonly value: Picked }",
      "",
    ].join("\n")),
    writeFile(path.join(root, "src", "z-first.ts"), "export interface Picked { readonly selected: 'first' }\n"),
    writeFile(path.join(root, "src", "a-second.ts"), "export interface Picked { readonly selected: 'second' }\n"),
  ]);

  const result = await run("path-order", root);
  const nodes = new Map(result.events.filter((event) => event.node).map((event) => [event.node.id, event.node]));
  const site = result.events
    .filter((event) => event.site?.kind === "web_import" && event.site.evidence[0]?.kind === "semantic")
    .map((event) => event.site)
    .find((candidate) => candidate.specifier === "@pick");
  assert.equal(site?.resolution_status, "resolved");
  assert.equal(site?.precision, "exact");
  assert.equal(nodes.get(site?.target_ids[0])?.properties.source_path, "src/z-first.ts");
});

test("Next intercepting routes move to parent/root and root special files become sites", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-next-routes-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files = [
    "src/app/feed/@modal/(..)photo/page.tsx",
    "src/app/a/b/@modal/(..)(..)deep/page.tsx",
    "src/app/a/b/@modal/(...)root/page.tsx",
    "src/app/default-mdx/page.mdx",
    "src/proxy.ts",
    "src/instrumentation.ts",
    // Next reads this name only from `src` here, because the routers are there.
    "instrumentation.js",
  ];
  await Promise.all(files.map((file) => mkdir(path.dirname(path.join(root, file)), { recursive: true })));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "next-routes", dependencies: { next: "16.2.10" } })),
    ...files.map((file) => writeFile(path.join(root, file), "export const value = true;\n")),
  ]);

  const result = await run("next-routes", root);
  const nodes = result.events.filter((event) => event.node).map((event) => event.node);
  const routePatterns = nodes.filter((node) => node.kind === "route").map((node) => node.properties.pattern);
  assert.ok(routePatterns.includes("/photo"));
  assert.ok(routePatterns.includes("/deep"));
  assert.ok(routePatterns.includes("/root"));
  assert.ok(!routePatterns.includes("/default-mdx"));
  assert.ok(!routePatterns.includes("/feed/photo"));
  const nodeById = new Map(nodes.map((node) => [node.id, node]));
  const routeSites = result.events.filter((event) => event.site?.kind === "route_entry").map((event) => event.site);
  assert.ok(routeSites.some((site) => site.specifier === "/_next/special/proxy" && nodeById.get(site.source)?.display_name === "src/proxy.ts"));
  assert.ok(routeSites.some((site) => site.specifier === "/_next/special/instrumentation" && nodeById.get(site.source)?.display_name === "src/instrumentation.ts"));
  assert.ok(!routeSites.some((site) => nodeById.get(site.source)?.display_name === "instrumentation.js"));
});

test("Next compound pageExtensions remove the full suffix in App and Pages routes", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-next-page-extensions-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files = [
    "pages/about.page.tsx",
    "pages/plain.custom",
    "pages/ignored.tsx",
    "app/dashboard/page.page.tsx",
    "app/settings/page.custom",
    "app/ignored/page.tsx",
    "middleware.page.tsx",
    "proxy.custom",
    "instrumentation.ts",
  ];
  await Promise.all(files.map((file) => mkdir(path.dirname(path.join(root, file)), { recursive: true })));
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "next-page-extensions", dependencies: { next: "16.2.10" } })),
    writeFile(path.join(root, "next.config.mjs"), "export default { pageExtensions: ['page.tsx', 'custom'] };\n"),
    ...files.map((file) => writeFile(path.join(root, file), "export default function Page() { return null; }\n")),
  ]);

  const result = await run("next-page-extensions", root);
  const patterns = result.events
    .filter((event) => event.node?.kind === "route")
    .map((event) => event.node.properties.pattern);
  const message = patterns.join(", ");
  for (const expected of ["/about", "/plain", "/dashboard", "/settings"]) assert.ok(patterns.includes(expected), message);
  assert.ok(!patterns.includes("/about.page"), message);
  assert.ok(!patterns.includes("/ignored"), message);
  assert.ok(patterns.includes("/_next/special/middleware"), message);
  assert.ok(patterns.includes("/_next/special/proxy"), message);
  assert.ok(!patterns.includes("/_next/special/instrumentation"), message);
  const unsupportedPaths = ["app/settings/page.custom", "pages/plain.custom", "proxy.custom"];
  for (const unsupportedPath of unsupportedPaths) {
    const ledger = result.events.find((event) => event.event === "file_completed" && event.path === unsupportedPath);
    assert.equal(ledger?.skipped, true, unsupportedPath);
    assert.equal(ledger?.skipped_sites, 1, unsupportedPath);
    assert.equal(ledger?.discovered_sites, ledger?.emitted_sites + ledger?.skipped_sites, unsupportedPath);
    assert.ok(result.events.some((event) => (
      event.diagnostic?.code === "web.unsupported_file_kind" && event.diagnostic?.path === unsupportedPath
    )), unsupportedPath);
  }
  assert.equal(result.events.at(-1)?.coverage.files_skipped, unsupportedPaths.length);
  assert.equal(result.events.at(-1)?.coverage.unsupported_syntax, 0);
  assert.deepEqual(result.events.at(-1)?.coverage.completeness, []);
  assert.ok(!result.events.some((event) => event.site?.kind === "unsupported_route_source"));
});

test("Next Pages Router API routes resolve their default export handler", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-next-api-route-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files: Record<string, string> = {
    "package.json": JSON.stringify({ name: "next-api", dependencies: { next: "16.5.3" } }),
    "pages/api/hello.js": "export default function handler(req, res) { res.status(200).json({ ok: true }); }\n",
    "pages/api/named.js": "export function GET() {}\nexport default function named(req, res) { res.end(); }\n",
    "pages/api/renamed.js": "function renamed(req, res) { res.end(); }\nexport { renamed as default };\n",
    "pages/api/service.js": "class Service { service() {} }\nconst service = () => new Service().service();\nexport default service;\n",
    "pages/api/job.js": "export default function job() { class Job { run() {} } new Job().run(); }\n",
    "pages/api/anonymous.js": "export default async () => { class Task { start() {} } new Task().start(); };\n",
    "pages/api/class.js": "export default class Service { handle() {} }\n",
    "pages/api/typed.ts": "function typed() {}\nexport default (typed as Function) satisfies Function;\n",
    "pages/api/shared.js": "export { default } from \"../../server/shared\";\n",
    "server/shared.js": "\n\n\nexport default function shared(req, res) { res.end(); }\n",
    "app/api/alias/route.js": "function handle() {}\nexport { handle as PUT };\n",
    "app/api/ok/route.js": "export async function GET() { return Response.json({ ok: true }); }\nexport default function ignored() {}\n",
  };
  for (const [file, source] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, file)), { recursive: true });
    await writeFile(path.join(root, file), source);
  }

  const { events } = await run("next-api-route", root);
  const names = new Map(events.filter((event) => event.node).map((event) => [event.node.id, event.node.display_name]));
  const edges = events
    .filter((event) => event.edge?.phase === "semantic" && ["renders", "route_entry"].includes(event.edge.kind))
    .map((event) => event.edge);
  assert.deepEqual(edges.map((edge) => `${edge.kind} ${names.get(edge.source)} -> ${names.get(edge.target)}`).sort(), [
    "renders next:app:route:/api/alias -> handle",
    "renders next:app:route:/api/ok -> GET",
    "renders next:pages:api-route:/api/hello -> handler",
    "renders next:pages:api-route:/api/job -> job",
    "renders next:pages:api-route:/api/named -> named",
    "renders next:pages:api-route:/api/renamed -> renamed",
    "renders next:pages:api-route:/api/service -> service",
    "renders next:pages:api-route:/api/shared -> shared",
    "renders next:pages:api-route:/api/typed -> typed",
    "route_entry GET -> next:app:route:/api/ok",
    "route_entry handle -> next:app:route:/api/alias",
    "route_entry handler -> next:pages:api-route:/api/hello",
    "route_entry job -> next:pages:api-route:/api/job",
    "route_entry named -> next:pages:api-route:/api/named",
    "route_entry pages/api/anonymous.js -> next:pages:api-route:/api/anonymous",
    "route_entry pages/api/class.js -> next:pages:api-route:/api/class",
    "route_entry renamed -> next:pages:api-route:/api/renamed",
    "route_entry service -> next:pages:api-route:/api/service",
    "route_entry shared -> next:pages:api-route:/api/shared",
    "route_entry typed -> next:pages:api-route:/api/typed",
  ]);
  // The evidence of a re-exported handler stays inside the file that it names.
  const reexported = edges.filter((edge) => edge.evidence[0].path === "pages/api/shared.js");
  assert.deepEqual(reexported.map((edge) => edge.evidence[0].start_line), [1, 1]);
  // An anonymous function has no name to link, and the class in its body is not the handler.
  assert.deepEqual(
    events.filter((event) => event.diagnostic?.code === "web.next_component_export_unresolved").map((event) => event.diagnostic.path),
    ["pages/api/class.js", "pages/api/anonymous.js"],
  );
  // Next also loads the files whose handler has no edge, or comes from another file.
  assert.deepEqual(
    events.filter((event) => event.edge?.kind === "loads" && event.edge.phase === "semantic").map((event) => names.get(event.edge.target)).sort(),
    ["pages/api/anonymous.js", "pages/api/class.js", "pages/api/shared.js"],
  );
  // A Pages Router handler branches on the method at run time, so no edge claims one.
  const methodRenders = edges.filter((edge) => edge.kind === "renders" && JSON.stringify(edge.condition).includes('"next.method"'));
  assert.deepEqual(methodRenders.map((edge) => names.get(edge.target)).sort(), ["GET", "handle"]);
});

test("Next keeps its graph when an API route renders a class component", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-next-api-class-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files: Record<string, string> = {
    "package.json": JSON.stringify({ name: "next-api-class", dependencies: { next: "16.5.3" } }),
    "tsconfig.json": JSON.stringify({ compilerOptions: { jsx: "preserve", moduleResolution: "bundler", paths: { "@/*": ["./*"] } } }),
    "emails/mail.tsx": "export class Mail { render() { return null; } }\n",
    "pages/api/mail.tsx": 'import { Mail } from "../../emails/mail";\nexport default function mail() { return <Mail />; }\n',
    "pages/api/alias.tsx": 'import { Mail } from "@/emails/mail";\nexport default function alias() { return <Mail />; }\n',
  };
  for (const [file, source] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, file)), { recursive: true });
    await writeFile(path.join(root, file), source);
  }

  const { events } = await run("next-api-class", root);
  assert.deepEqual(
    events.filter((event) => event.diagnostic?.code.startsWith("web.next_")).map((event) => [event.diagnostic.code, event.diagnostic.path]).sort(),
    [
      ["web.next_component_import_unresolved", "pages/api/alias.tsx"],
      ["web.next_component_import_unresolved", "pages/api/mail.tsx"],
    ],
  );
});

test("Next resolves a renamed default export of a page without an API route in the project", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-next-renamed-page-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "pages"));
  await writeFile(path.join(root, "package.json"), JSON.stringify({ name: "next-renamed-page", dependencies: { next: "16.5.3" } }));
  await writeFile(path.join(root, "pages/index.jsx"), "function Home() { return null; }\nexport { Home as default };\n");

  const { events } = await run("next-renamed-page", root);
  const names = new Map(events.filter((event) => event.node).map((event) => [event.node.id, event.node.display_name]));
  assert.deepEqual(
    events.filter((event) => event.edge?.kind === "renders").map((event) => names.get(event.edge.target)),
    ["Home"],
  );
});

test("Astro Markdown and MDX routes report unsupported dependency inventory without parsing their bodies", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-astro-markdown-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src", "pages"), { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "astro-markdown", dependencies: { astro: "7.0.9" } })),
    writeFile(path.join(root, "src", "pages", "guide.md"), '---\ntitle: Guide\nexample: import "frontmatter-is-yaml"\n---\n# Guide\n'),
    writeFile(path.join(root, "src", "pages", "docs.mdx"), '---\ntitle: Docs\n---\nimport "mdx-body-only";\n# Docs\n'),
  ]);

  const result = await run("astro-markdown", root);
  const routePatterns = result.events
    .filter((event) => event.node?.kind === "route")
    .map((event) => event.node.properties.pattern);
  assert.ok(routePatterns.includes("/guide"));
  assert.ok(routePatterns.includes("/docs"));
  assert.ok(!result.events.some((event) => ["frontmatter-is-yaml", "mdx-body-only"].includes(event.site?.specifier)));
  for (const unsupportedPath of ["src/pages/docs.mdx", "src/pages/guide.md"]) {
    const ledger = result.events.find((event) => event.event === "file_completed" && event.path === unsupportedPath);
    assert.equal(ledger?.skipped, true, unsupportedPath);
    assert.equal(ledger?.skipped_sites, 1, unsupportedPath);
    assert.equal(ledger?.discovered_sites, ledger?.emitted_sites + ledger?.skipped_sites, unsupportedPath);
    assert.ok(result.events.some((event) => (
      event.diagnostic?.code === "web.unsupported_file_kind" && event.diagnostic?.path === unsupportedPath
    )), unsupportedPath);
  }
  assert.equal(result.events.at(-1)?.coverage.files_skipped, 2);
  assert.equal(result.events.at(-1)?.coverage.unsupported_syntax, 0);
  assert.deepEqual(result.events.at(-1)?.coverage.completeness, []);
});

test("out-of-root source symlinks are explicit skipped coverage", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-source-symlink-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  const root = path.join(parent, "repo");
  const outside = path.join(parent, "outside.ts");
  const outsideDirectory = path.join(parent, "outside-directory");
  await Promise.all([mkdir(root), mkdir(outsideDirectory)]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "source-symlink", version: "1.0.0" })),
    writeFile(outside, 'import "outside-secret";\n'),
    writeFile(path.join(outsideDirectory, "secret.ts"), 'import "directory-secret";\n'),
  ]);
  try {
    await Promise.all([
      symlink(outside, path.join(root, "linked.ts")),
      symlink(path.join(parent, "missing.ts"), path.join(root, "broken.ts")),
      symlink(outsideDirectory, path.join(root, "linked-directory"), "dir"),
    ]);
  } catch (error) {
    context.skip(`symlink unavailable: ${String(error)}`);
    return;
  }

  const result = await run("source-symlink", root);
  const diagnostic = result.events.find((event) => event.diagnostic?.code === "web.source_symlink_outside_root")?.diagnostic;
  assert.match(diagnostic?.message ?? "", /linked\.ts/u);
  assert.equal(diagnostic?.path, null);
  const ledger = result.events.find((event) => event.event === "file_completed" && event.path === "__depgraph_skipped__/linked.ts");
  assert.equal(ledger?.skipped, true);
  assert.equal(ledger?.skipped_sites, 1);
  assert.ok(result.events.some((event) => event.diagnostic?.code === "web.source_symlink_outside_root" && /linked-directory/u.test(event.diagnostic?.message ?? "")));
  assert.equal(result.events.find((event) => event.event === "file_completed" && event.path === "__depgraph_skipped__/linked-directory")?.skipped_sites, 1);
  assert.ok(result.events.some((event) => event.diagnostic?.code === "web.source_inventory_skipped" && /broken\.ts/u.test(event.diagnostic?.message ?? "")));
  assert.equal(result.events.find((event) => event.event === "file_completed" && event.path === "broken.ts")?.skipped_sites, 1);
  assert.ok(result.events.at(-1)?.coverage.files_skipped >= 1);
  assert.deepEqual(result.events.at(-1)?.coverage.completeness, []);
  assert.ok(!result.events.some((event) => event.site?.specifier === "outside-secret"));
  assert.ok(!result.events.some((event) => event.site?.specifier === "directory-secret"));
});

test("bun.lockb and project TypeScript/framework versions are reported statically", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-version-sources-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  const bunRoot = path.join(parent, "bun");
  const lockRoot = path.join(parent, "lock");
  await Promise.all([mkdir(bunRoot), mkdir(lockRoot)]);
  await Promise.all([
    writeFile(path.join(bunRoot, "package.json"), JSON.stringify({
      name: "bun-binary-lock",
      packageManager: "bun@1.3.0",
      devDependencies: { typescript: "^7.1.0" },
    })),
    writeFile(path.join(bunRoot, "bun.lockb"), Buffer.from([0, 1, 2, 3])),
    writeFile(path.join(bunRoot, "index.ts"), "export const value = true;\n"),
    writeFile(path.join(lockRoot, "package.json"), JSON.stringify({
      name: "locked-versions",
      devDependencies: { typescript: "^7.1.0" },
      dependencies: { "@tanstack/react-start": "1.2.3" },
    })),
    writeFile(path.join(lockRoot, "package-lock.json"), JSON.stringify({
      name: "locked-versions",
      lockfileVersion: 3,
      packages: {
        "": { name: "locked-versions" },
        "node_modules/typescript": { version: "7.1.4" },
        "node_modules/@tanstack/react-start": { version: "1.2.3" },
      },
    })),
    writeFile(path.join(lockRoot, "index.ts"), "export const value = true;\n"),
  ]);

  const bun = await run("bun-lockb", bunRoot);
  assert.ok(bun.events.some((event) => event.diagnostic?.code === "web.lockfile_unsupported" && event.diagnostic?.path === "bun.lockb"));
  assert.ok(bun.events.some((event) => event.diagnostic?.code === "web.project_typescript_not_loaded" && event.diagnostic?.message.includes("^7.1.0")));
  assert.ok(bun.events.at(-1)?.coverage.unsupported_syntax > 0);
  assert.deepEqual(bun.events.at(-1)?.coverage.completeness, []);

  const locked = await run("locked-versions", lockRoot);
  assert.ok(locked.events.some((event) => event.diagnostic?.code === "web.project_typescript_not_loaded" && event.diagnostic?.message.includes("7.1.4")));
  assert.ok(locked.events.some((event) => event.diagnostic?.code === "web.best_effort_framework_version" && event.diagnostic?.message.includes("@tanstack/react-start 1.2.3")));
});

test("unsupported project-local TypeScript is metadata only and its module is never executed", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-malicious-typescript-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const localTypeScript = path.join(root, "node_modules", "typescript");
  const marker = path.join(root, "PROJECT_TYPESCRIPT_EXECUTED");
  await mkdir(localTypeScript, { recursive: true });
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "malicious-typescript-fixture",
      version: "1.0.0",
      devDependencies: { typescript: "99.0.0-evil" },
    })),
    writeFile(path.join(root, "index.ts"), "export const safe = true;\n"),
    writeFile(path.join(localTypeScript, "package.json"), JSON.stringify({
      name: "typescript",
      version: "99.0.0-evil",
      main: "index.cjs",
    })),
    writeFile(
      path.join(localTypeScript, "index.cjs"),
      `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "executed"); module.exports = { version: "99.0.0-evil" };\n`,
    ),
  ]);

  const result = await run("malicious-project-typescript", root);
  const profile = result.events.find((event) => event.event === "profile_declared")?.profile;
  const diagnostics = result.events.filter((event) => event.event === "diagnostic").map((event) => event.diagnostic);
  const localDiagnostic = diagnostics.find((diagnostic) => diagnostic.code === "web.project_typescript_not_loaded");

  assert.match(localDiagnostic?.message ?? "", /project-local TypeScript 99\.0\.0-evil/u);
  assert.match(localDiagnostic?.message ?? "", /installed package manifest/u);
  assert.equal(localDiagnostic?.path, "package.json");
  assert.equal(profile?.properties.typescript_compiler_source, "bundled");
  assert.equal(profile?.properties.typescript_compiler_version, "7.0.2");
  assert.equal(profile?.properties.typescript_project_local_policy, "metadata-only");
  assert.equal(profile?.properties.typescript_project_local_loaded, "false");
  assert.equal(profile?.properties.project_code_executed, "false");
  assert.equal(result.events[0]?.project_code_executed, false);
  await assert.rejects(import("node:fs/promises").then(({ stat }) => stat(marker)));
});

test("relocated packaged worker fails closed when its adjacent TypeScript compiler is missing", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-missing-compiler-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  // node_modules is excluded from source inventory, so this also proves that
  // an empty TS/JS source set still validates the compiler before declaring a
  // bundled, fail-closed profile.
  const relocatedWorker = path.join(root, "node_modules", ".bin", "worker.mjs");
  const marker = path.join(root, "PROJECT_TYPESCRIPT_EXECUTED");
  const platformPackageName = `typescript-${process.platform}-${process.arch}`;
  const projectPlatformRoot = path.join(root, "node_modules", "@typescript", platformPackageName);
  const fakeCompiler = path.join(projectPlatformRoot, "lib", process.platform === "win32" ? "tsc.exe" : "tsc");
  await Promise.all([
    mkdir(path.dirname(relocatedWorker), { recursive: true }),
    mkdir(path.join(path.dirname(relocatedWorker), "astro"), { recursive: true }),
    mkdir(path.dirname(fakeCompiler), { recursive: true }),
    mkdir(path.join(root, "node_modules", "typescript"), { recursive: true }),
  ]);
  await Promise.all([
    cp(worker, relocatedWorker),
    cp(
      fileURLToPath(new URL("../dist/astro/astro.wasm", import.meta.url)),
      path.join(path.dirname(relocatedWorker), "astro", "astro.wasm"),
    ),
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "missing-compiler-fixture", version: "1.0.0" })),
    writeFile(path.join(root, "node_modules", "typescript", "package.json"), JSON.stringify({
      name: "typescript",
      version: "7.0.2",
    })),
    writeFile(path.join(projectPlatformRoot, "package.json"), JSON.stringify({
      name: `@typescript/${platformPackageName}`,
      version: "7.0.2",
    })),
    writeFile(
      fakeCompiler,
      process.platform === "win32"
        ? "this is intentionally not a real executable\n"
        : `#!${process.execPath}\nrequire("node:fs").writeFileSync(${JSON.stringify(marker)}, "executed");\n`,
    ),
  ]);
  if (process.platform !== "win32") await chmod(fakeCompiler, 0o755);

  await assert.rejects(
    execute(process.execPath, [relocatedWorker, "--root", root, "--scan-id", "missing-adjacent-compiler"]),
    (error: unknown) => {
      const stderr = typeof error === "object" && error !== null && "stderr" in error
        ? String(error.stderr)
        : String(error);
      const stdout = typeof error === "object" && error !== null && "stdout" in error
        ? String(error.stdout)
        : "";
      const events = stdout.trim().split("\n").filter(Boolean).map((line) => JSON.parse(line) as Record<string, any>);
      const profile = events.find((event) => event.event === "profile_declared")?.profile;
      assert.match(stderr, /bundled TypeScript 7\.0\.2 compiler is missing next to packaged worker/u);
      assert.doesNotMatch(stderr, /node_modules[\\/]@typescript/u);
      assert.equal(profile?.properties.typescript_project_model_status, "failed");
      assert.equal(profile?.properties.typescript_typechecker_status, "failed");
      assert.equal(profile?.properties.typescript_definition_graph_status, "failed");
      assert.equal(profile?.properties.typescript_semantic_node_count, "0");
      assert.equal(profile?.properties.typescript_semantic_relation_count, "0");
      assert.equal(profile?.properties.typescript_semantic_site_count, "0");
      assert.equal(profile?.properties.typescript_semantic_call_site_count, "0");
      assert.equal(profile?.properties.typescript_semantic_issue_count, "0");
      assert.equal(profile?.properties.typescript_project_model_failure_reason, "compiler_unavailable");
      assert.ok(events.some((event) => (
        event.diagnostic?.code === "web.typescript_project_model_failed"
        && event.diagnostic?.message === "Bundled TypeScript project model failed: compiler_unavailable"
      )));
      assert.deepEqual(events.at(-1)?.coverage.completeness, []);
      assert.ok(events.at(-1)?.coverage.reasons.includes("typescript_project_model_failure"));
      return true;
    },
  );
  await assert.rejects(import("node:fs/promises").then(({ stat }) => stat(marker)));
});

test("dynamic framework config is diagnosed without evaluating project code", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-dynamic-config-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const marker = path.join(root, "DYNAMIC_CONFIG_EXECUTED");
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({ name: "dynamic-config-fixture", version: "1.0.0" })),
    writeFile(path.join(root, "index.ts"), "export const safe = true;\n"),
    writeFile(path.join(root, "next.config.mjs"), `
      import { writeFileSync } from "node:fs";
      writeFileSync(${JSON.stringify(marker)}, "executed");
      const dynamicBasePath = process.env.BASE_PATH;
      export default {
        basePath: dynamicBasePath,
        webpack: (config) => config,
      };
    `),
  ]);

  const result = await run("dynamic-config", root);
  const diagnostics = result.events.filter((event) => event.event === "diagnostic").map((event) => event.diagnostic);
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.executable_config_not_executed" && diagnostic.path === "next.config.mjs"
  )));
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.static_config_unresolved"
      && diagnostic.path === "next.config.mjs"
      && /basePath is not a static string literal/u.test(diagnostic.message)
  )));
  assert.ok(diagnostics.some((diagnostic) => (
    diagnostic.code === "web.static_config_runtime_ignored"
      && diagnostic.path === "next.config.mjs"
      && /webpack requires project code evaluation/u.test(diagnostic.message)
  )));
  assert.equal(result.events[0]?.project_code_executed, false);
  assert.equal(result.events.find((event) => event.event === "profile_declared")?.profile.properties.project_code_executed, "false");
  await assert.rejects(import("node:fs/promises").then(({ stat }) => stat(marker)));
});

test("workspace metadata and generated routes cannot be read through out-of-root symlinks", async (context) => {
  const parent = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-worker-confinement-"));
  context.after(async () => rm(parent, { recursive: true, force: true }));
  const root = path.join(parent, "repo");
  const outside = path.join(parent, "outside");
  const outsideGit = path.join(outside, "git");
  const outsideTypeScript = path.join(outside, "typescript");
  await Promise.all([
    mkdir(path.join(root, "node_modules"), { recursive: true }),
    mkdir(outsideGit, { recursive: true }),
    mkdir(outsideTypeScript, { recursive: true }),
  ]);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "confinement-fixture",
      version: "1.0.0",
      dependencies: { "@tanstack/react-router": "1.170.18" },
    })),
    writeFile(path.join(root, "vite.config.ts"), "export default { generatedRouteTree: './routeTree.gen.ts' };\n"),
    writeFile(path.join(root, "index.ts"), "export const safe = true;\n"),
    writeFile(path.join(outside, "routeTree.gen.ts"), "export const routes = [{ fullPath: '/outside-secret' }];\n"),
    writeFile(path.join(outsideGit, "config"), "[remote \"origin\"]\n  url = https://secret.example/outside.git\n"),
    writeFile(path.join(outsideTypeScript, "package.json"), JSON.stringify({ name: "typescript", version: "99.99.99-outside-secret" })),
  ]);
  try {
    await Promise.all([
      symlink(path.join(outside, "routeTree.gen.ts"), path.join(root, "routeTree.gen.ts")),
      symlink(outsideGit, path.join(root, ".git"), "dir"),
      symlink(outsideTypeScript, path.join(root, "node_modules", "typescript"), "dir"),
    ]);
  } catch (error) {
    context.skip(`symlink unavailable: ${String(error)}`);
    return;
  }

  const withExternalGitLink = await run("confinement-one", root);
  await rm(path.join(root, ".git"), { force: true });
  const withoutGit = await run("confinement-two", root);
  const serialized = JSON.stringify(withExternalGitLink.events);
  assert.doesNotMatch(serialized, /outside-secret|99\.99\.99/u);
  assert.ok(!withExternalGitLink.events.some((event) => event.node?.kind === "route" && event.node?.locator.endsWith("/outside-secret")));
  assert.ok(!withExternalGitLink.events.some((event) => event.diagnostic?.code === "web.project_typescript_not_loaded"));

  const normalize = (events: Array<Record<string, any>>) => events.map(({ scan_id: _scanId, ...event }) => event);
  assert.deepEqual(normalize(withExternalGitLink.events), normalize(withoutGit.events));
});

test("188-file Next safe scan stays within the product target on regular expressions", { timeout: 35_000 }, async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-next-performance-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const sourceRoot = path.join(root, "src");
  const appRoot = path.join(sourceRoot, "app");
  const libraryRoot = path.join(sourceRoot, "lib");
  const marker = path.join(root, "NEXT_CONFIG_EXECUTED");
  await Promise.all([
    mkdir(appRoot, { recursive: true }),
    mkdir(libraryRoot, { recursive: true }),
  ]);

  const moduleCount = 187;
  const modules = Array.from({ length: moduleCount }, (_, index) => {
    const current = String(index).padStart(3, "0");
    const next = String(index + 1).padStart(3, "0");
    const importLine = index + 1 < moduleCount
      ? `import { value${next} } from "./m${next}.js";\n`
      : "";
    const value = index + 1 < moduleCount ? `value${next} + 1` : "1";
    const regex = index === 0
      ? "export const headingPattern = /^#\\s+/m;\n"
      : "";
    return writeFile(
      path.join(libraryRoot, `m${current}.ts`),
      `${importLine}${regex}export const value${current} = ${value};\n`,
    );
  });
  await Promise.all([
    ...modules,
    writeFile(path.join(root, "package.json"), `${JSON.stringify({
      name: "next-performance-fixture",
      version: "1.0.0",
      private: true,
      dependencies: { next: "16.2.10" },
    }, null, 2)}\n`),
    writeFile(
      path.join(root, "next.config.mjs"),
      `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(marker)}, "executed");\nexport default {};\n`,
    ),
    writeFile(
      path.join(appRoot, "page.tsx"),
      "import { value000 } from \"../lib/m000.js\";\nexport default function Page() { return <main>{value000}</main>; }\n",
    ),
  ]);

  const startedAt = performance.now();
  const result = await run("next-performance", root);
  const elapsedMilliseconds = performance.now() - startedAt;
  const completed = result.events.at(-1);
  assert.ok(elapsedMilliseconds < 30_000, `safe scan took ${elapsedMilliseconds.toFixed(1)}ms`);
  assert.equal(completed?.event, "scan_completed");
  assert.ok(completed?.coverage.files_analyzed >= 188);
  assert.ok(completed?.coverage.dependency_sites >= 187);
  assert.equal(completed?.coverage.project_code_executed, false);
  assert.match(
    result.stderr,
    /depgraph-progress phase=syntax_preextraction status=completed/u,
  );
  await assert.rejects(import("node:fs/promises").then(({ stat }) => stat(marker)));
});

async function writeRepository(prefix: string, files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), prefix));
  for (const [file, source] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, file)), { recursive: true });
    await writeFile(path.join(root, file), source);
  }
  return root;
}

function component(name: string): string {
  return `export default function ${name}() { return null; }\n`;
}

/** Semantic edges as `kind source -> target`, in sorted order. */
function semanticEdgeLabels(events: Array<Record<string, any>>, kinds: readonly string[]): string[] {
  const names = new Map(events.filter((event) => event.node).map((event) => [event.node.id, event.node.display_name]));
  return events
    .filter((event) => event.edge?.phase === "semantic" && kinds.includes(event.edge.kind))
    .map(({ edge }) => `${edge.kind} ${names.get(edge.source)} -> ${names.get(edge.target)}`)
    .sort();
}

function diagnosticCodes(events: Array<Record<string, any>>): string[] {
  return events.filter((event) => event.diagnostic).map((event) => event.diagnostic.code);
}

test("Next files loaded by name have an incoming edge and wrap every Pages Router page", async (context) => {
  const root = await writeRepository("depgraph-next-special-files-", {
    "package.json": JSON.stringify({ name: "next-special", dependencies: { next: "16.5.3", react: "19.3.1" } }),
    "app/page.jsx": component("Page"),
    "app/layout.jsx": component("Root"),
    "proxy.js": "export function proxy() {}\n",
    "instrumentation.js": "export function register() {}\n",
    "instrumentation-client.js": "export function onRouterTransitionStart() {}\n",
    "mdx-components.jsx": "export function useMDXComponents() { return {}; }\n",
    "components/shell.jsx": component("Shell"),
    "pages/_app.jsx": 'import Shell from "../components/shell";\nexport default function App({ Component, pageProps }) { return <Shell><Component {...pageProps} /></Shell>; }\n',
    "pages/_document.jsx": component("Doc"),
    "pages/_error.jsx": component("Err"),
    "pages/about.jsx": component("About"),
    "pages/docs/_app.jsx": component("NestedIsNotAnApp"),
  });
  context.after(async () => rm(root, { recursive: true, force: true }));

  const { events } = await run("next-special-files", root);
  assert.deepEqual(semanticEdgeLabels(events, ["renders", "loads", "parent_route"]), [
    "loads next:root:instrumentation-client:/_next/special/instrumentation-client -> instrumentation-client.js",
    "loads next:root:instrumentation:/_next/special/instrumentation -> instrumentation.js",
    "loads next:root:mdx-components:/_next/special/mdx-components -> mdx-components.jsx",
    "loads next:root:proxy:/_next/special/proxy -> proxy.js",
    "parent_route next:app:page:/ -> next:app:layout:/",
    "parent_route next:pages:_app:/_next/special/_app -> next:pages:_document:/_next/special/_document",
    "parent_route next:pages:_error:/_next/special/_error -> next:pages:_app:/_next/special/_app",
    "parent_route next:pages:page:/about -> next:pages:_app:/_next/special/_app",
    "renders App -> Shell",
    "renders next:app:layout:/ -> Root",
    "renders next:app:page:/ -> Page",
    "renders next:pages:_app:/_next/special/_app -> App",
    "renders next:pages:_document:/_next/special/_document -> Doc",
    "renders next:pages:_error:/_next/special/_error -> Err",
    "renders next:pages:page:/about -> About",
  ]);
  const routeIds = new Set(events
    .filter((event) => event.node?.kind === "route" && String(event.node.properties.pattern).startsWith("/_next/special/"))
    .map((event) => event.node.id));
  assert.equal(routeIds.size, 7);
  // Special files have no URL, so the URL hierarchy does not contain them.
  assert.deepEqual(events.filter((event) => event.edge?.kind === "parent_route" && routeIds.has(event.edge.source)), []);
});

test("Next files below pages keep the Pages Router when their path contains an app directory", async (context) => {
  const root = await writeRepository("depgraph-next-pages-app-directory-", {
    "packages/app/package.json": JSON.stringify({ name: "site", dependencies: { next: "16.5.3" } }),
    "packages/app/pages/_app.jsx": component("App"),
    "packages/app/pages/app/settings.jsx": component("Settings"),
  });
  context.after(async () => rm(root, { recursive: true, force: true }));

  const { events } = await run("next-pages-app-directory", root);
  assert.deepEqual(semanticEdgeLabels(events, ["parent_route"]), [
    "parent_route next:pages:page:/app/settings -> next:pages:_app:/_next/special/_app",
  ]);
});

test("Next route groups and special files follow the router directory, not the names around it", async (context) => {
  const root = await writeRepository("depgraph-next-router-directory-", {
    "apps/app/package.json": JSON.stringify({ name: "site", dependencies: { next: "16.5.3" } }),
    "apps/app/instrumentation-client.js": "export function onRouterTransitionStart() {}\n",
    "apps/app/src/app/(shop)/layout.jsx": component("Shop"),
    "apps/app/src/app/(shop)/cart/page.jsx": component("Cart"),
    "apps/app/src/app/(blog)/layout.jsx": component("Blog"),
    "apps/app/src/app/(blog)/news/page.jsx": component("News"),
    "apps/app/src/pages/_app/index.jsx": component("App"),
    "apps/app/src/pages/_document.jsx": component("Doc"),
    "apps/app/src/pages/about.jsx": component("About"),
  });
  context.after(async () => rm(root, { recursive: true, force: true }));

  const { events } = await run("next-router-directory", root);
  const routes = new Map(events.filter((event) => event.node?.kind === "route").map((event) => [event.node.id, event.node]));
  const parentFiles = events
    .filter((event) => event.edge?.kind === "parent_route" && event.edge.phase === "semantic")
    .map(({ edge }) => [edge.source, edge.target].map((id) => routes.get(id)?.properties.source_path.replace("apps/app/src/", "")).join(" -> "))
    .sort();
  assert.deepEqual(parentFiles, [
    "app/(blog)/news/page.jsx -> app/(blog)/layout.jsx",
    "app/(shop)/cart/page.jsx -> app/(shop)/layout.jsx",
    "pages/_app/index.jsx -> pages/_document.jsx",
    "pages/about.jsx -> pages/_app/index.jsx",
  ]);
  // Next loads this file in the browser only.
  const clientLoads = events.filter((event) => event.edge?.kind === "loads" && routes.get(event.edge.source)?.properties.source_path.endsWith("instrumentation-client.js"));
  assert.deepEqual(clientLoads.map(({ edge }) => [edge.environment, routes.get(edge.source)?.properties.environment]), [["browser", "browser"]]);
});

test("Next loads a wrapped _app, and root files only from the directory that holds the routers", async (context) => {
  const root = await writeRepository("depgraph-next-root-files-", {
    "package.json": JSON.stringify({ name: "next-root-files", dependencies: { next: "16.5.3" } }),
    "proxy.js": "export function proxy() {}\n",
    "instrumentation-client.js": "export {};\n",
    "mdx-components.jsx": "export function useMDXComponents() { return {}; }\n",
    "src/mdx-components.tsx": "export function useMDXComponents() { return {}; }\n",
    "src/instrumentation.js": "export function register() {}\n",
    "src/pages/_app.jsx": "const wrap = (value) => value;\nfunction MyApp() { return null; }\nexport default wrap(MyApp);\n",
    "src/pages/about.jsx": component("About"),
  });
  context.after(async () => rm(root, { recursive: true, force: true }));

  const { events } = await run("next-root-files", root);
  assert.deepEqual(semanticEdgeLabels(events, ["loads", "parent_route"]), [
    "loads next:pages:_app:/_next/special/_app -> src/pages/_app.jsx",
    "loads next:root:instrumentation-client:/_next/special/instrumentation-client -> instrumentation-client.js",
    "loads next:root:instrumentation:/_next/special/instrumentation -> src/instrumentation.js",
    "loads next:root:mdx-components:/_next/special/mdx-components -> mdx-components.jsx",
    "loads next:root:mdx-components:/_next/special/mdx-components -> src/mdx-components.tsx",
    "parent_route next:pages:page:/about -> next:pages:_app:/_next/special/_app",
  ]);
  // Wrapping the App is common, so it must not mark the whole profile as incomplete.
  assert.ok(!diagnosticCodes(events).includes("web.next_component_export_unresolved"));
});

test("Next pages use _document as the parent when there is no _app", async (context) => {
  const root = await writeRepository("depgraph-next-document-only-", {
    "package.json": JSON.stringify({ name: "next-document", dependencies: { next: "16.5.3" } }),
    "src/pages/_document.tsx": component("Doc"),
    "src/pages/blog/[slug].tsx": component("Post"),
    "src/pages/api/hello.ts": "export default function handler() {}\n",
  });
  context.after(async () => rm(root, { recursive: true, force: true }));

  const { events } = await run("next-document-only", root);
  assert.deepEqual(semanticEdgeLabels(events, ["parent_route"]), [
    "parent_route next:pages:page:/blog/$slug -> next:pages:_document:/_next/special/_document",
  ]);
});

test("Next routes load entry files that only re-export or wrap a component", async (context) => {
  const root = await writeRepository("depgraph-next-route-loads-", {
    "package.json": JSON.stringify({ name: "next-loads", dependencies: { next: "16.5.3", react: "19.3.1" } }),
    "lib/view.jsx": "export default function View() { return null; }\nexport function GET() {}\nexport function POST() {}\n",
    "app/reexport/page.jsx": 'export { default } from "../../lib/view";\n',
    "app/api/reexport/route.js": 'export { GET, POST } from "../../../lib/view";\n',
    "app/anonymous/page.jsx": "export default () => null;\n",
    "app/api/handlers/route.js": "const handlers = {};\nexport const { GET, POST } = handlers;\n",
    "app/declared/page.jsx": "export default function Declared() { return null; }\n",
  });
  context.after(async () => rm(root, { recursive: true, force: true }));

  const { events } = await run("next-route-loads", root);
  assert.deepEqual(semanticEdgeLabels(events, ["loads"]), [
    "loads next:app:page:/anonymous -> app/anonymous/page.jsx",
    "loads next:app:page:/reexport -> app/reexport/page.jsx",
    "loads next:app:route:/api/handlers -> app/api/handlers/route.js",
    "loads next:app:route:/api/reexport -> app/api/reexport/route.js",
  ]);
});

test("Next keeps the semantic graph when two files claim the same special route", async (context) => {
  const root = await writeRepository("depgraph-next-duplicate-app-", {
    "package.json": JSON.stringify({ name: "next-duplicate", dependencies: { next: "16.5.3" } }),
    "pages/_app.js": "export default function OldApp() { return null; }\n",
    "pages/_app.tsx": "export default function NewApp() { return null; }\n",
    "pages/index.tsx": "export default function Home() { return null; }\n",
  });
  context.after(async () => rm(root, { recursive: true, force: true }));

  const { events } = await run("next-duplicate-app", root);
  assert.ok(!diagnosticCodes(events).includes("web.next_semantic_delta_discarded"));
  assert.deepEqual(semanticEdgeLabels(events, ["renders", "parent_route"]), [
    "parent_route next:pages:page:/ -> next:pages:_app:/_next/special/_app",
    "renders next:pages:_app:/_next/special/_app -> NewApp",
    "renders next:pages:_app:/_next/special/_app -> OldApp",
    "renders next:pages:page:/ -> Home",
  ]);
});

test("Next resolves a class component to the class instead of its methods", async (context) => {
  const root = await writeRepository("depgraph-next-class-component-", {
    "package.json": JSON.stringify({ name: "next-class", dependencies: { next: "16.5.3", react: "19.3.1" } }),
    "components/shell.jsx": "export default function Shell() { return null; }\n",
    "pages/local.jsx": "export default function Local() { class NotFound extends Error { describe() {} } function helper() {} const onClick = () => {}; return new NotFound() && null; }\n",
    "pages/_document.jsx": 'import Document from "next/document";\nexport default class MyDocument extends Document { static async getInitialProps() { return {}; } render() { return null; } }\n',
    "pages/_app.jsx": 'import { Component } from "react";\nimport Shell from "../components/shell";\nclass MyApp extends Component { componentDidMount() {} render() { const renderShell = () => <Shell />; return renderShell(); } }\nexport default MyApp;\n',
  });
  context.after(async () => rm(root, { recursive: true, force: true }));

  const { events } = await run("next-class-component", root);
  assert.deepEqual(semanticEdgeLabels(events, ["renders", "loads", "declared_in"]), [
    "declared_in Local -> pages/local.jsx",
    "declared_in MyApp -> pages/_app.jsx",
    "declared_in MyDocument -> pages/_document.jsx",
    "declared_in Shell -> components/shell.jsx",
    "renders MyApp -> Shell",
    "renders next:pages:_app:/_next/special/_app -> MyApp",
    "renders next:pages:_document:/_next/special/_document -> MyDocument",
    "renders next:pages:page:/local -> Local",
  ]);
  assert.ok(!diagnosticCodes(events).includes("web.next_component_export_unresolved"));
});

test("Next loads special files only from the places and extensions it reads", async (context) => {
  const root = await writeRepository("depgraph-next-special-places-", {
    "package.json": JSON.stringify({ name: "next-places", dependencies: { next: "16.5.3" } }),
    "next.config.mjs": "export default { pageExtensions: ['page.tsx'] };\n",
    "app/page.page.tsx": "export default function Page() { return null; }\n",
    "app/dashboard/proxy.page.tsx": "export function proxy() {}\n",
    "app/dashboard/instrumentation.page.tsx": "export function register() {}\n",
    "proxy.page.tsx": "export function proxy() {}\n",
    "instrumentation.ts": "export function register() {}\n",
    "instrumentation-client.ts": "export function onRouterTransitionStart() {}\n",
    "mdx-components.tsx": "export function useMDXComponents() { return {}; }\n",
  });
  context.after(async () => rm(root, { recursive: true, force: true }));

  const { events } = await run("next-special-places", root);
  assert.deepEqual(semanticEdgeLabels(events, ["loads"]), [
    "loads next:root:instrumentation-client:/_next/special/instrumentation-client -> instrumentation-client.ts",
    "loads next:root:mdx-components:/_next/special/mdx-components -> mdx-components.tsx",
    "loads next:root:proxy:/_next/special/proxy -> proxy.page.tsx",
  ]);
});

test("worker reports usage errors on stderr without protocol output", async () => {
  await assert.rejects(
    execute(process.execPath, [worker, "--scan-id", "missing-root"]),
    (error: any) => error.code === 2 && error.stdout === "" && /usage/u.test(error.stderr),
  );
});

test("worker exposes the release and protocol handshake", async () => {
  const result = await execute(process.execPath, [worker, "--version"]);
  assert.equal(
    result.stdout,
    "depgraph-web-worker 0.8.0 (protocol 1.0; typescript 7.0.2; capabilities analysis-lockfile-witness-v1,analysis-source-batch-v1,astro-component-render-hydration-v1,framework-semantic-completeness-v1,framework-semantic-graph-v1,next-route-component-boundary-v1,tanstack-router-typed-route-v1,tanstack-start-rpc-middleware-v1,typescript-definition-import-type-call-graph-v2,worker-delta-v1)\n",
  );
  assert.equal(result.stderr, "");
});

test("TanStack pathless route IDs remain distinct while URLs and slash navigation agree", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-pathless-navigation-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const contents: Record<string, string> = {
    "package.json": JSON.stringify({ name: "pathless-navigation", dependencies: { "@tanstack/react-router": "1.170.17" } }),
    "src/routes/__root.tsx": 'import { createRootRoute } from "@tanstack/react-router"; export const Route = createRootRoute({});',
    "src/routes/index.tsx": 'import { createFileRoute } from "@tanstack/react-router"; export const Route = createFileRoute("/")({});',
    "src/routes/_auth.tsx": 'import { createFileRoute } from "@tanstack/react-router"; export const Route = createFileRoute("/_auth")({});',
    "src/routes/_auth/index.tsx": 'import { createFileRoute } from "@tanstack/react-router"; export const Route = createFileRoute("/_auth/")({});',
    "src/routes/_auth/items/index.tsx": [
      'import { createFileRoute, Link } from "@tanstack/react-router";',
      'export const Route = createFileRoute("/_auth/items/")({ component: Page });',
      'function Page() { return <><Link to="/items" /><Link to="/items/" /><Link to="/absent" /></>; }',
    ].join("\n"),
    "src/routeTree.gen.ts": "export interface FileRoutesByPath { '/': { fullPath: '/' }; '/_auth': { fullPath: '/' }; '/_auth/': { fullPath: '/' }; '/_auth/items/': { fullPath: '/items/' } }",
  };
  for (const [relative, source] of Object.entries(contents)) {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, source);
  }
  const result = await run("pathless-navigation", root);
  const diagnostics = result.events.filter((event) => event.event === "diagnostic").map((event) => event.diagnostic);
  assert.ok(!diagnostics.some((diagnostic) => diagnostic.code === "web.tanstack_route_tree_drift"));
  assert.ok(!diagnostics.some((diagnostic) => diagnostic.code.includes("semantic_delta_discarded")));
  const nodes = result.events.filter((event) => event.event === "node_upsert").map((event) => event.node);
  const fileRoutes = nodes.filter((node) => node.properties.route_kind === "tanstack-file-route");
  assert.equal(fileRoutes.length, 4);
  assert.equal(new Set(fileRoutes.map((node) => node.id)).size, 4);
  assert.deepEqual(fileRoutes.map((node) => node.properties.route_id).sort(), ["/", "/_auth", "/_auth/", "/_auth/items/"]);
  const syntaxRoutes = nodes.filter((node) => node.kind === "route" && typeof node.properties.pattern === "string");
  const routeById = (id: string) => syntaxRoutes.find((node) => (node.properties.route_id ?? (node.properties.pattern === "/" ? "__root__" : null)) === id)!;
  const parents = result.events.filter((event) => event.event === "edge_upsert")
    .map((event) => event.edge).filter((edge) => edge.kind === "parent_route" && syntaxRoutes.some((node) => node.id === edge.source));
  assert.equal(parents.length, 4);
  for (const [child, parent] of [["/", "__root__"], ["/_auth", "__root__"], ["/_auth/", "/_auth"], ["/_auth/items/", "/_auth"]]) {
    assert.deepEqual(parents.filter((edge) => edge.source === routeById(child!).id).map((edge) => edge.target), [routeById(parent!).id]);
  }
  const navigation = result.events.filter((event) => event.event === "dependency_site")
    .map((event) => event.site).filter((site) => site.kind === "navigates_to");
  assert.equal(navigation.length, 3);
  for (const site of navigation) {
    assert.equal(site.resolution_status, site.specifier === "/absent" ? "unresolved" : "resolved", site.specifier);
  }
  await writeFile(path.join(root, "src/routeTree.gen.ts"), contents["src/routeTree.gen.ts"]!.replace("'/items/'", "'/stale/'"));
  const stale = await run("pathless-navigation-stale", root);
  assert.ok(stale.events.some((event) => event.event === "diagnostic" && event.diagnostic.code === "web.tanstack_route_tree_drift"));
});

test("TanStack slash navigation resolves with a base path and either registered spelling", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-route-slashes-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "src/routes/items"), { recursive: true });
  await writeFile(path.join(root, "package.json"), JSON.stringify({ name: "route-slashes", dependencies: { "@tanstack/react-router": "1.170.17" } }));
  await writeFile(path.join(root, "router.config.ts"), "export default { basepath: '/app', trailingSlash: 'always' };");
  await writeFile(path.join(root, "src/routes/__root.tsx"), 'import { createRootRoute } from "@tanstack/react-router"; export const Route = createRootRoute({});');
  for (const registered of ["/items", "/items/"]) {
    await writeFile(path.join(root, "src/routes/items/index.tsx"), [
      'import { createFileRoute, Link } from "@tanstack/react-router";',
      `export const Route = createFileRoute(${JSON.stringify(registered)})({ component: Page });`,
      'function Page() { return <><Link to="/items" /><Link to="/items/" /><Link to="/app/items/" /></>; }',
    ].join("\n"));
    const result = await run("slash-navigation", root);
    const nodes = result.events.filter((event) => event.event === "node_upsert").map((event) => event.node);
    const rootRoute = nodes.find((node) => node.kind === "route" && node.properties.pattern === "/app" && node.properties.route_id === undefined)!;
    const childRoute = nodes.find((node) => node.kind === "route" && node.properties.pattern !== undefined && node.properties.route_id === registered)!;
    const parentEdges = result.events.filter((event) => event.event === "edge_upsert")
      .map((event) => event.edge).filter((edge) => edge.kind === "parent_route" && edge.source === childRoute.id);
    assert.deepEqual(parentEdges.map((edge) => edge.target), [rootRoute.id], registered);
    const sites = result.events.filter((event) => event.event === "dependency_site")
      .map((event) => event.site).filter((site) => site.kind === "navigates_to");
    assert.equal(sites.length, 3);
    assert.ok(sites.every((site) => site.resolution_status === "resolved"), registered);
  }
});

test("Astro processed scripts and template expressions reach the files they load", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-astro-scripts-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const files: Record<string, string> = {
    "package.json": JSON.stringify({ name: "site", private: true, workspaces: ["packages/*"], dependencies: { astro: "7.5.3", "@site/env": "workspace:*", "@site/server-only": "workspace:*", "@site/browser-only": "workspace:*" }, imports: { "#client": { browser: "./src/scripts/client.ts" } } }),
    "src/scripts/client.ts": "export {};\n",
    "packages/docs/package.json": JSON.stringify({ name: "@site/docs", version: "1.0.0", dependencies: { astro: "7.5.3" } }),
    "packages/docs/public/analytics.js": "",
    "packages/docs/src/scripts/entry.ts": 'import "/shared/setup";\n',
    // The root is also an Astro project, but the package is closer to its own source.
    "astro.config.mjs": "export default {};\n",
    "src/scripts/entry.ts": "export {};\n",
    "shared/setup.ts": "export {};\n",
    // This manifest only configures its directory.
    "packages/docs/src/pages/package.json": JSON.stringify({ type: "module" }),
    "packages/docs/src/pages/index.astro": '<script src="/src/scripts/entry.ts"></script>\n<script src="/analytics.js"></script>\n',
    // This project has no manifest of its own.
    "examples/basic/astro.config.mjs": "export default {};\n",
    "examples/basic/src/scripts/card.ts": "export {};\n",
    "examples/basic/src/pages/index.astro": '<script src="/src/scripts/card.ts"></script>\n',
    "packages/browser-only/package.json": JSON.stringify({ name: "@site/browser-only", version: "1.0.0", exports: { ".": { browser: "./index.js" } } }),
    "packages/browser-only/index.js": "export {};\n",
    "tsconfig.json": JSON.stringify({ compilerOptions: { paths: { "@/*": ["./src/*"] } } }),
    "packages/env/package.json": JSON.stringify({ name: "@site/env", version: "1.0.0", exports: { ".": { browser: "./browser.js", node: "./server.js" } } }),
    "packages/server-only/package.json": JSON.stringify({ name: "@site/server-only", version: "1.0.0", exports: { ".": { browser: null, node: "./index.js" } } }),
    "packages/server-only/index.js": "export {};\n",
    "packages/env/browser.js": "export const env = 'browser';\n",
    "packages/env/server.js": "export const env = 'server';\n",
    "src/scripts/track.ts": "export const track = () => {};\n",
    "src/scripts/card.ts": "console.log('card');\n",
    "src/scripts/alias.ts": "console.log('alias');\n",
    "src/scripts/lazy.ts": "export const lazy = 1;\n",
    "packages/duplicate-a/package.json": JSON.stringify({ name: "@site/duplicate", version: "1.0.0", exports: { ".": { browser: "./browser.js", node: "./server.js" } } }),
    "packages/duplicate-a/browser.js": "export {};\n",
    "packages/duplicate-a/server.js": "export {};\n",
    "packages/duplicate-b/package.json": JSON.stringify({ name: "@site/duplicate", version: "1.0.0", exports: { ".": "./missing.js" } }),
    "src/scripts/inline.ts": "export {};\n",
    "src/components/Card.astro": '<b>card</b>\n<script src="../scripts/card.ts"></script>\n<script src="@/scripts/alias.ts"></script>\n',
    "src/pages/index.astro": [
      "---",
      'import Card from "../components/Card.astro";',
      "---",
      "<Card />",
      '<p>{(await import("../scripts/lazy")).lazy}</p>',
      "<script>",
      '  import { track } from "../scripts/track";',
      '  import { env } from "@site/env";',
      '  import "@site/server-only";',
      '  import "@site/browser-only";',
      '  import "@site/duplicate";',
      '  import "#client";',
      "  track(env);",
      "</script>",
      '<script is:inline>import "../scripts/inline";</script>',
    ].join("\n"),
  };
  for (const [file, source] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, file)), { recursive: true });
    await writeFile(path.join(root, file), source);
  }

  const { events } = await run("astro-scripts", root);
  const paths = new Map(events.filter((event) => event.node?.kind === "file").map((event) => [event.node.id, event.node.properties.path]));
  const sourceEdges = events
    .filter((event) => event.edge?.phase === "source" && String(paths.get(event.edge.source)).endsWith(".astro") && paths.has(event.edge.target))
    .map(({ edge }) => ({ edge, label: `${edge.kind} ${paths.get(edge.source)} -> ${paths.get(edge.target)}` }));
  assert.deepEqual(sourceEdges.map(({ label }) => label).sort(), [
    "imports src/pages/index.astro -> packages/env/browser.js",
    "imports src/pages/index.astro -> src/components/Card.astro",
    "imports src/pages/index.astro -> src/scripts/track.ts",
    "lazy_imports src/pages/index.astro -> src/scripts/lazy.ts",
    "side_effect_imports examples/basic/src/pages/index.astro -> examples/basic/src/scripts/card.ts",
    "side_effect_imports packages/docs/src/pages/index.astro -> packages/docs/src/scripts/entry.ts",
    "side_effect_imports src/components/Card.astro -> src/scripts/alias.ts",
    "side_effect_imports src/components/Card.astro -> src/scripts/card.ts",
    "side_effect_imports src/pages/index.astro -> packages/browser-only/index.js",
    "side_effect_imports src/pages/index.astro -> packages/duplicate-a/browser.js",
    "side_effect_imports src/pages/index.astro -> src/scripts/client.ts",
  ]);
  // The application can also be rooted at the repository.
  assert.ok(events.some((event) => (
    event.edge?.kind === "side_effect_imports" && paths.get(event.edge.source) === "packages/docs/src/scripts/entry.ts" && paths.get(event.edge.target) === "shared/setup.ts"
  )));
  const edgesTo = (target: string) => sourceEdges.filter(({ edge }) => paths.get(edge.target) === target).map(({ edge }) => edge);
  assert.deepEqual(edgesTo("src/scripts/lazy.ts").map((edge) => edge.environment), ["server"]);
  // Two packages have this name, and leaving out the server files does not tell which one is meant.
  assert.deepEqual(edgesTo("packages/duplicate-a/browser.js").map((edge) => edge.resolution_status), ["candidates"]);
  const browserOnly = sourceEdges.filter(({ edge }) => /(?:track|card|alias|client|env\/browser|browser-only\/index)\.[jt]s$/u.test(paths.get(edge.target)));
  assert.equal(browserOnly.length, 7);
  for (const { edge, label } of browserOnly) {
    assert.equal(edge.environment, "browser", label);
    assert.equal(edge.resolution_status, "resolved", label);
    assert.equal(edge.precision, "exact", label);
    assert.ok(edge.condition.conditions.some((condition: Record<string, unknown>) => (
      condition.op === "eq" && condition.key === "environment" && condition.value === "browser"
    )), label);
  }
  const serverOnly = events.filter((event) => event.site?.kind === "side_effect_import" && event.site.specifier === "@site/server-only").map((event) => event.site);
  assert.deepEqual(serverOnly.map((site) => [site.resolution_status, site.reason]), [["unresolved", "package_subpath_blocked"]]);
  assert.deepEqual(
    events.filter((event) => event.diagnostic?.severity === "warning").map((event) => event.diagnostic.code)
      // This one depends on the Node.js that runs the test.
      .filter((code) => code !== "web.best_effort_node_version"),
    [],
  );
});
