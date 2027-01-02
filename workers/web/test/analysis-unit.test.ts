import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import {
  analysisUnitLogicalProfileId,
  analysisUnitProfileId,
  parseAnalysisUnitRequest,
  protocolLineBytes,
  validateAnalysisUnitForRoot,
  withReadWitness,
  type AnalysisUnitRequest,
} from "../src/analysis-unit";
import { scan } from "../src/scanner";
import { walkFiles } from "../src/fs";
import type { ProgressReporter } from "../src/progress";
import { BASE_PROFILE_ID } from "../src/types";

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.entries(value as Record<string, unknown>)
      .filter(([key]) => !["id", "profile_id", "site_id", "file_id"].includes(key))
      .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)
      .map(([key, nested]) => `${JSON.stringify(key)}:${stableJson(nested)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function canonicalGraph(model: Awaited<ReturnType<typeof scan>>): Record<string, string[]> {
  const nodeKeys = new Map(model.nodes.map((node) => [
    node.id,
    stableJson({ kind: node.kind, locator: node.locator, display_name: node.display_name, properties: node.properties }),
  ]));
  const siteKeys = new Map(model.sites.map((site) => [
    site.id,
    stableJson({
      ...site,
      source: nodeKeys.get(site.source) ?? `missing:${site.source}`,
      target_ids: site.target_ids.map((id) => nodeKeys.get(id) ?? `missing:${id}`),
    }),
  ]));
  return {
    nodes: [...nodeKeys.values()].sort(),
    sites: [...siteKeys.values()].sort(),
    edges: model.edges.map((edge) => stableJson({
      ...edge,
      source: nodeKeys.get(edge.source) ?? `missing:${edge.source}`,
      target: nodeKeys.get(edge.target) ?? `missing:${edge.target}`,
      site_id: edge.site_id === null ? null : siteKeys.get(edge.site_id) ?? `missing:${edge.site_id}`,
    })).sort(),
    files: model.files.map((file) => stableJson(file)).sort(),
  };
}

function progressRecorder(): { reporter: ProgressReporter; events: Array<{ status: string; phase: string; detail: Record<string, string | number | boolean> }> } {
  const events: Array<{ status: string; phase: string; detail: Record<string, string | number | boolean> }> = [];
  const record = (status: string, phase: string, detail: Readonly<Record<string, string | number | boolean>> = {}): void => {
    events.push({ status, phase, detail: { ...detail } });
  };
  return {
    events,
    reporter: {
      start: (phase, detail) => record("start", phase, detail),
      checkpoint: (phase, detail) => record("checkpoint", phase, detail),
      complete: (phase, detail) => record("complete", phase, detail),
    },
  };
}

test("metadata outside a nested analysis unit is limited to ancestor manifests and shared static metadata", () => {
  const request = {
    contract_version: "depgraph-analysis-unit-v2",
    unit_id: "web:nested", adapter: "web", unit_root: "apps/web",
    source_paths: ["apps/web/index.ts"], context_paths: ["apps/web/index.ts"],
    auxiliary_paths: [
      "package.json", "packages/config/tsconfig.base.json", "pnpm-lock.main.yaml", "pnpm-lock.yaml", "pnpm-workspace.yaml", "tsconfig.json",
    ],
    stage: "syntax", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1,
    context_fingerprint: "a".repeat(64),
  };
  assert.deepEqual(parseAnalysisUnitRequest(request).auxiliary_paths, request.auxiliary_paths);
  for (const auxiliary of ["apps/other/package.json", "../package.json", "../tsconfig.json", "base.json", "next.config.mjs"]) {
    assert.throws(() => parseAnalysisUnitRequest({ ...request, auxiliary_paths: [auxiliary] }));
  }
  const limits = { witness_line_bytes: 1024, witness_stream_bytes: 4096 };
  assert.deepEqual(
    [parseAnalysisUnitRequest({ ...request, ...limits }).witness_line_bytes, parseAnalysisUnitRequest({ ...request, ...limits }).witness_stream_bytes],
    [1024, 4096],
  );
  assert.equal(
    parseAnalysisUnitRequest(JSON.parse(JSON.stringify({ ...request, ...limits }).replace("4096", "18446744073709551615"))).witness_stream_bytes,
    Number.MAX_SAFE_INTEGER,
  );
  for (const invalid of [{ witness_line_bytes: 1024 }, { ...limits, witness_stream_bytes: 0 }, { ...limits, witness_line_bytes: "1024" }]) {
    assert.throws(() => parseAnalysisUnitRequest({ ...request, ...invalid }), /witness_/);
  }
});

test("assigned TanStack configuration retains virtual routes without native dependency ownership", async () => {
  const root = fileURLToPath(new URL("./fixtures/polyglot", import.meta.url));
  const source = "apps/router/depgraph-build.mjs";
  const config = "apps/router/vite.config.ts";
  const request = parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:router", adapter: "web",
    unit_root: "apps/router", source_paths: [source], context_paths: [source, config],
    auxiliary_paths: ["apps/router/package.json", config, "package.json"],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 2,
    context_fingerprint: "c".repeat(64),
  });
  const files = await walkFiles(root);
  const model = await scan(root, files, [], undefined, request);
  const virtual = model.nodes.find((node) => node.kind === "route" && node.properties.route_kind === "tanstack-virtual-route");
  assert.ok(virtual);
  assert.equal(virtual.properties.route_pattern, "/router/virtual");
  const registration = model.sites.find((site) => site.target_ids.includes(virtual.id) && site.kind === "route_entry");
  assert.ok(registration?.evidence.some((item) => item.path === config));
  assert.equal(model.sites.some((site) => site.evidence.some((item) => item.path === config
    && item.extractor === "typescript-native-typechecker")), false);
  const siblingRequest = { ...request, chunk_id: "chunk-1", chunk_index: 1, auxiliary_paths: [] };
  const sibling = await scan(root, files, [], undefined, parseAnalysisUnitRequest(siblingRequest));
  assert.equal(sibling.nodes.some((node) => node.properties.route_kind === "tanstack-virtual-route"), false);
  // The core joins the batches of a unit only when they compiled the same project.
  assert.deepEqual([model, sibling].map((batch) => batch.typeScriptProject.rootFiles), [2, 2]);
  assert.equal(sibling.files.some((file) => file.path === config), false);
  const missingRelations = "relations_between_source_batches_not_emitted";
  const whole = await scan(root, files, [], undefined, parseAnalysisUnitRequest({ ...request, chunk_count: 1 }));
  assert.deepEqual([model, whole].map((batch) => batch.frameworkSemantic.completionLedger
    .map((entry) => [entry.framework, entry.reasons.includes(missingRelations)])), [[["tanstack-router", true]], [["tanstack-router", false]]]);
});

test("a Router package without route files names the Router in each batch that uses it", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-router-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  const sources = {
    "link.tsx": 'import { Link } from "@tanstack/react-router";\nexport const Nav = () => <Link to="/about" />;\n',
    "plain.ts": "export const plain = 1;\n",
    "router.ts": 'import { createRootRoute, createRoute } from "@tanstack/react-router";\n'
      + "const root = createRootRoute();\n"
      + 'const about = createRoute({ getParentRoute: () => root, path: "/about" });\n'
      + "export const tree = root.addChildren([about]);\n",
  };
  const config = 'export default { virtualRouteConfig: { type: "root", children: [] } };\n';
  await writeFile(path.join(root, "package.json"), '{"name":"app","dependencies":{"@tanstack/react-router":"1.0.0"}}');
  await writeFile(path.join(root, "vite.config.ts"), config);
  for (const [name, source] of Object.entries(sources)) await writeFile(path.join(root, name), source);
  const files = await walkFiles(root);
  const batch = async (sourcePaths: string[], chunkIndex: number, chunkCount: number) => {
    const model = await scan(root, files, [], undefined, parseAnalysisUnitRequest({
      contract_version: "depgraph-analysis-unit-v2", unit_id: "web:app", adapter: "web",
      unit_root: ".", source_paths: sourcePaths, context_paths: [...Object.keys(sources), "vite.config.ts"],
      auxiliary_paths: chunkIndex === 0 ? ["vite.config.ts"] : [],
      stage: "semantic", chunk_id: `chunk-${chunkIndex}`, chunk_index: chunkIndex, chunk_count: chunkCount,
      context_fingerprint: "c".repeat(64),
    }));
    return {
      frameworks: model.detectedFrameworks,
      status: model.frameworkSemantic.status,
      reported: model.coverage.reasons.includes("framework_semantic_incomplete"),
      routes: model.nodes.filter((node) => node.kind === "route").map((node) => node.properties.route_kind).sort(),
      links: model.sites.filter((site) => site.kind === "navigates_to").map((site) => site.resolution_status),
    };
  };
  const router = { frameworks: ["tanstack-router"], status: "emitted", reported: true };
  const codeRoutes = ["tanstack-code-root-route", "tanstack-code-route"];
  const virtualRoutes = ["tanstack-virtual-root-route"];
  assert.deepEqual(await batch(Object.keys(sources), 0, 1), { ...router, routes: [...codeRoutes, ...virtualRoutes], links: ["resolved"] });
  assert.deepEqual(await batch(["link.tsx"], 0, 3), { ...router, routes: virtualRoutes, links: ["unresolved"] });
  assert.deepEqual(await batch(["plain.ts"], 1, 3), { frameworks: [], status: "not-emitted", reported: false, routes: [], links: [] });
  assert.deepEqual(await batch(["router.ts"], 2, 3), { ...router, routes: codeRoutes, links: [] });
});

test("a context config that cannot declare Router routes stays out of the project", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-config-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, "package.json"), '{"name":"app","dependencies":{"react":"19.0.0"}}');
  await writeFile(path.join(root, "vite.config.ts"), "export default {};\n");
  await writeFile(path.join(root, "a.ts"), "export const a = 1;\n");
  const model = await scan(root, await walkFiles(root), [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:app", adapter: "web",
    unit_root: ".", source_paths: ["a.ts"], context_paths: ["a.ts", "vite.config.ts"], auxiliary_paths: ["vite.config.ts"],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1,
    context_fingerprint: "c".repeat(64),
  }));
  assert.equal(model.typeScriptProject.rootFiles, 1);
});

test("an isolated Astro endpoint obtains its own export proof without another import site", async () => {
  const root = fileURLToPath(new URL("./fixtures/polyglot", import.meta.url));
  const source = "apps/astro-app/src/pages/api/status.ts";
  const request = parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:astro", adapter: "web",
    unit_root: "apps/astro-app", source_paths: [source], context_paths: [source],
    auxiliary_paths: ["apps/astro-app/package.json", "package.json"],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1,
    context_fingerprint: "c".repeat(64),
  });
  const model = await scan(root, await walkFiles(root), [], undefined, request);
  const handler = model.sites.find((site) => site.kind === "handled_by");
  assert.equal(handler?.specifier, "GET");
  assert.equal(handler?.resolution_status, "resolved");
  assert.equal(handler?.precision, "exact");
  assert.ok(model.nodes.some((node) => node.kind === "symbol" && node.display_name === "GET"
    && handler?.target_ids.includes(node.id)));
});

test("an Astro page keeps its graph when it renders components of another analysis unit", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-astro-cross-unit-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  const page = "apps/web/src/pages/index.astro";
  const local = "apps/web/src/Local.astro";
  const card = "packages/ui/src/Card.astro";
  const button = "packages/ui/src/button.tsx";
  const sources: Record<string, string> = {
    "package.json": '{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}',
    "apps/web/package.json": '{"name":"web","private":true,"dependencies":{"astro":"5.0.0"}}',
    "packages/ui/package.json": '{"name":"ui","version":"1.0.0"}',
    [page]: `---
import Card from "../../../../packages/ui/src/Card.astro";
import Guide from "../../../../packages/ui/src/guide.md";
import Local from "../Local.astro";
import { Button } from "../button";
import { Button as Direct } from "../../../../packages/ui/src/button";
---
<Local /><Card client:load /><Guide /><Button /><Direct />
`,
    [local]: "<p>local</p>\n",
    "apps/web/src/button.ts": 'export { Button } from "../../../packages/ui/src/button";\n',
    [card]: "<p>card</p>\n",
    "packages/ui/src/guide.md": "# guide\n",
    [button]: "export function Button() { return null; }\n",
  };
  for (const [relative, source] of Object.entries(sources)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  const files = await walkFiles(root);
  const scanUnit = (unitRoot: string, sourcePaths: string[], contextPaths: string[], stage: "syntax" | "semantic") => (
    scan(root, files, [], undefined, parseAnalysisUnitRequest({
      contract_version: "depgraph-analysis-unit-v2", unit_id: `web:${unitRoot}`, adapter: "web", unit_root: unitRoot,
      source_paths: sourcePaths, context_paths: contextPaths,
      auxiliary_paths: [`${unitRoot}/package.json`, "package.json"].sort(),
      stage, chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1, context_fingerprint: "d".repeat(64),
    }))
  );
  const webPaths = [local, "apps/web/src/button.ts", page];
  // Both units emit the imported file, and the scan joins only equal records.
  const [webCard, uiCard] = (await Promise.all([
    scanUnit("apps/web", webPaths, webPaths, "syntax"),
    scanUnit("packages/ui", [card, button], [card, button], "syntax"),
  ])).map(({ nodes }) => nodes.find((node) => node.kind === "file" && node.properties.path === card));
  assert.ok(webCard && uiCard?.properties.content_hash);
  assert.deepEqual({ ...webCard.properties, profile_id: null }, { ...uiCard.properties, profile_id: null });

  const web = await scanUnit("apps/web", webPaths, [...webPaths, button], "semantic");
  assert.deepEqual(web.diagnostics.filter(({ code }) => code === "web.astro_semantic_delta_discarded"), []);
  const names = new Map(web.nodes.map((node) => [node.id, node.display_name]));
  const rendered = web.sites
    .filter((site) => ["renders", "hydrates", "client_boundary"].includes(site.kind))
    .map((site) => `${site.kind} ${site.specifier} -> ${site.reason ?? site.target_ids.map((id) => names.get(id)).join()}`)
    .sort();
  assert.deepEqual(rendered, [
    "renders / -> index.astro",
    "renders Button -> astro_component_file_not_covered",
    "renders Card -> astro_component_file_not_covered",
    "renders Direct -> astro_component_file_not_covered",
    "renders Guide -> astro_component_file_not_covered",
    "renders Local -> Local.astro",
  ]);
});

test("framework analysis profiles declare exactly their projected completeness ledger", async () => {
  const root = fileURLToPath(new URL("./fixtures/polyglot", import.meta.url));
  const files = await walkFiles(root);
  for (const stage of ["syntax", "semantic"] as const) {
    const request = parseAnalysisUnitRequest({
      contract_version: "depgraph-analysis-unit-v2",
      unit_id: "web:next", adapter: "web", unit_root: "apps/next-app",
      source_paths: ["apps/next-app/src/pages/about.tsx"],
      context_paths: ["apps/next-app/src/pages/about.tsx"],
      auxiliary_paths: ["apps/next-app/package.json", "package.json"],
      stage, chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1,
      context_fingerprint: "b".repeat(64),
    });
    const model = await scan(root, files, [], undefined, request);
    assert.deepEqual(model.detectedFrameworks, model.frameworkSemantic.completionLedger.map((entry) => entry.framework));
    assert.deepEqual(model.detectedFrameworks, stage === "syntax" ? [] : ["next"]);
    const primaryTypeChecker = (record: { evidence: readonly { kind: string; extractor: string }[] }): boolean => (
      record.evidence[0]?.kind === "semantic" && record.evidence[0]?.extractor === "typescript-native-typechecker"
    );
    assert.equal(model.typeScriptProject.semanticRelations, model.edges.filter(primaryTypeChecker).length);
    assert.equal(model.typeScriptProject.semanticSites, model.sites.filter(primaryTypeChecker).length);
    if (model.frameworkSemantic.completionStatus === "incomplete") {
      assert.ok(model.coverage.reasons.includes("framework_semantic_incomplete"));
      assert.ok(!model.coverage.completeness.includes("semantic-complete"));
    }
  }
});

test("analysis-unit profiles differ by chunk while logical stage identity stays stable", () => {
  const common = {
    contract_version: "depgraph-analysis-unit-v2" as const,
    unit_id: "web:project",
    adapter: "web" as const,
    unit_root: ".",
    source_paths: ["src/entry.ts"],
    stage: "semantic" as const,
    context_paths: ["src/entry.ts", "src/shared.ts"],
    auxiliary_paths: [],
    context_fingerprint: "a".repeat(64),
  };
  const first = parseAnalysisUnitRequest({ ...common, chunk_id: "chunk-a", chunk_index: 0, chunk_count: 2 });
  const second = parseAnalysisUnitRequest({ ...common, chunk_id: "chunk-b", chunk_index: 1, chunk_count: 2 });
  assert.notEqual(analysisUnitProfileId(first, BASE_PROFILE_ID), analysisUnitProfileId(second, BASE_PROFILE_ID));
  assert.equal(
    analysisUnitLogicalProfileId(first, BASE_PROFILE_ID),
    analysisUnitLogicalProfileId(second, BASE_PROFILE_ID),
  );
});

test("a read witness is dropped part by part until the profile event fits the line and output limits", () => {
  const event = { event: "profile_declared", profile: { id: "web", properties: { language: "web" } } };
  const witness = {
    web_node_modules_probes: JSON.stringify(["node_modules/".concat("x".repeat(2_000))]),
    web_node_modules_reads: JSON.stringify({ read: "0", digest: "0".repeat(64) }),
    web_lockfile_reads: "[]",
    web_lockfile_projection: "1".repeat(64),
  };
  const limits = (line: number, stream = 1 << 30) =>
    ({ witness_line_bytes: line, witness_stream_bytes: stream }) as AnalysisUnitRequest;
  const keys = (value: typeof event) => Object.keys(value.profile.properties).sort();
  const everything = withReadWitness(event, witness, limits(1 << 20), 0);
  assert.deepEqual(keys(everything), ["language", ...Object.keys(witness)].sort());
  const full = protocolLineBytes(everything);
  assert.deepEqual(withReadWitness(event, witness, limits(full), 0), everything, "a line exactly at the limit fits");
  const lockfileOnly = withReadWitness(event, witness, limits(full - 1), 0);
  assert.deepEqual(keys(lockfileOnly), ["language", "web_lockfile_projection", "web_lockfile_reads"]);
  assert.deepEqual(withReadWitness(event, witness, limits(protocolLineBytes(lockfileOnly) - 1), 0), event);
  // The other lines of the stream count against the output limit.
  assert.deepEqual(withReadWitness(event, witness, limits(1 << 20, full + 100), 100), everything);
  assert.deepEqual(keys(withReadWitness(event, witness, limits(1 << 20, full + 100), 101)), keys(lockfileOnly));
});

test("analysis-unit path lists use protocol UTF-8 ordering", () => {
  const paths = ["src/\uE000.ts", "src/\u{10000}.ts"];
  assert.doesNotThrow(() => parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2",
    unit_id: "web:utf8-paths",
    adapter: "web",
    unit_root: ".",
    source_paths: paths,
    stage: "syntax",
    context_paths: paths,
    auxiliary_paths: [],
    context_fingerprint: "f".repeat(64),
    chunk_id: "chunk-0",
    chunk_index: 0,
    chunk_count: 1,
  }));
});

test("semantic source batches keep context targets while bounding dependency traversal", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const relativePaths = [
    "package.json",
    "tsconfig.json",
    "src/entry.ts",
    "src/shared.ts",
    "src/other.ts",
  ];
  const contents = [
    JSON.stringify({ name: "analysis-unit-fixture", version: "1.0.0" }),
    JSON.stringify({ compilerOptions: { module: "preserve", moduleResolution: "bundler", target: "esnext" } }),
    'import { shared } from "./shared";\nexport const result = shared();\n',
    'export function shared(): string { return "shared"; }\n',
    'export function other(): string { return "other"; }\n',
  ];
  const files = await Promise.all(relativePaths.map(async (relative, index) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, contents[index]!);
    return file;
  }));
  const request = parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2",
    unit_id: "web:analysis-unit-fixture",
    adapter: "web",
    unit_root: ".",
    source_paths: ["src/entry.ts"],
    stage: "semantic",
    context_paths: ["src/entry.ts", "src/other.ts", "src/shared.ts"],
    auxiliary_paths: ["package.json", "tsconfig.json"],
    context_fingerprint: "b".repeat(64),
    chunk_id: "chunk-0",
    chunk_index: 0,
    chunk_count: 1,
  });
  await validateAnalysisUnitForRoot(root, files, request);
  const recorded = progressRecorder();
  const model = await scan(root, files, [], recorded.reporter, request);

  assert.deepEqual(model.files.map((file) => file.path), ["package.json", "src/entry.ts", "tsconfig.json"]);
  assert.ok(model.nodes.some((node) => node.kind === "symbol" && node.properties.source_path === "src/shared.ts"));
  const sharedFile = model.nodes.find((node) => node.kind === "file" && node.properties.path === "src/shared.ts");
  assert.ok(sharedFile, "a context-only declaration file is retained as a semantic target witness");
  assert.ok(!model.files.some((file) => file.path === "src/shared.ts"));
  assert.ok(!model.edges.some((edge) => edge.kind === "contains" && edge.target === sharedFile?.id));
  assert.ok(model.edges.some((edge) => edge.kind === "declares" && edge.source === sharedFile?.id));
  assert.match(String(sharedFile?.properties.content_hash), /^sha256:[0-9a-f]{64}$/u);
  assert.match(String(sharedFile?.properties.analysis_hash), /^sha256:[0-9a-f]{64}$/u);
  assert.ok(!model.nodes.some((node) => node.kind === "file" && node.properties.path === "src/other.ts"));
  assert.ok(model.sites.length > 0);
  assert.ok(model.sites.every((site) => site.evidence.every((evidence) => (
    evidence.path === "src/entry.ts" || evidence.path === "package.json" || evidence.path === "tsconfig.json"
  ))));
  assert.ok(model.coverage.completeness.includes("semantic-complete"));
  const astTransfer = recorded.events.find((event) => event.phase === "typescript_ast_transfer" && event.status === "complete");
  assert.equal(astTransfer?.detail.context_source_files, 3);
  assert.equal(astTransfer?.detail.source_files, 2);
  assert.equal(astTransfer?.detail.ast_retained_source_files, 2);
  assert.ok(Number(astTransfer?.detail.ast_retained_source_bytes) > 0);
  const dependencyProgress = recorded.events.filter((event) => event.phase === "typescript_dependency_graph" && event.status === "start");
  assert.deepEqual(dependencyProgress.at(-1)?.detail, { context_source_files: 3, source_files: 1 });

  const syntaxRequest = parseAnalysisUnitRequest({ ...request, stage: "syntax", chunk_count: 2 });
  const inventoryIssues = [{ path: "package.json", reason: "unreadable_path" as const, detail: "synthetic diagnostic" }];
  const importingBatch = await scan(root, files, inventoryIssues, undefined, syntaxRequest);
  const owningBatch = await scan(root, files, inventoryIssues, undefined, parseAnalysisUnitRequest({
    ...syntaxRequest, source_paths: ["src/shared.ts"], chunk_id: "chunk-1", chunk_index: 1,
  }));
  const importedFile = importingBatch.nodes.find((node) => node.kind === "file" && node.properties.path === "src/shared.ts");
  const ownedFile = owningBatch.nodes.find((node) => node.kind === "file" && node.properties.path === "src/shared.ts");
  assert.ok(importedFile && ownedFile);
  assert.equal(importedFile.id, ownedFile.id);
  assert.equal(importedFile.id, sharedFile.id, "syntax and semantic stages share the same file identity");
  assert.equal(stableJson(importedFile), stableJson(ownedFile), "syntax context file and owner must have identical hash witnesses");
  const otherProject = await scan(root, files, [], undefined, parseAnalysisUnitRequest({
    ...request, unit_id: "web:another-project", source_paths: ["src/shared.ts"],
  }));
  const otherFile = otherProject.nodes.find((node) => node.kind === "file" && node.properties.path === "src/shared.ts");
  assert.ok(otherFile);
  assert.equal(otherFile.id, sharedFile.id, "a referenced file keeps its identity in its owning project");
  assert.equal(stableJson(otherFile), stableJson(sharedFile));
  assert.ok(!importingBatch.files.some((file) => file.path === "src/shared.ts"));
  const importingDiagnostic = importingBatch.diagnostics.find((diagnostic) => diagnostic.code === "web.source_inventory_skipped");
  const owningDiagnostic = owningBatch.diagnostics.find((diagnostic) => diagnostic.code === "web.source_inventory_skipped");
  assert.ok(importingDiagnostic && owningDiagnostic);
  assert.equal(importingDiagnostic.id, owningDiagnostic.id, "one logical diagnostic must not be duplicated per chunk");
});

test("semantic source batches retain ambient declarations in the full compiler context", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-ambient-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const relativePaths = [
    "app/package.json",
    "app/src/index.ts",
    "packages/types/global.d.ts",
  ];
  const contents = [
    JSON.stringify({ name: "@fixture/app", version: "1.0.0" }),
    "export const answer: number = globalAnswer();\n",
    "declare function globalAnswer(): number;\n",
  ];
  const files = await Promise.all(relativePaths.map(async (relative, index) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, contents[index]!);
    return file;
  }));
  const common = {
    contract_version: "depgraph-analysis-unit-v2" as const,
    unit_id: "web:ambient-context",
    adapter: "web" as const,
    unit_root: "app",
    source_paths: ["app/src/index.ts"],
    stage: "semantic" as const,
    auxiliary_paths: [],
    context_fingerprint: "e".repeat(64),
    chunk_id: "chunk-0",
    chunk_index: 0,
    chunk_count: 1,
  };
  const withoutAmbient = parseAnalysisUnitRequest({
    ...common,
    context_paths: ["app/src/index.ts"],
  });
  const withAmbient = parseAnalysisUnitRequest({
    ...common,
    context_paths: ["app/src/index.ts", "packages/types/global.d.ts"],
  });
  await validateAnalysisUnitForRoot(root, files, withoutAmbient);
  await validateAnalysisUnitForRoot(root, files, withAmbient);

  const incomplete = await scan(root, files, [], undefined, withoutAmbient);
  assert.ok(incomplete.diagnostics.some((diagnostic) => (
    diagnostic.code === "web.typescript_semantic_scaffold_diagnostic"
      && diagnostic.message.includes("Cannot find name 'globalAnswer'")
  )));

  const recorded = progressRecorder();
  const completeContext = await scan(root, files, [], recorded.reporter, withAmbient);
  assert.equal(completeContext.typeScriptProject.semanticDiagnostics, 0);
  assert.ok(!completeContext.diagnostics.some((diagnostic) => (
    diagnostic.code === "web.typescript_semantic_scaffold_diagnostic"
      && diagnostic.message.includes("globalAnswer")
  )));
  const ambientDeclaration = completeContext.nodes.find((node) => (
    node.kind === "symbol"
      && node.display_name === "globalAnswer"
      && node.properties.source_path === "packages/types/global.d.ts"
  ));
  assert.ok(ambientDeclaration, "context-only ambient declaration was omitted from the semantic graph");
  assert.ok(completeContext.edges.some((edge) => (
    edge.kind === "calls"
      && edge.target === ambientDeclaration.id
      && edge.resolution_status === "resolved"
      && edge.evidence.some((evidence) => evidence.path === "app/src/index.ts")
  )), "ambient call did not resolve to its repository declaration");
  const astTransfer = recorded.events.find((event) => (
    event.phase === "typescript_ast_transfer" && event.status === "complete"
  ));
  assert.equal(astTransfer?.detail.context_source_files, 2);
  assert.equal(astTransfer?.detail.requested_source_files, 2);
  assert.equal(astTransfer?.detail.ast_retained_source_files, 2);
});

test("source batch size and order preserve one canonical graph", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-batches-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const relativePaths = ["package.json", "tsconfig.json", "src/a.ts", "src/b.ts", "src/shared.ts"];
  const contents = [
    JSON.stringify({ name: "analysis-unit-batches", version: "1.0.0" }),
    JSON.stringify({ compilerOptions: { module: "preserve", moduleResolution: "bundler", target: "esnext" } }),
    'import { shared } from "./shared"; export const a = shared("a");\n',
    'import { shared } from "./shared"; export const b = shared("b");\n',
    'export function shared(value: string): string { return value; }\n',
  ];
  const files = await Promise.all(relativePaths.map(async (relative, index) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, contents[index]!);
    return file;
  }));
  const common = {
    contract_version: "depgraph-analysis-unit-v2" as const,
    unit_id: "web:analysis-unit-batches",
    adapter: "web" as const,
    unit_root: ".",
    stage: "semantic" as const,
    context_paths: ["src/a.ts", "src/b.ts", "src/shared.ts"],
    auxiliary_paths: [] as string[],
    context_fingerprint: "c".repeat(64),
  };
  const whole = parseAnalysisUnitRequest({
    ...common,
    source_paths: ["src/a.ts", "src/b.ts"],
    chunk_id: "whole",
    chunk_index: 0,
    chunk_count: 1,
  });
  const first = parseAnalysisUnitRequest({
    ...common,
    source_paths: ["src/a.ts"],
    chunk_id: "first",
    chunk_index: 0,
    chunk_count: 2,
  });
  const second = parseAnalysisUnitRequest({
    ...common,
    source_paths: ["src/b.ts"],
    chunk_id: "second",
    chunk_index: 1,
    chunk_count: 2,
  });
  await validateAnalysisUnitForRoot(root, files, whole);
  const wholeModel = await scan(root, files, [], undefined, whole);
  const firstModel = await scan(root, files, [], undefined, first);
  const secondModel = await scan(root, files, [], undefined, second);
  const merged = {
    ...wholeModel,
    nodes: [...firstModel.nodes, ...secondModel.nodes],
    sites: [...firstModel.sites, ...secondModel.sites],
    edges: [...new Map([...firstModel.edges, ...secondModel.edges].map((edge) => [edge.id, edge])).values()],
    files: [...firstModel.files, ...secondModel.files],
  };
  assert.deepEqual(canonicalGraph(merged), canonicalGraph(wholeModel));
  assert.notDeepEqual(firstModel.sites.map((site) => site.profile_id), secondModel.sites.map((site) => site.profile_id));
});

test("semantic source batches retain transitive workspace dependency context", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-context-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const relativePaths = [
    "frontend/package.json",
    "frontend/pnpm-workspace.yaml",
    "frontend/apps/web/package.json",
    "frontend/apps/web/tsconfig.json",
    "frontend/apps/web/src/index.ts",
    "frontend/packages/shared/package.json",
    "frontend/packages/shared/src/index.ts",
  ];
  const contents = [
    JSON.stringify({ name: "frontend", private: true }),
    "packages:\n  - apps/*\n  - packages/*\n",
    JSON.stringify({
      name: "@fixture/web",
      version: "1.0.0",
      dependencies: { "@fixture/shared": "workspace:*" },
    }),
    JSON.stringify({
      compilerOptions: {
        module: "preserve",
        moduleResolution: "bundler",
        target: "esnext",
        paths: { "@fixture/shared": ["../../packages/shared/src/index.ts"] },
      },
    }),
    'import { shared } from "@fixture/shared"; export const result = shared();\n',
    JSON.stringify({
      name: "@fixture/shared",
      version: "1.0.0",
      exports: { types: "./src/index.ts", default: "./src/index.ts" },
    }),
    'export function shared(): string { return "shared"; }\n',
  ];
  const files = await Promise.all(relativePaths.map(async (relative, index) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, contents[index]!);
    return file;
  }));
  const request = parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2",
    unit_id: "web:frontend-app",
    adapter: "web",
    unit_root: "frontend/apps/web",
    source_paths: ["frontend/apps/web/src/index.ts"],
    stage: "semantic",
    context_paths: ["frontend/apps/web/src/index.ts"],
    auxiliary_paths: [
      "frontend/apps/web/package.json",
      "frontend/apps/web/tsconfig.json",
      "frontend/package.json",
      "frontend/pnpm-workspace.yaml",
    ],
    context_fingerprint: "d".repeat(64),
    chunk_id: "chunk-0",
    chunk_index: 0,
    chunk_count: 1,
  });
  await validateAnalysisUnitForRoot(root, files, request);
  const recorded = progressRecorder();
  const model = await scan(root, files, [], recorded.reporter, request);

  assert.ok(model.files.some((file) => file.path === "frontend/package.json"));
  assert.ok(model.files.some((file) => file.path === "frontend/pnpm-workspace.yaml"));
  assert.ok(model.nodes.some((node) => (
    (node.kind === "symbol" || node.kind === "type")
      && node.properties.source_path === "frontend/packages/shared/src/index.ts"
  )));
  const sharedSymbol = model.nodes.find((node) => (
    (node.kind === "symbol" || node.kind === "type")
      && node.properties.source_path === "frontend/packages/shared/src/index.ts"
  ));
  assert.ok(sharedSymbol?.properties.package_id);
  assert.ok(model.nodes.some((node) => (
    node.kind === "package_instance"
      && node.id === sharedSymbol?.properties.package_id
      && node.properties.locator === "pnpm:workspace:@fixture/shared@1.0.0#frontend/packages/shared"
  )));
  assert.ok(model.sites.some((site) => site.specifier === "@fixture/shared"));
  assert.equal(
    model.typeScriptProject.semanticRelations,
    model.edges.filter((edge) => edge.phase === "semantic").length,
  );
  assert.ok(model.coverage.completeness.includes("semantic-complete"));
  const transfer = recorded.events.find((event) => (
    event.phase === "typescript_ast_transfer" && event.status === "complete"
  ));
  assert.equal(transfer?.detail.context_source_files, 2);
  assert.equal(transfer?.detail.source_files, 2);
  assert.equal(transfer?.detail.ast_retained_source_files, 2);
});

test("a source batch keeps the package that only its site evidence names", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-unlocated-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const source = "apps/web/index.ts";
  const contents: Record<string, string> = {
    "package.json": JSON.stringify({ name: "root", private: true, workspaces: ["apps/*", "packages/*"] }),
    "apps/web/package.json": JSON.stringify({ name: "web", version: "1.0.0" }),
    [source]: 'import "undeclared";\n',
    "packages/undeclared/package.json": JSON.stringify({ name: "undeclared", version: "1.0.0", exports: "./dist/index.js" }),
  };
  const files = await Promise.all(Object.entries(contents).map(async ([relative, content]) => {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, content);
    return file;
  }));
  const request = parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2",
    unit_id: "web:app",
    adapter: "web",
    unit_root: "apps/web",
    source_paths: [source],
    stage: "syntax",
    context_paths: [source],
    auxiliary_paths: ["apps/web/package.json", "package.json"],
    context_fingerprint: "d".repeat(64),
    chunk_id: "chunk-0",
    chunk_index: 0,
    chunk_count: 1,
  });
  const model = await scan(root, files, [], progressRecorder().reporter, request);

  const site = model.sites.find((candidate) => candidate.specifier === "undeclared");
  const packageNode = model.nodes.find((node) => node.properties.locator === "npm:workspace:undeclared@1.0.0#packages/undeclared");
  assert.ok(packageNode);
  assert.deepEqual(site?.evidence[0]?.properties?.unlocated_targets, {
    packages: [
      { package_id: packageNode.id, missing_paths: ["d.ts", "js", "jsx", "ts", "tsx"].map((suffix) => `packages/undeclared/dist/index.${suffix}`) },
    ],
    files: [],
    complete: true,
  });
});

test("unsupported README inventory remains a skipped file in both stages, not syntax failures", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-unsupported-file-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, "README.md"), "# Documentation\n");
  for (const stage of ["syntax", "semantic"]) {
    const request = parseAnalysisUnitRequest({
      contract_version: "depgraph-analysis-unit-v2", unit_id: "web:readme", adapter: "web", unit_root: ".",
      source_paths: ["README.md"], context_paths: ["README.md"], auxiliary_paths: [],
      stage, chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1, context_fingerprint: "a".repeat(64),
    });
    const model = await scan(root, [path.join(root, "README.md")], [], undefined, request);
    assert.equal(model.coverage.files_discovered, 1);
    assert.equal(model.coverage.files_skipped, 1);
    assert.equal(model.coverage.unsupported_syntax, 0);
    assert.equal(model.files[0]?.skip_reason, "unsupported_file_kind");
    assert.ok(model.coverage.reasons.includes("unsupported_file_kind"));
    assert.deepEqual(model.coverage.completeness, []);
    if (stage === "syntax") assert.ok(model.diagnostics.some((diagnostic) => diagnostic.code === "web.unsupported_file_kind"));
  }
});

test("a Next page that loads a component of another package with next/dynamic keeps its graph", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-next-dynamic-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const page = "apps/web/app/page.tsx";
  const heavy = "packages/ui/src/heavy.tsx";
  const contents: Record<string, string> = {
    "package.json": JSON.stringify({ name: "root", private: true, workspaces: ["apps/*", "packages/*"] }),
    "apps/web/package.json": JSON.stringify({ name: "web", private: true, dependencies: { next: "16.5.3" } }),
    "packages/ui/package.json": JSON.stringify({ name: "ui", version: "1.0.0" }),
    [page]: 'import dynamic from "next/dynamic";\nconst Heavy = dynamic(() => import("../../../packages/ui/src/heavy"));\nexport default function Page() { return <Heavy />; }\n',
    [heavy]: "export default function Heavy() { return null; }\n",
  };
  for (const [relative, content] of Object.entries(contents)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), content);
  }
  const model = await scan(root, await walkFiles(root), [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:next-dynamic", adapter: "web",
    unit_root: "apps/web", source_paths: [page], context_paths: [page, heavy],
    auxiliary_paths: ["apps/web/package.json", "package.json"],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1,
    context_fingerprint: "d".repeat(64),
  }));
  assert.deepEqual(
    model.diagnostics.map(({ code }) => code).filter((code) => code.startsWith("web.next_")),
    ["web.next_dynamic_import_unresolved"],
  );
  const names = new Map(model.nodes.map((node) => [node.id, node.display_name]));
  assert.deepEqual(
    model.edges.filter(({ kind }) => kind === "renders")
      .map((edge) => `${names.get(edge.source)} -> ${names.get(edge.target)} ${edge.resolution_status}`).sort(),
    ["Page -> Unresolved web dependency unresolved", "next:app:page:/ -> Page resolved"],
  );
});

test("isolated TypeScript diagnostics identify their environment and omitted count", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-diagnostic-environment-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, "index.ts"), Array.from({ length: 270 }, (_, index) => `const value${index}: string = ${index};`).join("\n"));
  const model = await scan(root, [path.join(root, "index.ts")]);
  const diagnostics = model.diagnostics.filter((diagnostic) => diagnostic.code === "web.typescript_semantic_scaffold_diagnostic");
  assert.equal(diagnostics.length, 256);
  for (const diagnostic of diagnostics) {
    assert.match(diagnostic.message, /Isolated analysis environment \(not the project typecheck\)/u);
    assert.equal(diagnostic.properties?.project_typecheck, false);
  }
  const truncated = model.diagnostics.find((diagnostic) => diagnostic.code === "web.typescript_semantic_scaffold_diagnostics_truncated");
  assert.equal(truncated?.properties?.omitted_diagnostics, 14);
  assert.match(truncated?.message ?? "", /omitted 14/u);
  assert.ok(!model.coverage.completeness.includes("semantic-complete"));
});

test("a scan and an analysis unit take workspace types from the custom conditions of the tsconfig", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-custom-condition-scan-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const source = "packages/app/main.ts";
  const customConditions = { compilerOptions: { customConditions: ["development"] } };
  const contents: Record<string, string> = {
    "package.json": JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }),
    "packages/app/package.json": JSON.stringify({ name: "@w/app", version: "1.0.0", dependencies: { "@w/lib": "workspace:*" } }),
    "packages/app/tsconfig.json": JSON.stringify(customConditions),
    [source]: 'import { run } from "@w/lib";\nexport const result = run();\n',
    "packages/lib/package.json": JSON.stringify({
      name: "@w/lib", version: "1.0.0", exports: { development: "./src/index.ts", types: "./types/index.d.ts", default: "./lib/index.js" },
    }),
    "tool.config.ts": '// import("@w/lib")\n/** import("@w/lib") */\nexport default { exclude: ["@w/lib"], example: \'import("@w/lib")\' };\n',
    "tool.js": '/** @example import("@w/lib") */\nexport const example = \'/** @type {import("@w/lib")} */\';\n',
    "packages/lib/src/index.ts": "export function run(): number { return 1; }\n",
    "packages/lib/types/index.d.ts": "export declare function run(): number;\n",
    "packages/lib/lib/index.js": "export function run() { return 1; }\n",
  };
  const write = async (relative: string, content: string): Promise<void> => {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), content);
  };
  for (const [relative, content] of Object.entries(contents)) await write(relative, content);
  const unit = parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:app", adapter: "web",
    unit_root: "packages/app", source_paths: [source], context_paths: [source],
    auxiliary_paths: ["package.json", "packages/app/package.json", "packages/app/tsconfig.json"],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1,
    context_fingerprint: "c".repeat(64),
  });
  const importedFrom = async (request?: AnalysisUnitRequest): Promise<{ status: string; paths: unknown[] }> => {
    const model = await scan(root, await walkFiles(root), [], undefined, request);
    const sites = model.sites.filter((site) => site.kind === "web_import" && site.evidence.some((item) => item.path === source));
    assert.equal(sites.length, 1);
    const locators = new Map(model.nodes.map(({ id, locator }) => [id, locator]));
    const declarations = model.edges.filter((edge) => edge.kind === "declares" && sites[0]!.target_ids.includes(edge.target));
    return { status: sites[0]!.resolution_status, paths: declarations.map((edge) => locators.get(edge.source)).sort() };
  };
  const expected = { status: "resolved", paths: ["file://packages/lib/src/index.ts"] };
  assert.deepEqual(await importedFrom(), expected);
  assert.deepEqual(await importedFrom(unit), expected);
  const model = await scan(root, await walkFiles(root), [], undefined);
  const library = model.nodes.find(({ locator }) => locator === "file://packages/lib/src/index.ts")!;
  const declared = new Set(model.edges.filter((edge) => edge.kind === "declares" && edge.source === library.id).map(({ target }) => target));
  assert.equal(model.edges.filter((edge) => edge.kind === "calls" && declared.has(edge.target)).length, 1, "a file that only names the package does not change its types");

  await write("tool.js", '/** @type {typeof import("@w/lib").run} */\nexport let example;\n');
  const shared = await scan(root, await walkFiles(root), [], undefined);
  const sourceFile = shared.nodes.find(({ locator }) => locator === "file://packages/lib/src/index.ts")!;
  const declaredBySource = new Set(shared.edges.filter((edge) => edge.kind === "declares" && edge.source === sourceFile.id).map(({ target }) => target));
  assert.equal(shared.edges.filter((edge) => edge.kind === "calls" && declaredBySource.has(edge.target)).length, 0, "the JSDoc of JavaScript names the module without the condition");

  await write("packages/app/tsconfig.json", JSON.stringify({ files: ["main.ts"], references: [{ path: "./tsconfig.test.json" }] }));
  await write("packages/app/tsconfig.test.json", JSON.stringify({ ...customConditions, files: ["main.ts"] }));
  assert.deepEqual(await importedFrom(), { status: "candidates", paths: ["file://packages/lib/src/index.ts", "file://packages/lib/types/index.d.ts"] });
});

test("Next source batches keep the wrappers and shared routes that other batches own", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-next-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const component = (name: string): string => `export default function ${name}() { return null; }\n`;
  const sources: Record<string, string> = {
    "app/dash/page.jsx": component("Dash"),
    "app/layout.jsx": component("Root"),
    "pages/_app.jsx": component("OldApp"),
    "pages/_app.tsx": component("NewApp"),
    "pages/_document.jsx": component("Doc"),
    "pages/report.jsx": component("Report"),
  };
  const contents = { "package.json": JSON.stringify({ name: "next-batches", dependencies: { next: "16.5.3" } }), ...sources };
  for (const [relative, content] of Object.entries(contents)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), content);
  }
  const files = await walkFiles(root);
  const sourcePaths = Object.keys(sources);
  const scanBatch = (paths: string[], index: number, count: number) => scan(root, files, [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:next-batches", adapter: "web",
    unit_root: ".", source_paths: paths, context_paths: sourcePaths, auxiliary_paths: ["package.json"],
    stage: "semantic", chunk_id: `chunk-${index}`, chunk_index: index, chunk_count: count,
    context_fingerprint: "d".repeat(64),
  }));
  const frameworkGraph = (models: Array<Awaited<ReturnType<typeof scan>>>): { routes: string[]; parents: string[] } => {
    const nodes = models.flatMap((model) => model.nodes);
    const names = new Map(nodes.map((node) => [node.id, node.display_name]));
    return {
      routes: [...new Set(nodes
        .filter((node) => node.kind === "route" && node.properties.route_kind !== undefined)
        .map((node) => `${node.display_name} ${node.properties.source_path}`))].sort(),
      parents: models.flatMap((model) => model.edges)
        .filter((edge) => edge.kind === "parent_route" && edge.phase === "semantic")
        .map((edge) => `${names.get(edge.source)} -> ${names.get(edge.target)}`)
        .sort(),
    };
  };

  const batches = [];
  for (const [index, source] of sourcePaths.entries()) batches.push(await scanBatch([source], index, sourcePaths.length));
  const whole = frameworkGraph([await scanBatch(sourcePaths, 0, 1)]);
  const split = frameworkGraph(batches);
  assert.deepEqual(split.routes, whole.routes);
  assert.deepEqual([...new Set(split.parents)], [...new Set(whole.parents)]);
  assert.deepEqual([...new Set(whole.parents)], [
    "next:app:page:/dash -> next:app:layout:/",
    "next:pages:_app:/_next/special/_app -> next:pages:_document:/_next/special/_document",
    "next:pages:page:/report -> next:pages:_app:/_next/special/_app",
  ]);
});

test("a Next API route that re-exports a handler of another batch keeps the results of its batch", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-analysis-unit-next-api-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const contents: Record<string, string> = {
    "tsconfig.json": JSON.stringify({ compilerOptions: { jsx: "preserve", moduleResolution: "bundler", paths: { "@/*": ["./*"] } } }),
    "package.json": JSON.stringify({ name: "next-api-batch", dependencies: { next: "16.5.3" } }),
    "pages/api/own.ts": "export default function own() {}\n",
    "pages/api/shared.ts": 'export { default } from "../../server/shared";\n',
    "app/api/mixed/route.ts": 'export { GET } from "../../../server/shared";\nexport function POST() {}\n',
    "pages/api/mail.tsx": 'import Welcome from "@/server/welcome";\nexport default function mail() { return <Welcome />; }\n',
    // This page uses the component of the other batch, but does not render it.
    "pages/member.tsx": 'import ui from "@/server/welcome";\nexport default function Member() { return <ui.Card />; }\n',
    "pages/label.tsx": 'import Welcome, { label, type Text } from "@/server/welcome";\nexport default function Label() { const text: Text = label(); return <label>{Welcome.name}{text}<svg:rect /></label>; }\n',
    "server/shared.ts": "export default function shared() {}\nexport function GET() {}\n",
    "server/welcome.tsx": "export default function Welcome() { return null; }\nWelcome.Card = Welcome;\nexport interface Text {}\nexport function label() { return 1; }\n",
  };
  for (const [relative, content] of Object.entries(contents)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), content);
  }
  const model = await scan(root, await walkFiles(root), [], undefined, parseAnalysisUnitRequest({
    contract_version: "depgraph-analysis-unit-v2", unit_id: "web:next-api-batch", adapter: "web",
    unit_root: ".", source_paths: ["app/api/mixed/route.ts", "pages/api/mail.tsx", "pages/api/own.ts", "pages/api/shared.ts", "pages/label.tsx", "pages/member.tsx"],
    context_paths: ["app/api/mixed/route.ts", "pages/api/mail.tsx", "pages/api/own.ts", "pages/api/shared.ts", "pages/label.tsx", "pages/member.tsx", "server/shared.ts", "server/welcome.tsx"], auxiliary_paths: ["package.json", "tsconfig.json"],
    stage: "semantic", chunk_id: "chunk-0", chunk_index: 0, chunk_count: 2,
    context_fingerprint: "d".repeat(64),
  }));
  const names = new Map(model.nodes.map((node) => [node.id, node.display_name]));
  // The directives of the other file are unknown here, so the batch reports these routes as incomplete.
  assert.deepEqual(
    model.diagnostics.filter((diagnostic) => diagnostic.code.startsWith("web.next_")).map((diagnostic) => [diagnostic.code, diagnostic.path]).sort(),
    [
      ["web.next_component_export_unresolved", "app/api/mixed/route.ts"],
      ["web.next_component_export_unresolved", "pages/api/shared.ts"],
      ["web.next_component_import_unresolved", "pages/api/mail.tsx"],
      ["web.next_component_import_unresolved", "pages/member.tsx"],
    ],
  );
  assert.deepEqual(
    model.edges.filter((edge) => edge.phase === "semantic" && ["renders", "route_entry"].includes(edge.kind))
      .map((edge) => `${edge.kind} ${names.get(edge.source)} -> ${names.get(edge.target)}`).sort(),
    [
      "renders next:app:route:/api/mixed -> POST",
      "renders next:pages:api-route:/api/mail -> mail",
      "renders next:pages:api-route:/api/own -> own",
      "renders next:pages:page:/label -> Label",
      "renders next:pages:page:/member -> Member",
      "route_entry Label -> next:pages:page:/label",
      "route_entry Member -> next:pages:page:/member",
      "route_entry POST -> next:app:route:/api/mixed",
      "route_entry mail -> next:pages:api-route:/api/mail",
      "route_entry own -> next:pages:api-route:/api/own",
      "route_entry pages/api/shared.ts -> next:pages:api-route:/api/shared",
    ],
  );
});
