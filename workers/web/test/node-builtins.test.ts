import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { builtinModules } from "node:module";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { NODE_BUILTIN_SPECIFIERS, nodeBuiltinCliFlag, nodeBuiltinLocator } from "../src/node-builtins";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";

test("the builtin catalog covers the running Node.js version", () => {
  const missing = builtinModules.filter((specifier) => nodeBuiltinLocator(specifier) === null);
  assert.deepEqual(missing, []);
});

test("builtin identities do not depend on the Node.js version that runs the worker", () => {
  const locators = Object.fromEntries([
    "fs", "node:fs/promises", "_stream_duplex", "node:_stream_duplex", "node:sqlite", "node:ffi", "node:stream/iter",
    "sqlite", "ffi", "quic", "vfs", "stream/iter", "fs/missing", "node:not-a-real-builtin", "node:node:fs",
  ].map((specifier) => [specifier, nodeBuiltinLocator(specifier)]));
  assert.deepEqual(locators, {
    fs: "node:fs",
    "node:fs/promises": "node:fs/promises",
    _stream_duplex: "node:_stream_duplex",
    "node:_stream_duplex": "node:_stream_duplex",
    "node:sqlite": "node:sqlite",
    "node:ffi": "node:ffi",
    "node:stream/iter": "node:stream/iter",
    sqlite: null,
    ffi: null,
    quic: null,
    vfs: null,
    "stream/iter": null,
    "fs/missing": null,
    "node:not-a-real-builtin": null,
    "node:node:fs": null,
  });
  assert.equal(new Set(NODE_BUILTIN_SPECIFIERS).size, NODE_BUILTIN_SPECIFIERS.length);
  assert.ok(NODE_BUILTIN_SPECIFIERS.every((specifier) => nodeBuiltinLocator(specifier) !== null));
  assert.equal(nodeBuiltinCliFlag("node:quic"), "--experimental-quic");
  assert.equal(nodeBuiltinCliFlag("node:ffi"), null);
  assert.equal(nodeBuiltinCliFlag("node:fs"), null);
});

test("imports of flagged builtins are external and record the flag they need", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-web-node-builtins-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const flags = {
    "node:ffi": undefined,
    "node:quic": "--experimental-quic",
    "node:sqlite": undefined,
    "node:stream/iter": "--experimental-stream-iter",
    "node:vfs": "--experimental-vfs",
    "node:zlib/iter": "--experimental-stream-iter",
  };
  const specifiers = Object.keys(flags);
  await Promise.all([
    writeFile(path.join(root, "package.json"), JSON.stringify({
      name: "node-builtins", version: "1.0.0", type: "module", imports: { "#vfs": "node:vfs" },
    })),
    writeFile(path.join(root, "caller.ts"), [
      'import { dlopen } from "node:ffi";',
      'import * as vfs from "#vfs";',
      'export const library = dlopen("x");',
      "void vfs;",
      "",
    ].join("\n")),
    writeFile(path.join(root, "main.ts"), specifiers.map((specifier, index) => `export * as m${index} from "${specifier}";\n`).join("")),
  ]);
  const model = await scan(root, await walkFiles(root));
  const nodes = new Map(model.nodes.map((node) => [node.id, node]));
  const edges = model.edges.filter((edge) => edge.kind === "reexports" && edge.phase === "source");
  assert.deepEqual(edges.map((edge) => nodes.get(edge.target)?.locator).sort(), specifiers.map((specifier) => `package://${specifier}`));
  for (const edge of edges) {
    const specifier = nodes.get(edge.target)!.locator.slice("package://".length);
    assert.equal(edge.resolution_status, "external", specifier);
    assert.equal(edge.evidence[0]?.properties?.node_cli_flag, flags[specifier as keyof typeof flags], specifier);
  }
  const sourceImports = model.edges.filter((edge) => edge.kind === "imports" && edge.phase === "source");
  assert.deepEqual(sourceImports.map((edge) => [nodes.get(edge.target)?.locator, edge.evidence[0]?.properties?.node_cli_flag]).sort(), [
    ["package://node:ffi", undefined],
    ["package://node:vfs", "--experimental-vfs"],
  ]);
  const call = model.sites.find((site) => site.kind === "call");
  assert.equal(nodes.get(call?.target_ids[0] ?? "")?.locator, "external://typescript/node%3Affi");
  assert.ok(model.sites.every((site) => site.reason !== "unknown_node_builtin"));
});
