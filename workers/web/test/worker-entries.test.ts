import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { inventoryFiles } from "../src/fs";
import { scan } from "../src/scanner";

async function entryPoints(context: TestContext, sources: Record<string, string>): Promise<string[]> {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), "depgraph-worker-entries-")));
  context.after(async () => rm(root, { recursive: true, force: true }));
  for (const [relative, text] of Object.entries(sources)) {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, text);
  }
  const { files } = await inventoryFiles(root);
  const { nodes } = await scan(root, files);
  return nodes.filter(({ properties }) => properties.entry_point === true).map((node) => node.display_name).sort();
}

const PACKAGE = {
  "package.json": '{"name":"worker-fixture","version":"1.0.0","type":"module"}',
  "src/worker.ts": "export default {};",
  "src/staging.ts": "export default {};",
  "src/preview.ts": "export default {};",
  "src/unused.ts": "export const unused = 1;",
};

test("the files that wrangler starts are entry points", async (context) => {
  assert.deepEqual(await entryPoints(context, PACKAGE), []);
  const json = '{ // comment\n "main": "src/worker.ts", "env": { "staging": { "main": "./src/staging.ts" }, "none": {}, "bad": 1 }, "build": { "main": "src/unused.ts" }, }';
  assert.deepEqual(await entryPoints(context, { ...PACKAGE, "wrangler.jsonc": json }), ["src/staging.ts", "src/worker.ts"]);
  assert.deepEqual(await entryPoints(context, { ...PACKAGE, "wrangler.json": '{"main":"src/worker.ts"}' }), ["src/worker.ts"]);
  const toml = [
    '# main = "src/unused.ts"',
    'name = "worker"',
    'main = "src/worker.ts" # the entry',
    "[[rules]]",
    'main = "src/unused.ts"',
    "[env.staging]",
    "main = 'src/staging.ts'",
    "[env.staging.vars]",
    'main = "src/unused.ts"',
    '[ env . "pre view" ]',
    'main = "src/preview.ts"',
  ];
  for (const newline of ["\n", "\r\n"]) {
    assert.deepEqual(
      await entryPoints(context, { ...PACKAGE, "wrangler.toml": toml.join(newline) }),
      ["src/preview.ts", "src/staging.ts", "src/worker.ts"],
    );
  }
});

test("main of another table or inside a string is not an entry point", async (context) => {
  const staging = '[env.staging]\nmain = "src/staging.ts"\n';
  const texts = [
    `[vars]\nmain = "src/unused.ts"\n${staging}`,
    `\uFEFF[[rules]]\nmain = "src/unused.ts"\n${staging}`,
    `note = """\nmain = "src/unused.ts"\n\\"""\nmain = "src/unused.ts"\n"""\n${staging}`,
    `note = '''\n[env.x]\nmain = "src/unused.ts"\n'''\n${staging}`,
    `note = "# '''"\n${staging}note = "'''"\n`,
    `# """\n${staging}# """\n`,
  ];
  for (const text of texts) {
    assert.deepEqual(await entryPoints(context, { ...PACKAGE, "wrangler.toml": text }), ["src/staging.ts"], text);
  }
  for (const elements of ['["src"],', '["src"]', '["src"] # last\n\n', '["src"]\n  , ["lib"]']) {
    const text = `dirs = [\n  ${elements}\n]\nmain = "src/worker.ts"\n[vars]\nmain = "src/unused.ts"\n`;
    assert.deepEqual(await entryPoints(context, { ...PACKAGE, "wrangler.toml": text }), ["src/worker.ts"], text);
  }
});

test("a configuration that names no file of the package marks nothing", async (context) => {
  for (const text of ["{broken", "[]", '{"main":1}', '{"main":"src/missing.ts"}', '{"main":"../outside.ts"}', '{"env":["src/worker.ts"]}']) {
    assert.deepEqual(await entryPoints(context, { ...PACKAGE, "wrangler.json": text }), [], text);
  }
});

test("a configuration outside every package marks nothing", async (context) => {
  const sources = {
    "app/package.json": PACKAGE["package.json"],
    "app/src/worker.ts": "export default {};",
    "cloudflare.config.ts": 'export default { worker: { entrypoint: "./app/src/worker.ts" } };',
  };
  assert.deepEqual(await entryPoints(context, sources), []);
});

test("a literal entrypoint of cloudflare.config.ts is an entry point", async (context) => {
  const config = 'export default { worker: {\n // entrypoint: "./src/unused.ts"\n entrypoint: "./src/worker.ts", "name": "w" } };';
  assert.deepEqual(await entryPoints(context, { ...PACKAGE, "cloudflare.config.ts": config }), ["src/worker.ts"]);
  for (const text of ['({ "entrypoint": `./src/worker.ts` })', "({ name, 'entrypoint': './src/worker.ts' /* the entry */ })"]) {
    assert.deepEqual(await entryPoints(context, { ...PACKAGE, "cloudflare.config.ts": `export default ${text};` }), ["src/worker.ts"], text);
  }
  for (const type of ["as const", "satisfies string", "as const satisfies string", "as string | undefined", 'satisfies Types.Path<"x", { a: string }>[]', "satisfies (string | undefined)", 'as import("./types").Path', "as (typeof paths)[number]"]) {
    const text = `export default { entrypoint: "./src/worker.ts" ${type} };`;
    assert.deepEqual(await entryPoints(context, { ...PACKAGE, "cloudflare.config.ts": text }), ["src/worker.ts"], type);
  }
  const unread = [
    "const entrypoint = './src/unused.ts'; export default { worker: { entrypoint: `./src/${name}.ts` } };",
    `const example = 'entrypoint: "./src/unused.ts"'; export default {};`,
    `const example = \`{ entrypoint: "./src/unused.ts" }\`; export default {};`,
    `export default { worker: { entrypoint: "./src/unused.ts" + suffix } };`,
    `export default { worker: { entrypoint: "./src/unused.ts".replace("unused", name) } };`,
    `export default { worker: { entrypoint: "./src/unused.ts" as const + suffix } };`,
    `export default { worker: { entrypoint: "./src/unused.ts" satisfies string + suffix } };`,
    `export default { worker: { entrypoint: "./src/unused.ts" as Exclude<string, undefined> + suffix } };`,
    `export default { worker: other ? entrypoint : "./src/unused.ts" };`,
  ];
  for (const text of unread) {
    assert.deepEqual(await entryPoints(context, { ...PACKAGE, "cloudflare.config.ts": text }), [], text);
  }
});

test("a configuration of Wrangler marks the files of its own package and of the packages below its directory", async (context) => {
  const packages = {
    "package.json": '{"name":"root","private":true,"workspaces":["apps/*"]}',
    "cloudflare.config.ts": 'export default { worker: { entrypoint: "./apps/a/src/other.ts" } };',
    "apps/b/package.json": '{"name":"b","version":"1.0.0"}',
    "apps/b/wrangler.json": '{"main":"../a/src/other.ts"}',
    "apps/a/package.json": '{"name":"a","version":"1.0.0"}',
    "apps/a/wrangler.json": '{"main":"src/worker.ts"}',
    "apps/a/src/worker.ts": "export default {};",
    "apps/a/src/other.ts": "export default {};",
  };
  assert.deepEqual(await entryPoints(context, packages), ["apps/a/src/worker.ts"]);
  const root = { "wrangler.toml": 'main = "apps/a/src/other.ts"' };
  assert.deepEqual(await entryPoints(context, { ...packages, ...root }), ["apps/a/src/other.ts", "apps/a/src/worker.ts"]);
  const nested = { "apps/a/src/package.json": '{"type":"module"}' };
  assert.deepEqual(await entryPoints(context, { ...packages, ...nested }), ["apps/a/src/worker.ts"]);
});
