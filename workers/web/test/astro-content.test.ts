import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { walkFiles } from "../src/fs";
import type { ScanModel } from "../src/types";
import { scanBatch, scanSite, writeSite } from "./astro-site";

/** `page specifier -> files` of each call that loads content, with the reason for one that is not known. */
function contentLoads(model: ScanModel): string[] {
  const names = new Map(model.nodes.map((node) => [node.id, node.display_name]));
  return model.sites
    .filter(({ kind, specifier }) => kind === "loads" && specifier?.startsWith("astro:content"))
    .map((site) => {
      const files = site.target_ids.map((id) => names.get(id)).sort().join();
      return `${names.get(site.source)} ${site.specifier} -> ${site.resolution_status === "unresolved" ? site.reason : files}`;
    })
    .sort();
}

const config = (collections: string): string => `import { defineCollection as define } from "astro:content";
import { glob, file } from "astro/loaders";
${collections}
`;

const page = (code: string, template = ""): string => `---
import { getCollection, getEntry, getEntries, getLiveCollection, getLiveEntry } from "astro:content";
${code}
---
${template}
`;

const astro = (version: string): string => JSON.stringify({ name: "site", private: true, dependencies: { astro: version } });

test("loads the files that the loaders of the content config name", async (context) => {
  const model = await scanSite(context, {
    "src/content.config.ts": config(`
const base = "./src/data/blog";
const blog = define({ loader: glob({ pattern: "**/[^_]*.{md,mdx}", base }) });
export const collections = {
  blog,
  authors: define({ loader: file("src/data/authors.json") }),
  notes: define({ loader: glob({ pattern: ["*.md", "!draft.md"], base: "src/notes/" }) }),
  pages: define({ loader: glob({ pattern: "src/notes/one.md", base: "./" }) }),
};`),
    "src/content/blog/old.md": "old\n",
    "src/data/authors.json": '[{ "id": "amy" }]\n',
    "src/data/blog/_draft.md": "draft\n",
    "src/data/blog/Hello World.md": "hello\n",
    "src/data/blog/2026/index.mdx": "year\n",
    "src/notes/draft.md": "draft\n",
    "src/notes/one.md": "one\n",
    "src/pages/index.astro": page(`
const posts = await getCollection("blog", ({ data }) => !data.draft);
const hello = await getEntry("blog", "hello-world");
const year = await getEntry({ collection: "blog", id: "2026" });
const amy = await getEntry({ collection: "authors", id: "amy" });
const both = await getEntries([{ collection: "authors", id: "amy" }, { collection: "notes", id: "one" }]);
await getCollection("pages");
const named = await getCollection({ name: "notes", content: false });
const lost = await getEntry("blog", "lost");`),
  });
  assert.deepEqual(contentLoads(model), [
    "index.astro astro:content/authors/amy -> src/data/authors.json",
    "index.astro astro:content/authors/amy -> src/data/authors.json",
    "index.astro astro:content/blog -> src/data/blog/2026/index.mdx,src/data/blog/Hello World.md",
    "index.astro astro:content/blog/2026 -> src/data/blog/2026/index.mdx",
    "index.astro astro:content/blog/hello-world -> src/data/blog/Hello World.md",
    "index.astro astro:content/blog/lost -> astro_content_entry_not_found",
    "index.astro astro:content/notes -> src/notes/one.md",
    "index.astro astro:content/notes/one -> src/notes/one.md",
    "index.astro astro:content/pages -> src/notes/one.md",
  ]);
});

test("finds the calls of templates and endpoints", async (context) => {
  const model = await scanSite(context, {
    "src/content.config.mjs": config('export const collections = { blog: define({ loader: glob({ pattern: "*.md", base: "data" }) }) };'),
    "data/one.md": "one\n",
    "src/pages/feed.json.ts": `import * as content from "astro:content";
export const GET = async () => Response.json(await content.getCollection("blog"));
const all = Promise.all([import("../a"), content.getCollection("blog")]);
export { prerender } from "../b";
`,
    "src/pages/index.astro": page("", `<p>あ{(await getCollection("blog")).length}</p>
<List posts={await getCollection("blog")} {...await getEntry("blog", "one")} />
{(await getCollection("blog", (post) => <b>{post.id}</b>))}
<script>getCollection("blog");</script>`),
  });
  assert.deepEqual(contentLoads(model), [
    "astro:endpoint:/feed.json astro:content/blog -> data/one.md",
    "astro:endpoint:/feed.json astro:content/blog -> data/one.md",
    "index.astro astro:content/blog -> data/one.md",
    "index.astro astro:content/blog -> data/one.md",
    "index.astro astro:content/blog -> data/one.md",
    "index.astro astro:content/blog/one -> data/one.md",
  ]);
  const places = model.sites.filter(({ kind }) => kind === "loads").flatMap(({ evidence }) => evidence.slice(0, 1)).map((found) => `${found.path}:${found.start_line}:${found.start_column}`);
  const index = "src/pages/index.astro";
  assert.deepEqual(places.sort(), ["src/pages/feed.json.ts:2:52", "src/pages/feed.json.ts:3:42", `${index}:5:13`, `${index}:6:20`, `${index}:6:53`, `${index}:7:9`]);
});

test("gives the reason where only running the code tells the files", async (context) => {
  const model = await scanSite(context, {
    "src/content.config.ts": config(`
const own = { name: "own", load: async () => {} };
export const collections = {
  own: define({ loader: own }),
  computed: define({ loader: glob({ pattern: "*.md", base: new URL("./data", import.meta.url) }) }),
  ids: define({ loader: glob({ pattern: "*.md", base: "data", generateId: ({ entry }) => entry }) }),
  folder: define({ schema: {} }),
  docs: define({ loader: glob({ pattern: "*.{md,mdoc}", base: "data" }) }),
  table: define({ loader: file("data/table.toml") }),
  outside: define({ loader: glob({ pattern: "../data/*.md", base: "src" }) }),
};`),
    "data/one.md": "one\n",
    "src/content/folder/old.md": "old\n",
    "src/pages/index.astro": page(`
await getCollection("own");
await getCollection("computed");
await getCollection("ids");
await getEntry("ids", "one");
await getCollection("folder");
await getCollection("other");
await getCollection("docs");
await getCollection("table");
await getCollection("outside");
await getCollection(Astro.params.name);
await getEntries(ids);
await getLiveCollection("live");
await getLiveEntry("live", "one");`),
  });
  assert.deepEqual(contentLoads(model), [
    "index.astro astro:content/computed -> astro_content_loader_not_static",
    "index.astro astro:content/docs -> astro_content_file_type_not_read",
    "index.astro astro:content/folder -> astro_content_loader_missing",
    "index.astro astro:content/getCollection/<computed> -> astro_content_specifier_non_literal_or_unsafe",
    "index.astro astro:content/getEntries/<computed> -> astro_content_specifier_non_literal_or_unsafe",
    "index.astro astro:content/ids -> data/one.md",
    "index.astro astro:content/ids/one -> astro_content_entry_id_not_static",
    "index.astro astro:content/live -> astro_content_live_loader",
    "index.astro astro:content/live/one -> astro_content_live_loader",
    "index.astro astro:content/other -> astro_content_collection_not_defined",
    "index.astro astro:content/outside -> glob_pattern_unsupported",
    "index.astro astro:content/own -> astro_content_loader_not_static",
    "index.astro astro:content/table -> astro_content_file_type_not_read",
  ]);
});

async function folderLoads(context: TestContext, version: string, files: Readonly<Record<string, string>> = {}): Promise<string[]> {
  return contentLoads(await scanSite(context, {
    "package.json": astro(version),
    "src/content/blog/one.md": "one\n",
    "src/pages/index.astro": page('await getCollection("blog");'),
    ...files,
  }));
}

test("takes a directory of src/content as a collection only before Astro 6", async (context) => {
  const found = ["index.astro astro:content/blog -> src/content/blog/one.md"];
  assert.deepEqual(await folderLoads(context, "^5.0.0"), found);
  assert.deepEqual(await folderLoads(context, "^5.0.0", { "src/content/config.ts": config("export const collections = { blog: define({}) };") }), found);
  assert.deepEqual(await folderLoads(context, "^7.5.0"), ["index.astro astro:content/blog -> astro_content_config_not_found"]);
});

test("reads the content config that another batch owns", async (context) => {
  const configPath = "src/content.config.ts";
  const pagePath = "src/pages/index.astro";
  const root = await writeSite(context, {
    [configPath]: config('export const collections = { blog: define({ loader: glob({ pattern: "*.md", base: "data" }) }) };'),
    "data/one.md": "one\n",
    [pagePath]: page('await getCollection("blog");'),
  });
  const model = await scanBatch(root, await walkFiles(root), { source_paths: [pagePath], context_paths: [configPath, pagePath], auxiliary_paths: [] });
  assert.deepEqual(contentLoads(model), ["index.astro astro:content/blog -> data/one.md"]);
});

test("reads the version and the content config of the package that a component is in", async (context) => {
  const component = page('await getCollection("blog");');
  const model = await scanSite(context, {
    "package.json": '{"name":"root","private":true,"workspaces":["apps/*"],"dependencies":{"astro":"7.5.3"}}',
    "apps/site/package.json": '{"name":"site"}',
    "apps/site/astro.config.mjs": "export default {};\n",
    "apps/site/src/content/blog/old.md": "old\n",
    "apps/site/src/pages/index.astro": component,
    "apps/ui/package.json": '{"name":"ui"}',
    "apps/ui/src/content.config.ts": config('export const collections = { blog: define({ loader: glob({ pattern: "*.md", base: "data" }) }) };'),
    "apps/ui/data/one.md": "one\n",
    "apps/ui/src/List.astro": component,
  });
  assert.deepEqual(contentLoads(model), [
    "List.astro astro:content/blog -> apps/ui/data/one.md",
    "index.astro astro:content/blog -> astro_content_config_not_found",
  ]);
});
