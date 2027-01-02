import assert from "node:assert/strict";
import test from "node:test";
import { walkFiles } from "../src/fs";
import { scanBatch, scanSite, writeSite } from "./astro-site";

const PAGE = "<h1>Title</h1>";
const ENDPOINT = 'export const GET = () => new Response("ok");';

test("gives the pages the routes that Astro 7.5.3 gives them", async (context) => {
  const model = await scanSite(context, {
    "src/pages/index.astro": PAGE,
    "src/pages/(group)/inner.astro": PAGE,
    "src/pages/@me.astro": PAGE,
    "src/pages/@[user]/index.astro": PAGE,
    "src/pages/docs/[...slug].astro": PAGE,
    "src/pages/[lang]-[region]/index.astro": PAGE,
    "src/pages/_drafts/wip.astro": PAGE,
    "src/pages/blog/_draft.astro": PAGE,
    "src/pages/.hidden/page.astro": PAGE,
    "src/pages/.hidden.astro": PAGE,
    "src/pages/.well-known/status.ts": ENDPOINT,
    "src/pages/api/status.ts": ENDPOINT,
    "src/pages/api/types.d.ts": 'export type Status = "ok";',
    ...Object.fromEntries(["md", "markdown", "mdown", "mkdn", "mkd", "mdwn"].map((extension) => [`src/pages/in-${extension}.${extension}`, "# Title"])),
  });
  const entries = model.edges.filter(({ kind }) => kind === "route_entry").map(({ target }) => target);
  const locators = model.nodes.filter(({ id }) => entries.includes(id)).map(({ locator }) => locator);
  const paths = (prefix: RegExp): string[] => locators.filter((locator) => prefix.test(locator)).map((locator) => locator.replace(prefix, "").replace(/#.*$/u, "")).sort();
  const expected = [
    "/", "/$lang-$region", "/(group)/inner", "/.well-known/status", "/@$user", "/@me", "/api/status", "/docs/$slug*",
    "/in-markdown", "/in-md", "/in-mdown", "/in-mdwn", "/in-mkd", "/in-mkdn",
  ];
  assert.deepEqual(paths(/^route:\/\/astro\/site/u), expected);
  assert.deepEqual(paths(/^route:\/\/astro\/npm[^/]*\./u), expected);
});

test("resolves another kind of Markdown that is a component", async (context) => {
  const sources = ["src/Notes.markdown", "src/pages/index.astro"];
  const root = await writeSite(context, {
    [sources[0]!]: "# Notes",
    [sources[1]!]: '---\nimport Notes from "../Notes.markdown";\n---\n<Notes />',
  });
  const model = await scanBatch(root, await walkFiles(root), { source_paths: sources, context_paths: sources, auxiliary_paths: [] });
  const notes = model.sites.filter(({ kind, specifier }) => kind === "renders" && specifier === "Notes");
  assert.deepEqual(notes.map(({ resolution_status, target_ids }) => [resolution_status, target_ids.length]), [["resolved", 1]]);
});
