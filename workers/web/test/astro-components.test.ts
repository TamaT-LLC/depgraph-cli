import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { walkFiles } from "../src/fs";
import { scan } from "../src/scanner";
import type { ScanModel } from "../src/types";

type Files = Readonly<Record<string, string>>;

const COMPONENT_KINDS: ReadonlySet<string> = new Set(["renders", "hydrates", "client_boundary"]);

async function scanSite(context: TestContext, files: Files): Promise<ScanModel> {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-astro-components-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const siteFiles = { "package.json": '{"name":"site","private":true,"dependencies":{"astro":"7.5.3"}}', ...files };
  for (const [relative, source] of Object.entries(siteFiles)) {
    await mkdir(path.dirname(path.join(root, relative)), { recursive: true });
    await writeFile(path.join(root, relative), source);
  }
  return scan(root, await walkFiles(root));
}

/** `kind tag -> component` of each component in a template, with the reason for one that is not known. */
function componentUses(model: ScanModel): string[] {
  const names = new Map(model.nodes.map((node) => [node.id, node.display_name]));
  return model.sites
    .filter(({ kind, specifier }) => COMPONENT_KINDS.has(kind) && !specifier?.startsWith("/"))
    .map((site) => `${site.kind} ${site.specifier} -> ${site.reason ?? site.target_ids.map((id) => names.get(id)).join()}`)
    .sort();
}

test("resolves the components of scripts that only a template uses", async (context) => {
  const model = await scanSite(context, {
    "src/components/Counter.tsx": "export default function Counter() { return <button>count</button>; }\n",
    "src/components/Tabs.tsx": "export function Tabs() { return <b>tabs</b>; }\n",
    "src/components/menu.jsx": "export const Item = () => <i>item</i>;\nexport const Other = () => <i>other</i>;\n",
    "src/pages/index.astro": `---
import Counter from "../components/Counter";
import { Tabs as Panels, Missing } from "../components/Tabs";
import * as Menu from "../components/menu";
const Chosen = Astro.props.isMenu ? Menu.Other : Counter;
---
<Counter client:load />
<Panels client:idle />
<Menu.Item />
<Menu.Item.Title />
<Chosen />
<Missing />
`,
  });
  assert.deepEqual(componentUses(model), [
    "client_boundary Counter -> Counter",
    "client_boundary Panels -> Tabs",
    "hydrates Counter -> Counter",
    "hydrates Panels -> Tabs",
    "renders Chosen -> multiple_closed_frontmatter_component_targets",
    "renders Counter -> Counter",
    "renders Menu.Item -> Item",
    "renders Menu.Item.Title -> astro_template_component_import_missing",
    "renders Missing -> astro_component_export_unresolved",
    "renders Panels -> Tabs",
  ]);
});
