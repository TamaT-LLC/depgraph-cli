import assert from "node:assert/strict";
import { symlink } from "node:fs/promises";
import path from "node:path";
import { test } from "node:test";
import { walkFiles } from "../src/fs";
import type { ScanModel } from "../src/types";
import { scanBatch, scanSite, writeSite } from "./astro-site";

const COMPONENT_KINDS: ReadonlySet<string> = new Set(["renders", "hydrates", "client_boundary"]);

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

test("resolves SVG, Vue and Svelte files that are components", async (context) => {
  const page = "src/pages/index.astro";
  const sources = ["src/components/Counter.vue", "src/components/Tabs.svelte", page];
  const images = ["src/components/logo.svg", "src/components/photo.svg"];
  const root = await writeSite(context, {
    [sources[0]!]: "<template><b>count</b></template>\n",
    [sources[1]!]: "<b>tabs</b>\n",
    [images[0]!]: "<svg />\n",
    [images[1]!]: "<svg />\n",
    [page]: `---
import Logo from "../components/logo.svg";
import LogoUrl from "../components/logo.svg?url";
import photo from "../components/photo.svg";
import Counter, { helper as Helper } from "../components/Counter.vue";
import Tabs from "../components/Tabs.svelte";
---
<Logo width={10} /><LogoUrl /><img src={photo.src} />
<Counter client:load /><Helper />
<Tabs client:visible />
`,
  });
  const files = [...await walkFiles(root), ...sources.slice(0, 2).map((file) => path.join(root, file))];
  await symlink("logo.svg", path.join(root, "src/components/linked.svg"));
  const scanUnit = (ownedImages: string[]): Promise<ScanModel> => scanBatch(root, files, { source_paths: sources, context_paths: sources, auxiliary_paths: ownedImages });
  const model = await scanUnit(["src/components/linked.svg", ...images]);
  const withoutLogo = [
    "client_boundary Counter -> Counter.vue",
    "client_boundary Tabs -> Tabs.svelte",
    "hydrates Counter -> Counter.vue",
    "hydrates Tabs -> Tabs.svelte",
    "renders Counter -> Counter.vue",
    "renders Helper -> astro_component_export_unresolved",
    "renders LogoUrl -> astro_component_export_unresolved",
    "renders Tabs -> Tabs.svelte",
  ];
  assert.deepEqual(componentUses(model), [...withoutLogo, "renders Logo -> logo.svg"].sort());
  assert.deepEqual(model.files.map(({ path: file }) => file).filter((file) => file.endsWith(".svg")), [images[0]]);
  // Only one batch of the unit owns the images.
  assert.deepEqual(componentUses(await scanUnit([])), [...withoutLogo, "renders Logo -> astro_component_file_not_covered"].sort());
});

test("follows the scripts that export the components of other files again", async (context) => {
  const model = await scanSite(context, {
    "src/components/Button.astro": "<button />\n",
    "src/components/Card.astro": "<p />\n",
    "src/components/logo.svg": "<svg />\n",
    "src/components/index.ts": `
      import Card from "./Card.astro";
      export { default as Button } from "./Button.astro";
      export { Card, Card as Panel };
      export { Nested, Loop } from "./nested";
      export { default as Logo } from "./logo.svg";
      export { default as LogoUrl } from "./logo.svg?url";
      export { Widget } from "widgets";
      export const Computed = [Card][0];
    `,
    "src/components/nested.ts": `
      export { Button as Nested, Loop } from ".";
    `,
    "src/pages/index.astro": `---
import { Button, Card, Panel, Nested, Loop, Logo, LogoUrl, Widget, Computed } from "../components";
import * as Ui from "../components";
---
<Button client:load /><Card /><Panel /><Nested /><Loop /><Logo /><LogoUrl /><Widget /><Computed /><Ui.Card />
`,
  });
  assert.deepEqual(componentUses(model), [
    "client_boundary Button -> Button.astro",
    "hydrates Button -> Button.astro",
    "renders Button -> Button.astro",
    "renders Card -> Card.astro",
    "renders Computed -> astro_component_export_unresolved",
    "renders Logo -> logo.svg",
    "renders LogoUrl -> astro_component_export_unresolved",
    "renders Loop -> astro_component_export_unresolved",
    "renders Nested -> Button.astro",
    "renders Panel -> Card.astro",
    "renders Ui.Card -> Card.astro",
    "renders Widget -> package_not_declared_or_locked,external_package_files_unavailable",
  ]);
});

test("keeps the known components of an import that leads to several files", async (context) => {
  const model = await scanSite(context, {
    "package.json": '{"name":"site","private":true,"workspaces":["ui"],"dependencies":{"astro":"7.5.3","ui":"workspace:*"}}',
    "ui/package.json": '{"name":"ui","exports":{"browser":"./a.ts","default":"./b.tsx"}}',
    "ui/a.ts": 'export { Card } from "widgets";\n',
    "ui/b.tsx": "export function Card() { return null; }\n",
    "src/pages/index.astro": '---\nimport { Card } from "ui";\n---\n<Card />\n',
  });
  const names = new Map(model.nodes.map((node) => [node.id, node.display_name]));
  const site = model.sites.find(({ kind, specifier }) => kind === "renders" && specifier === "Card");
  assert.equal(site?.resolution_status, "candidates");
  assert.deepEqual(site?.target_ids.map((id) => names.get(id)), ["Card"]);
});

test("loads every kind of asset that Astro declares", async (context) => {
  const declared = [
    "aac", "apng", "avif", "css", "eot", "flac", "gif", "ico", "jfif", "jpeg", "jpg", "less", "mp3", "mp4", "ogg", "opus",
    "otf", "pcss", "pdf", "pjp", "pjpeg", "png", "sass", "scss", "sss", "styl", "stylus", "svg", "tiff", "ttf", "txt", "wav",
    "webm", "webmanifest", "webp", "woff", "woff2",
  ].map((extension) => `src/assets/x.${extension}`);
  const imports = declared.map((file, index) => `import asset${index} from "../../${file}?url";`);
  const model = await scanSite(context, {
    ...Object.fromEntries(declared.map((file) => [file, "x"])),
    "src/assets/x.zip": "x",
    "src/pages/index.astro": `---\n${imports.join("\n")}\nimport other from "../assets/x.zip?url";\n---\n<p />\n`,
  });
  const paths = new Map(model.nodes.map((node) => [node.id, node.properties.path]));
  const loads = model.edges.filter(({ kind }) => kind === "loads");
  assert.deepEqual(loads.map(({ target }) => paths.get(target)).sort(), declared);
  assert.ok(loads.every(({ resolution_status: status }) => status === "resolved"));
});

test("finds the components in the attributes of a tag", async (context) => {
  const model = await scanSite(context, {
    ...Object.fromEntries(["Card", "Icon", "Menu", "Panel"].map((name) => [`src/components/${name}.astro`, "<i />\n"])),
    "src/components/Counter.tsx": "export default function Counter() { return <b>count</b>; }\n",
    "src/pages/index.astro": `---
import Card from "../components/Card.astro";
import Counter from "../components/Counter";
import Icon from "../components/Icon.astro";
import Menu from "../components/Menu.astro";
import Panel from "../components/Panel.astro";
const { isOpen, size, Max } = Astro.props;
---
<p>あああああああああああああああああああああああああああああああああああああああ</p><Panel icon={<Icon />} title="<Card />" wide={size <Max && Max > 2} posts={posts as Array<Card>} high={size! <Max} low={size.case <Max && Max > 2} each={<T,>(x: T) => <Card />}
  action={isOpen ? <Counter client:load /> : null} {...{ menu: <Menu>
    <Card slot={<Icon />} />
  </Menu> }} />
`,
  });
  assert.deepEqual(componentUses(model), [
    "client_boundary Counter -> Counter",
    "hydrates Counter -> Counter",
    "renders Card -> Card.astro",
    "renders Card -> Card.astro",
    "renders Counter -> Counter",
    "renders Icon -> Icon.astro",
    "renders Icon -> Icon.astro",
    "renders Menu -> Menu.astro",
    "renders Panel -> Panel.astro",
  ]);
  const places = model.sites.filter(({ kind, specifier }) => kind === "renders" && specifier === "Icon").flatMap(({ evidence }) => evidence.slice(0, 1));
  assert.deepEqual(places.map(({ start_line, start_column }) => `${start_line}:${start_column}`).sort(), ["11:18", "9:61"]);
});

test("finds the components after a regular expression with a quote or a brace", async (context) => {
  const regexes = ["/`/g", "/'/g", '/"/g', "/[{]/g", "/}/g", "/\\/'`{}/g"];
  const scanTemplate = (template: string): Promise<ScanModel> => scanSite(context, {
    "src/components/Card.astro": "<i />\n",
    "src/pages/index.astro": `---\nimport Card from "../components/Card.astro";\nconst name = "it's";\n---\n${template}\n`,
  });
  for (const regex of regexes) {
    const model = await scanTemplate(`<p title={name.replace(${regex}, "")}>{name.replace(${regex}, "")} don't {name.replace(${regex}, "")}</p>\n<Card /><Card />`);
    assert.deepEqual(componentUses(model), ["renders Card -> Card.astro", "renders Card -> Card.astro"], regex);
    assert.deepEqual(model.diagnostics.filter(({ code }) => code === "web.astro_template_graph_incomplete"), [], regex);
  }
  const divided = await scanTemplate("<p>{a! / 2 + (b! / 2)}{item.case / 2 + (other.case / 2)}</p><Card w={w! / 2} client:load h={h! / 2} />");
  assert.deepEqual(componentUses(divided), ["client_boundary Card -> Card.astro", "hydrates Card -> Card.astro", "renders Card -> Card.astro"]);
  assert.deepEqual(divided.diagnostics.filter(({ code }) => code === "web.astro_template_graph_incomplete"), []);
  const negated = await scanTemplate(`<p>{!/"/.test(name) && <b>x</b>}</p>\n${"<p>{name && /'/u.exec(name) && <b />}</p>\n".repeat(70)}<Card />`);
  assert.deepEqual(componentUses(negated), ["renders Card -> Card.astro"]);
  const text = await scanTemplate('<p>{name.replace(/"/g, "")}</p><p>(/{(await import("../components/Card.astro")).default}/)</p>');
  assert.deepEqual(text.edges.filter(({ kind }) => kind === "lazy_imports").length, 1);
  const spread = await scanTemplate('<b {...name.replace(/}/g, <Card />)} /><Card />');
  assert.deepEqual(componentUses(spread), ["renders Card -> Card.astro", "renders Card -> Card.astro"]);
});

test("says that components can be missing where the parser lost its place", async (context) => {
  for (const broken of ["<p>{name / (2}</p>", "<b title={<p>{name / (2}</p>} />", '<b title={<i class="a />} />']) {
    const model = await scanSite(context, {
      "src/components/Card.astro": "<i />\n",
      "src/pages/index.astro": `---\nimport Card from "../components/Card.astro";\n---\n<p>{name.replace(/"/g, "")}</p>\n<Card />\n${broken}\n`,
    });
    assert.deepEqual(componentUses(model), ["renders Card -> Card.astro"], broken);
    assert.deepEqual(model.diagnostics.filter(({ code }) => code === "web.astro_template_graph_incomplete").map(({ path: file }) => file), ["src/pages/index.astro"], broken);
  }
});
