import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { scanFiles } from "./support/scan-files";

const manifest = JSON.stringify({ name: "site", version: "1.0.0", dependencies: { next: "16.5.3", react: "19.3.1" } });
const menu = '"use client";\nexport default function Menu() { return <nav />; }\n';

/** The renders and the client boundaries between the components of an app, as `kind Source -> Target`. */
async function componentEdges(context: TestContext, files: Readonly<Record<string, string>>): Promise<string[]> {
  const { nodes, edges } = await scanFiles(context, { "package.json": manifest, "components/menu.jsx": menu, ...files });
  const components = new Map(nodes.filter(({ kind }) => kind === "component").map(({ id, display_name }) => [id, display_name]));
  return edges
    .filter(({ kind, source, target }) => ["renders", "client_boundary"].includes(kind) && components.has(source) && components.has(target) && source !== target)
    .map(({ kind, source, target }) => `${kind} ${components.get(source)} -> ${components.get(target)}`)
    .sort();
}

const page = (name: string): string => `import ${name} from "../components/${name.toLowerCase()}";\nexport default function Page() { return <${name} />; }\n`;

test("Next.js components behind the entry file have their renders and client boundaries", async (context) => {
  assert.deepEqual(await componentEdges(context, {
    "app/page.jsx": page("Header"),
    "components/header.jsx": 'import Menu from "./menu";\nexport default function Header() { return <Menu />; }\n',
  }), ["client_boundary Header -> Menu", "renders Header -> Menu", "renders Page -> Header"]);
});

test("each component of a file renders only what is in it", async (context) => {
  assert.deepEqual(await componentEdges(context, {
    "app/page.jsx": page("Header"),
    "components/logo.jsx": "export default function Logo() { return <svg />; }\n",
    "components/header.jsx": [
      'import { memo } from "react";', 'import Menu from "./menu";', 'import Logo from "./logo";',
      "export const Brand = memo(() => <Logo />);",
      "export const Side = () => <Menu />;",
      "export default function Header() { return <Side />; }", "",
    ].join("\n"),
  }), ["client_boundary Side -> Menu", "renders Page -> Header", "renders Side -> Menu"]);
});

test("JSX in a helper belongs to the only component of the file", async (context) => {
  assert.deepEqual(await componentEdges(context, {
    "app/page.jsx": page("Header"),
    "components/header.jsx": 'import Menu from "./menu";\nconst row = () => <Menu />;\nexport default function Header() { return <div>{row()}</div>; }\n',
  }), ["client_boundary Header -> Menu", "renders Header -> Menu", "renders Page -> Header"]);
});

test("two components of one client file each have a client boundary", async (context) => {
  assert.deepEqual(await componentEdges(context, {
    "app/page.jsx": page("Header"),
    "components/menu.jsx": '"use client";\nexport default function Menu() { return <nav />; }\nexport function Item() { return <li />; }\n',
    "components/header.jsx": 'import Menu, { Item } from "./menu";\nexport default function Header() { return <Menu><Item /><Item /></Menu>; }\n',
  }), ["client_boundary Header -> Item", "client_boundary Header -> Menu", "renders Header -> Item", "renders Header -> Item", "renders Header -> Menu", "renders Page -> Header"]);
});

test("a component that a page exports again is the component of the route", async (context) => {
  const model = await scanFiles(context, {
    "package.json": manifest,
    "components/menu.jsx": menu,
    "app/page.jsx": 'export { default } from "../components/home";\n',
    "components/home.jsx": 'import Menu from "./menu";\nexport default function Home() { return <Menu />; }\n',
  });
  const homes = model.nodes.filter(({ kind, display_name }) => kind === "component" && display_name === "Home");
  assert.deepEqual(homes.map(({ properties }) => properties.component_kind), ["next-app-page"]);
  assert.equal(model.edges.filter(({ kind, source, target }) => kind === "client_boundary" && source === homes[0]?.id && target !== source).length, 1);
});

test("a dynamic component belongs to the components that render it", async (context) => {
  assert.deepEqual(await componentEdges(context, {
    "app/page.jsx": page("Header"),
    "components/header.jsx": [
      'import dynamic from "next/dynamic";', 'const Menu = dynamic(() => import("./menu"));',
      "export function Footer() { return <footer />; }", "export function FAQ() { return <Menu />; }",
      "export default function Header({ open }) { const Body = open ? Menu : Footer; return <Body />; }", "",
    ].join("\n"),
  }), ["renders FAQ -> Menu", "renders Header -> Menu", "renders Page -> Header"]);
});

test("a tag in a component without a definition belongs to no other one", async (context) => {
  assert.deepEqual(await componentEdges(context, {
    "app/page.jsx": page("Header"),
    "components/header.jsx": 'import { memo } from "react";\nimport Menu from "./menu";\nexport const Brand = memo(() => <Menu />);\nexport default function Header() { return <header />; }\n',
  }), ["renders Page -> Header"]);
});
