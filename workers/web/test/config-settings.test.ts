import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { configReader, type ConfigSetting } from "../src/config-settings";
import { scanFiles } from "./support/scan-files";

const docs: ConfigSetting = { kind: "string", value: "/docs" };
const unread: ConfigSetting = { kind: "unread" };
const absent: ConfigSetting = { kind: "absent" };

const basePathOf = (source: string): ConfigSetting => configReader(source)("basePath").setting;

const stated = {
  "a literal": 'export default { basePath: "/docs" };',
  "a quoted key": 'export default { "basePath": "/docs" };',
  "a computed string key": 'export default { ["basePath"]: "/docs" };',
  "a template without values": "export default { basePath: `/docs` };",
  "a shorthand": 'const basePath = "/docs"; export default { basePath };',
  "an annotated variable": 'const config: NextConfig = { basePath: "/docs" }; export default config;',
  "satisfies": 'export default { basePath: "/docs" } satisfies NextConfig;',
  "CommonJS": 'module.exports = { basePath: "/docs" };',
  "a listed export": 'const config = { basePath: "/docs" }; export { config as default };',
  "a later property": 'const config = {}; config.basePath = "/docs"; export default config;',
  "a later property without semicolons": 'const config = {}\nconfig["basePath"] = "/docs"\nexport default config\n',
  "a plugin around the config": 'const config = { basePath: "/docs" }; export default withPlugin({ basePath: "/no" })(config);',
  "a helper around the config": 'export default defineConfig({ basePath: "/docs" });',
  "a helper around a function": 'export default defineConfig(async () => ({ basePath: "/docs" }));',
  "a variable that a plugin wraps": 'let config = { basePath: "/docs" };\nif (process.env.A) {\n  config = withA(config);\n}\nexport default config;',
  "an arrow function": 'module.exports = (phase) => ({ basePath: "/docs" });\nconst other = { basePath: "/no" };',
  "a function whose results agree": 'export default async (phase) => { const f = () => { return 1; }; if (phase) { return { basePath: "/docs", headers() { return []; } }; } return { basePath: "/docs" }; };',
  "a declared function": 'function config() { const value = { basePath: "/docs" }; return value; } export default config;',
  "a spread of the file": 'const base = { basePath: "/docs" }; export default { ...base, ...(process.env.CI ? { output: "export" } : {}) };',
  "a spread before the setting": 'const base = { basePath: "/no" }; export default { ...base, basePath: "/docs" };',
  "a call of a function of the file": 'const create = () => ({ basePath: "/docs" }); module.exports = create();',
  "a function with a typed method": 'export default async () => { const config = { basePath: "/docs", async headers(): Promise<Header[]> { return []; } }; return config; };',
  "an object that replaces the variable": 'let config = { basePath: "/no" }; config = { ...config, basePath: "/docs" }; module.exports = config;',
  "a variable that gets its value later": 'let basePath; basePath = "/docs"; export default { basePath };',
  "Object.assign": 'const config = { basePath: "/no" }; export default Object.assign({}, config, { basePath: "/docs" });',
  "Object.assign on the variable": 'const config = {}; Object.assign(config, { basePath: "/docs" }); export default config;',
  "a property of the exports": 'module.exports = {}; module.exports.basePath = "/docs";',
  "a later export": 'module.exports = {}; module.exports = { basePath: "/docs" };',
  "an export that a plugin wraps": 'module.exports = { basePath: "/docs" }; module.exports = withPlugin(module.exports, { silent: true });',
  "a list of plugins": 'export default withPlugins([withA, withB], { basePath: "/docs" });',
  "a reducer over plugins": 'const config = { basePath: "/docs" }; export default plugins.reduce((acc, plugin) => plugin(acc), config);',
  "a parameter with the name of the config": 'const config = { basePath: "/docs" }; const withX = (config = {}) => ({ ...config }); module.exports = withX(config);',
  "a function beside the options of a plugin": 'export default withPlugin(async (phase) => ({ basePath: "/docs" }), { org: "x" });',
  "defaults below the earlier config": 'let config = { basePath: "/docs" }; config = { basePath: "/no", ...config }; export default config;',
  "the default export of a compiled module": 'Object.defineProperty(exports, "__esModule", { value: true }); const config = { basePath: "/docs" }; exports.default = config;',
  "a fallback to an empty object": 'const config = { basePath: "/docs" }; module.exports = withPlugin(config || {});',
  "a name that an inner function declares too": 'const config = { basePath: "/docs", webpack(c) { const config = { ...c }; return config; } }; module.exports = config;',
  "a later variable of a declaration": 'const isProd = true, config = { basePath: "/docs" }; module.exports = config;',
  "a wrapper that adds other settings": 'import path from "node:path"; const wrap = (c) => ({ ...c, root: path.join("a") }); export default wrap({ basePath: "/docs" });',
  "a callback with a parameter of the same name": 'const config = { basePath: "/docs", webpack: (config) => config }; export default config;',
  "a wrapper that calls a plugin": 'import withA from "a"; const wrap = (c) => withA({ ...c }); export default wrap({ basePath: "/docs" });',
  "a wrapper without a use of its options": 'const make = (options) => ({ basePath: "/docs" }); export default make({ basePath: "/no" });',
  "both branches of a condition": 'const c = { basePath: "/docs" }; if (process.env.ANALYZE) { module.exports = withA(c); } else { module.exports = c; }',
  "variables of the same name": 'const config = { basePath: "/docs" }; const base = withA(config); export default () => { const config = withB(base); return config; };',
  "a plugin with other arguments": 'module.exports = withA("x", { basePath: "/docs" }, 3, !isProd, process.env.A === "y");',
  "a list of plugins in a variable": 'const plugins = [withA]; export default withPlugins(plugins, { basePath: "/docs" });',
  "a method whose type has an object": 'export default async () => { const config = { basePath: "/docs", async headers(): Promise<{ source: string; }[]> { return []; } }; return config; };',
  "the same key deeper in the config": 'export default { vite: { basePath: "/no" }, webpack: (c) => { c.basePath = "/no"; return c; }, basePath: "/docs" };',
};

for (const [name, source] of Object.entries(stated)) {
  test(`reads a setting through ${name}`, () => {
    assert.deepEqual(configReader(source)("basePath"), { setting: docs, canBeSetElsewhere: false });
  });
}

test("knows which settings only running the config can tell", () => {
  for (const source of [
    'export default { basePath: process.env.BASE || "/docs" };',
    'export default { basePath: isProduction ? "/docs" : "" };',
    "export default { basePath: `/${name}` };",
    "export default { basePath: basePath() };",
    'import { basePath } from "./paths"; export default { basePath };',
    'let basePath = ""; if (isProduction) basePath = "/docs"; export default { basePath };',
    'let basePath; if (isProduction) basePath = "/docs"; export default { basePath };',
    'const { basePath = "/docs" } = process.env; export default { basePath };',
    'const config = {}; config.basePath ??= "/docs"; export default config;',
    'const config = {}; isProduction && (config.basePath = "/docs"); export default config;',
    'export default (phase) => { const config = {}; if (phase) return config; config.basePath = "/docs"; return config; }',
    'const defaults = { basePath: "/docs" }; const withDefaults = (c) => ({ ...defaults, ...c }); export default withDefaults({ output: "export" });',
    'const config = { output: "standalone" }; export default withPlugin(config, { basePath: "/assets" });',
    'function withAdmin(config) { config.basePath = "/admin"; return config; } export default () => { const config = { basePath: "/docs" }; return config; };',
    'const extra = { basePath: "/x" }; const wrap = (c) => ({ ...c, ...extra }); export default wrap({ basePath: "/docs" });',
    'const inner = (c) => ({ ...c, basePath: "/x" }); const wrap = (c) => inner(c); export default wrap({ basePath: "/docs" });',
    'const key = "basePath"; const wrap = (c) => ({ ...c, [key]: "/x" }); export default wrap({ basePath: "/docs" });',
    'const wrap = (c) => ({ ...c, ...require("./base") }); module.exports = wrap({ basePath: "/docs" });',
    'exports.output = "export"; if (process.env.CI) exports.basePath = "/docs";',
    'const wrap = (options, config) => ({ ...config }); export default wrap({ basePath: "/a" }, { output: "export" });',
    'const pick = (c) => c.prod; module.exports = pick({ basePath: "/no", prod: { output: "x" } });',
    'const config = { basePath: "/docs" }; config[key] = "/x"; export default config;',
    'const config = { basePath: "/docs" }; delete config.basePath; export default config;',
    'let config = { basePath: "/docs" }; [config] = load(); export default config;',
    'const basePath = "/outer"; export default (phase, { basePath }) => ({ basePath });',
    'let basePath = "/a"; ({ basePath } = loadEnv()); export default { basePath };',
    'const withDocs = (options) => (config) => ({ ...config, basePath: "/docs" }); export default withDocs({})({ basePath: "/old" });',
    'const withDocs = (config) => ({ ...config, basePath: "/docs" }); export default withDocs({ output: "export" });',
    'if (process.env.CI) { module.exports = { basePath: "/ci" }; } else { module.exports = { basePath: "/docs" }; }',
    'const config = {}; if (isProduction) config.basePath = "/docs"; export default config;',
    'const config = {}; if (isProduction) { config.basePath = "/docs"; } export default config;',
    'export default { ...(isProduction && { basePath: "/docs" }) };',
    'export default (phase) => { if (phase) return {}; return { basePath: "/docs" }; };',
  ]) assert.deepEqual(basePathOf(source), unread, source);
});

test("a setting of something else is absent", () => {
  for (const source of [
    "", "export default {};",
    'export default { vite: { basePath: "/no" } };',
    'export default { images: { matches: /\\{/ } }; // basePath: "/no"',
    'import { basePath } from "./paths"; export default { assetPrefix: basePath };',
  ]) {
    assert.deepEqual(configReader(source)("basePath"), { setting: absent, canBeSetElsewhere: false }, source);
  }
});

test("tells constants and lists from strings", () => {
  const read = configReader('const more = ["mdx"]; export default { a: null, b: false, c: undefined, d: ["tsx", ...more], e: ["tsx", name] };');
  assert.deepEqual(["a", "b", "c", "d", "e"].map((name) => read(name).setting), [
    { kind: "constant", value: null }, { kind: "constant", value: false }, { kind: "constant", value: undefined },
    { kind: "strings", value: ["tsx", "mdx"] }, unread,
  ]);
  for (const source of [
    'const list = ["tsx"]; list.push("mdx"); export default { list };',
    'const list = ["tsx"]; list!.push("mdx"); export default { list };',
    'const config = { list: ["tsx"] }; config["list"].push("mdx"); export default config;',
    'const list = ["tsx"]; list[0] = "mdx"; export default { list };',
    'const list = ["tsx"]; list.length = 0; export default { list };',
    'const config = { list: ["tsx"] }; config.list.push("mdx"); export default config;',
  ]) assert.deepEqual(configReader(source)("list").setting, unread, source);
});

test("says when a part of the config is in another file", () => {
  for (const source of [
    'import base from "./base"; export default base;',
    'import base from "./base"; export default { ...base, output: "export" };',
    "module.exports = createConfig();",
    'import base from "./base"; export default withPlugin(() => base, { org: "x" });',
    'const base = require("./base"); const wrap = (c) => ({ ...c, ...base }); module.exports = wrap({ output: "export" });',
    'import base from "./base"; const wrap = (c) => Object.assign({}, c, base); export default wrap({ output: "export" });',
    'const config = { basePath: "/outer" }; export default (config) => config;',
    'import { createConfig } from "./create"; export default createConfig(true);',
    'import base from "./base"; const withBase = (c) => ({ ...base, ...c }); export default withBase({ output: "export" });',
    'import base from "./base"; export default Object.assign({}, base);',
    'import base from "./base"; export default deepmerge(base, { output: "export" });',
    'export default { [key]: "/docs" };',
    "export const config = {};",
      'import base from "./base"; export default { basePath: "/docs", ...base };',
  ]) assert.equal(configReader(source)("basePath").canBeSetElsewhere, true, source);
  // What follows the imported part wins.
  assert.deepEqual(configReader('import base from "./base"; export default { ...base, basePath: "/docs" };')("basePath"), { setting: docs, canBeSetElsewhere: false });
});

test("a compound assignment keeps what is not known", () => {
  const source = 'import base from "./base"; let config = base; config ??= {}; export default config;';
  assert.deepEqual(configReader(source)("basePath"), { setting: unread, canBeSetElsewhere: true });
});

test("reads the first of two calls, whose second one gets other values", () => {
  const source = 'const config = { basePath: "/docs" }; module.exports = (phase, context) => withPlugins([withA], config)(phase, context);';
  assert.deepEqual(configReader(source)("basePath"), { setting: docs, canBeSetElsewhere: true });
});

test("stops at objects that name themselves or double the work", () => {
  const chain = Array.from({ length: 60 }, (_, index) => `const a${index + 1} = { ...a${index}, ...a${index} };`).join("\n");
  assert.deepEqual(basePathOf("const a = { ...a, ...a }; export default a;"), absent);
  assert.deepEqual(basePathOf('const basePath = [...basePath, ...basePath]; export default { basePath };'), unread);
  assert.equal(configReader(`const a0 = {};\n${chain}\nexport default a60;`)("basePath").canBeSetElsewhere, true);
});

/** The Next.js routes and the unread settings for one config file. The pages have the extension `page.jsx`. */
async function scanConfig(context: TestContext, file: string, source: string): Promise<{ routes: string[]; unresolved: string[] }> {
  const component = "export default function Page() { return null; }\n";
  const model = await scanFiles(context, {
    "package.json": JSON.stringify({ name: "demo", version: "1.0.0", dependencies: { next: "16.5.3" } }),
    "app/page.page.jsx": component,
    [file]: source,
  });
  return {
    routes: model.nodes.filter(({ display_name: name }) => name.startsWith("next:app:")).map(({ display_name: name }) => name),
    unresolved: model.diagnostics.filter(({ code }) => code === "web.static_config_unresolved").map(({ message }) => message).sort(),
  };
}

test("Next.js routes follow the settings of every form of config", async (context) => {
  for (const [file, source] of [
    ["next.config.mts", 'const config: NextConfig = { basePath: "/docs", pageExtensions: ["page.jsx"] }; export default config;'],
    ["next.config.mjs", 'export default { "basePath": "/docs", "pageExtensions": ["page.jsx"] };'],
    ["next.config.mjs", 'const basePath = "/docs"; const pageExtensions = ["page.jsx"]; export default { basePath, pageExtensions };'],
    ["next.config.mjs", 'const config = {}; config.basePath = "/docs"; config.pageExtensions = ["page.jsx"]; export default config;'],
    ["next.config.mjs", 'const ext = ["page.jsx"]; export default { basePath: "/docs", pageExtensions: [...ext] };'],
  ] as const) assert.deepEqual(await scanConfig(context, file, source), { routes: ["next:app:page:/docs"], unresolved: [] }, source);
});

test("Next.js settings that are not known have a diagnostic", async (context) => {
  assert.deepEqual(await scanConfig(context, "next.config.mjs", 'import base, { basePath } from "./base.mjs"; export default { ...base, basePath, output: "export" };'), {
    routes: [],
    unresolved: [
      "Next.js basePath is not a static string literal",
      "Next.js pageExtensions can be set by a part of the config that is not in this file",
    ],
  });
});
