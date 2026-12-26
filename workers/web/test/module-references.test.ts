import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { frameworkEnvironmentCondition } from "../src/framework-semantic";
import type { Resolution } from "../src/imports";
import { createModuleReferenceResolver, extractModuleReferences } from "../src/module-references";

const root = path.resolve("/repository");
const main = path.join(root, "src", "main.ts");

/** The kind and the specifier of each reference. A specifier in `{}` is computed. */
function referencesOf(source: string, file = main): string[] {
  return extractModuleReferences(file, "src/main.ts", source)
    .map(({ kind, literal, specifier }) => `${kind} ${literal ? specifier : `{${specifier}}`}`);
}

test("module references name their target without a dynamic import", () => {
  const [worker, ...others] = extractModuleReferences(main, "src/main.ts", 'const w =\n  new Worker(new URL("./worker.ts", import.meta.url));\n');
  assert.deepEqual(others, []);
  assert.deepEqual(worker, {
    kind: "module_url",
    edgeKind: "lazy_imports",
    specifier: "./worker.ts",
    literal: true,
    typeOnly: false,
    evidence: {
      kind: "source",
      extractor: "typescript-static",
      extractor_version: "7.0.2",
      path: "src/main.ts",
      start_line: 2,
      start_column: 14,
      end_line: 2,
      end_column: 53,
    },
  });
  for (const [source, expected] of [
    ["new URL('worker.js', import.meta.url,).href", ["module_url worker.js"]],
    ["new URL(`./data.json`, import.meta.url)", ["module_url ./data.json"]],
    ['import.meta.resolve("pkg/entry")', ["import_meta_resolve pkg/entry"]],
    ['import.meta.resolve("pkg/assets/")', ["import_meta_resolve pkg/assets/"]],
    ['import.meta.resolve("./worker.ts?base=/")', ["import_meta_resolve ./worker.ts?base=/"]],
    ['import.meta.resolve("node:fs")', ["import_meta_resolve node:fs"]],
    ['require.resolve("./required")', ["require_resolve ./required"]],
    // `require` finds the index file of a directory.
    ['require.resolve(".")', ["require_resolve ."]],
    ['await import(new URL("./inner.ts", import.meta.url).href)', ["module_url ./inner.ts"]],
    ['require(require.resolve("inner"))', ["require_resolve inner"]],
  ] as const) assert.deepEqual(referencesOf(source), expected, source);
});

test("module references keep a computed target as unresolved", () => {
  for (const [source, expected] of [
    ["new URL(`./${name}.ts`, import.meta.url)", "module_url {`./${name}.ts`}"],
    ['new URL(join("a", name), import.meta.url)', 'module_url {join("a", name)}'],
    ['new URL(dev ? "./worker.ts" : "../dist/", import.meta.url)', 'module_url {dev ? "./worker.ts" : "../dist/"}'],
    ['new URL(dev ? "./worker.ts" : base + "/", import.meta.url)', 'module_url {dev ? "./worker.ts" : base + "/"}'],
    ['new URL("/dev" === mode ? "./a.ts" : "./b.ts", import.meta.url)', 'module_url {"/dev" === mode ? "./a.ts" : "./b.ts"}'],
    ["new URL(`./${name}.ts?base=/`, import.meta.url)", "module_url {`./${name}.ts?base=/`}"],
    ['new URL("./worker.ts?base=" + name + "/", import.meta.url)', 'module_url {"./worker.ts?base=" + name + "/"}'],
    ["new URL(`./worker.ts#${name}/`, import.meta.url)", "module_url {`./worker.ts#${name}/`}"],
    ["import.meta.resolve(name)", "import_meta_resolve {name}"],
    ['require.resolve("dep", { paths: [name] })', 'require_resolve {"dep", { paths: [name] }}'],
  ] as const) assert.deepEqual(referencesOf(source), [expected], source);
});

test("module references leave out what names no file beside the module", () => {
  for (const source of [
    'new URL("./a.ts", location.href)',
    'new URL("./a.ts", window.document.location.href)',
    'new URL("./a.ts")',
    'new URL("https://example.test/a.ts", import.meta.url)',
    'new URL("/a.png", import.meta.url)',
    'new URL("//example.test/a.png", import.meta.url)',
    'new URL("?raw", import.meta.url)',
    'new URL("", import.meta.url)',
    'new URL(".", import.meta.url)',
    'new URL("../..", import.meta.url)',
    'new URL("./src/", import.meta.url)',
    "new URL(`https://example.test/${name}`, import.meta.url)",
    'new URL("/public/" + name, import.meta.url)',
    'new URL(`https://example.test/${name ?? "en"}`, import.meta.url)',
    'new URL("/public/" + file(name || "a"), import.meta.url)',
    'new URL(`./fixtures/${dark ? `d${{}}` : "l"}/`, import.meta.url)',
    "new URL(`./fixtures/${name}/`, import.meta.url)",
    'new URL(name + "/", import.meta.url)',
    'new URL(site?.name + "/", import.meta.url)',
    'import.meta.resolve("https://example.test/a.ts")',
    'import.meta.resolve("data:text/javascript,1")',
    'import.meta.resolve("./")',
    'import.meta.resolve("..")',
    'import.meta.resolve("./?x")',
    'loader.require.resolve("a")',
    'require.resolve.paths("a")',
    "require.resolve()",
    '// new URL("./a.ts", import.meta.url)',
    '"new URL(\\"./a.ts\\", import.meta.url)"',
    'new URL("./a.ts", import.meta.url',
  ]) assert.deepEqual(referencesOf(source), [], source);
});

test("module references are read from the code of an Astro file", async () => {
  const page = path.join(root, "src", "page.astro");
  const astro = `---
const w = new URL("./worker.ts", import.meta.url);
---
<p>it's new URL("./text.ts", import.meta.url)</p>
<img src={new URL("./logo.png", import.meta.url).href} />
{ready && <b>{import.meta.resolve("pkg")}</b>}
<script>
  const text = "it's";
  new Worker(new URL("./client.ts", import.meta.url));
</script>
<script is:inline>new URL("./inline.ts", import.meta.url);</script>
`;
  const references = extractModuleReferences(page, "src/page.astro", astro);
  assert.deepEqual(references.map(({ kind, specifier, environment, evidence }) => [
    kind, specifier, environment, evidence.extractor, `${evidence.start_line}:${evidence.start_column}`,
  ]), [
    ["module_url", "./worker.ts", undefined, "astro-compiler-frontmatter", "2:11"],
    ["module_url", "./logo.png", "server", "astro-compiler-expression", "5:11"],
    ["import_meta_resolve", "pkg", "server", "astro-compiler-expression", "6:15"],
    ["module_url", "./client.ts", "browser", "astro-compiler-script", "9:14"],
  ]);
  const resolve = createModuleReferenceResolver([path.join(root, "src", "client.ts")]);
  const client = await resolve(references.at(-1)!, page, async () => importRules);
  assert.deepEqual(client?.condition, frameworkEnvironmentCondition("browser"));
});

const importRules: Resolution = { status: "resolved", precision: "exact", targets: [], reason: null };

test("a module URL names one exact file", async () => {
  const resolve = createModuleReferenceResolver([
    "src/worker.ts", "src/both.js", "src/both.ts", "src/view.tsx", "src/my file.txt", "src/half.d.ts",
    "src/jsx.jsx", "src/tools.ts", "src/image.worker.ts", "src/esm.mts", "src/tools/index.ts", "src/parts/index.ts", "data.json",
  ].map((file) => path.join(root, file)));
  const targetOf = async (specifier: string): Promise<string | null> => {
    const [reference] = extractModuleReferences(main, "src/main.ts", `new URL(${JSON.stringify(specifier)}, import.meta.url)`);
    const resolution = await resolve(reference!, main, async (specifier) => ({ ...importRules, reason: `import ${specifier}` }));
    if (resolution === null) return null;
    const [target] = resolution.targets;
    const located = target?.kind === "file" ? path.relative(root, target.absolutePath) : resolution.reason;
    return `${resolution.status} ${resolution.precision} ${located}`;
  };
  for (const [specifier, expected] of [
    ["./worker.ts", "resolved exact src/worker.ts"],
    ["worker.ts?worker#x", "resolved exact src/worker.ts"],
    ["../data.json", "resolved exact data.json"],
    ["./my%20file.txt", "resolved exact src/my file.txt"],
    ["./both.js", "resolved exact src/both.js"],
    ["./worker.js", "resolved heuristic src/worker.ts"],
    ["./view.js", "resolved heuristic src/view.tsx"],
    ["./esm.mjs", "resolved heuristic src/esm.mts"],
    ["./jsx.js", "resolved heuristic src/jsx.jsx"],
    ["./worker", "resolved heuristic src/worker.ts"],
    ["./image.worker", "resolved heuristic src/image.worker.ts"],
    ["./video.worker", "unresolved heuristic relative_target_not_found"],
    // A folder that is ignored or not built yet looks the same as a missing file without an extension.
    ["../dist", null],
    // Unlike an import, a URL gets no index file and no declaration file.
    ["./half.js", "unresolved heuristic relative_target_not_found"],
    ["./100%.txt", "unresolved heuristic relative_target_not_found"],
    ["../../outside.ts", "unresolved heuristic relative_target_not_found"],
    ["./tools", "resolved heuristic src/tools.ts"],
    ["./parts", null],
    ["../src", null],
  ] as const) assert.equal(await targetOf(specifier), expected, specifier);
});

test("a resolve call names an existing file before the rules of an import apply", async () => {
  const resolve = createModuleReferenceResolver(
    ["src/tool.js", "src/tool.d.ts", "bin/cli", "src/a%20b.js", "src/a b.js", "src/a#b.ts", "src/a.ts"].map((file) => path.join(root, file)),
  );
  for (const [source, expected] of [
    ['require.resolve("./tool.js")', "src/tool.js"],
    ['import.meta.resolve("./tool.js")', "src/tool.js"],
    ['require.resolve("../bin/cli")', "bin/cli"],
    // Only `import.meta.resolve` takes a URL.
    ['require.resolve("./a%20b.js")', "src/a%20b.js"],
    ['import.meta.resolve("./a%20b.js?x")', "src/a b.js"],
    // The decoded `#` belongs to the name, although an import would end the path there.
    ['import.meta.resolve("./a%23b.js")', "src/a#b.ts"],
    ['import.meta.resolve("./my%20tool.js")', "import ./my tool.js"],
    ['import.meta.resolve("pkg/a%20b")', "import pkg/a%20b"],
    ['require.resolve("./tool")', "import ./tool"],
    ['require.resolve("tool.js")', "import tool.js"],
    ["require.resolve(name)", "import name"],
  ] as const) {
    const [reference] = extractModuleReferences(main, "src/main.ts", source);
    const resolution = await resolve(reference!, main, async (specifier) => ({ ...importRules, reason: `import ${specifier}` }));
    const [target] = resolution?.targets ?? [];
    assert.equal(target?.kind === "file" ? path.relative(root, target.absolutePath) : resolution?.reason, expected, source);
  }
});
