import assert from "node:assert/strict";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { parseAnalysisUnitRequest, validateAnalysisUnitForRoot } from "../src/analysis-unit";
import { scan } from "../src/scanner";
import { namesOtherFiles } from "../src/style-files";

test("a style names other files with a literal reference rule", () => {
  for (const style of [
    '@import "./theme.css";',
    "@import './theme.css' layer(base) screen;",
    "@import url(./theme.css);",
    '@import url( "./theme.css" );',
    '@IMPORT "tailwindcss";',
    '@import (reference) "./mixins";',
    '@use "./vars" as v;',
    '@forward "pkg:library";',
    '@import "app:theme";',
    '@import "https://fonts.example/a.css"\n  , "./theme";',
    '.a{background:url("a\\"b")}@plugin "./p";',
    '@reference "../app.css";',
    '@plugin "@tailwindcss/typography";',
    '@config "../tailwind.config.js";',
    '@import "https://fonts.example/css2?family=A:wght@400;700";\n@import "./theme.css";',
    '@import "https://fonts.example/a.css"; @import "./theme.css";',
    '@import url("https://fonts.example/a.css");@import "./theme.css";',
    '@use "sass:math"; @use "./vars";',
    '@import "https://fonts.example/a.css",\n  "./theme";',
    '@import url(https://fonts.example/a;b.css), "./theme";',
    '.a{background:url("a.svg?rgb(0,0,0)")}@plugin "./p";',
    '@import /* theme; colors */ "./theme.css";',
    '@import /* a\n b */ "./theme.css";',
    '@import "https://fonts.example/a.css", // fonts\n  "./theme";',
    '/* theme */ @import "./theme.css";',
    '.a { background: url(a"b.png); }\n@use "./vars";',
    '.a::before { content: "\\""; }\n@use "./vars";',
    `@import "https://fonts.example/a.css?font='Roboto'&v=1", "./theme";`,
    `@import url(https://fonts.example/a.css?font='Roboto'&v=1); @import './theme';`,
    '// fonts\n  @use "./vars";',
  ]) assert.equal(namesOtherFiles(style, ".scss"), true, style);
  for (const style of [
    "",
    ":root { --a: 1px; }",
    '/* @import "./theme.css"; */',
    '// @use "./vars";',
    ".a::before { content: '@import \"./theme.css\"'; }",
    '@import "https://fonts.example/css2?family=A:wght@400;700";',
    '@import url("//cdn.example/a.css");',
    `@import "https://fonts.example/a.css?font='Roboto'&v=1";`,
    `@import 'https://fonts.example/a.css?font="Roboto"&v=1';`,
    '@import "https://fonts.example/a.css?font=\\"Roboto\\"&v=1";',
    `@import url("https://fonts.example/a.css?font='Roboto'&v=1");`,
    `@import url(https://fonts.example/a.css?font='Roboto'&v=1);`,
    '@import "";',
    '@import url( );',
    '@use "sass:math";',
    '@use "sass:math"\n.a\n  content: "./theme.css"',
    '@import "https://fonts.example/a.css" screen;\n.a { content: "./theme.css"; }',
    '@import "https://fonts.example/a.css" /* "./theme.css" */;',
    '@use "sass:math" // see "./vars"',
    '.a { font-family: @reference, "Arial"; .m(@config, "x"); }',
    "@import-mixin './theme.css';",
    '@source "../src/**/*.tsx";',
    "@config: 1px;",
    '@media (min-width: 1px) { .a { background: url("./a.png"); } }',
  ]) assert.equal(namesOtherFiles(style, ".scss"), false, style);
});

test("a long run of blanks or of unclosed strings is read once", () => {
  const started = performance.now();
  for (const quote of ["", '"']) {
    assert.equal(namesOtherFiles(`@import url(${" ".repeat(200_000)}${quote}./theme.css${quote});`, ".css"), true);
    assert.equal(namesOtherFiles(`@import url(${quote}${" ".repeat(200_000)}./theme.css${quote});`, ".css"), true);
  }
  for (const quote of ['"', "'"]) assert.equal(namesOtherFiles(`${quote}\\`.repeat(100_000), ".css"), false);
  assert.ok(performance.now() - started < 2_000);
});

test("a comment of the indented syntax goes on over the deeper lines below it", () => {
  for (const style of [
    '// disabled\n  @import "./theme"\nbody\n  color: red',
    '// disabled\r\n\r\n\t@import "./theme"\r\n',
    '.a\n  // disabled\n    @import "./theme"\n  color: red',
    '// disabled\n    @import "./a"\n  @import "./b"',
  ]) assert.equal(namesOtherFiles(style, ".sass"), false, style);
  for (const style of [
    '// disabled\n  @import "./old"\n@import "./theme"',
    '// disabled\n\n@import "./theme"',
    '.a\n  // disabled\n    @import "./old"\n  @import "./theme"',
    '.a // note\n  @import "./theme"',
    '@import "https://fonts.example/a.css"\n@import "./theme"',
  ]) assert.equal(namesOtherFiles(style, ".sass"), true, style);
});

test("a style that names other files is a skipped file in both stages", async (context) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "depgraph-style-files-"));
  context.after(async () => rm(root, { recursive: true, force: true }));
  const sources: Record<string, string> = {
    "package.json": '{"name":"styles","version":"1.0.0"}',
    "index.ts": 'import "./app.css";\nimport "./plain.css";',
    "app.css": '@import "./theme.css";',
    "plain.css": ".a {}",
    "unused.scss": '@use "./vars";',
    "disabled.sass": '// disabled\n  @import "./theme"',
  };
  const files = Object.keys(sources).map((name) => path.join(root, name));
  await Promise.all(Object.values(sources).map(async (text, index) => writeFile(files[index]!, text)));
  await symlink("app.css", path.join(root, "linked.css"));
  const skipped = ({ files: coverage }: Awaited<ReturnType<typeof scan>>) => coverage
    .filter(({ skip_reason: reason }) => reason === "unsupported_file_kind").map((file) => file.path);

  const whole = await scan(root, files);
  assert.deepEqual(skipped(whole), ["app.css", "unused.scss"]);
  assert.equal(whole.coverage.unsupported_syntax, 0);

  for (const stage of ["syntax", "semantic"]) {
    const request = parseAnalysisUnitRequest({
      contract_version: "depgraph-analysis-unit-v2", unit_id: "web:styles", adapter: "web", unit_root: ".",
      source_paths: ["index.ts"], context_paths: ["index.ts"], auxiliary_paths: ["app.css", "linked.css", "plain.css"],
      stage, chunk_id: "chunk-0", chunk_index: 0, chunk_count: 1, context_fingerprint: "a".repeat(64),
    });
    await validateAnalysisUnitForRoot(root, files, request);
    const model = await scan(root, files, [], undefined, request);
    assert.deepEqual(skipped(model), ["app.css"]);
    assert.ok(model.coverage.reasons.includes("unsupported_file_kind"));
    const diagnostics = model.diagnostics.filter(({ code }) => code === "web.unsupported_file_kind").map((diagnostic) => diagnostic.path);
    assert.deepEqual(diagnostics, stage === "syntax" ? ["app.css"] : []);
  }
});
