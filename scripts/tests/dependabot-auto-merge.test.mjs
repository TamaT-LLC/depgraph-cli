import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";

const HEAD = "a".repeat(40);
const BOT = { login: "dependabot[bot]" };

// The gate runs in a job with no checkout, so its script lives in the workflow. Run that exact text.
const gate = (() => {
  const workflow = readFileSync(".github/workflows/dependabot-auto-merge.yml", "utf8").replaceAll("\r\n", "\n");
  const step = workflow.slice(workflow.indexOf("        id: gate\n"));
  const [, body] = step.match(/ {8}run: \|\n((?: {10}.*\n|\n)+)/);
  return body.replaceAll(/^ {10}/gm, "");
})();

const message = (sentences, dependencies) =>
  [
    "chore(deps): bump",
    "",
    ...sentences,
    "- [Release notes](https://github.com/example/example/releases)",
    "",
    "---",
    "updated-dependencies:",
    ...dependencies.flatMap(({ name = "example", version, updateType }) => [
      `- dependency-name: ${name}`,
      ...(version ? [`  dependency-version: ${version}`] : []),
      "  dependency-type: direct:development",
      ...(updateType ? [`  update-type: version-update:${updateType}`] : []),
    ]),
    "...",
    "",
    "Signed-off-by: dependabot[bot] <support@github.com>",
  ].join("\n");

const bump = (from, to, dependency = {}) =>
  message(
    [`Bumps [example](https://github.com/example/example) from ${from} to ${to}.`],
    [{ version: to, ...dependency }],
  );

const commit = (text, overrides = {}) => ({
  sha: HEAD,
  author: BOT,
  committer: { login: "web-flow" },
  commit: { message: text, verification: { verified: true } },
  ...overrides,
});

const pass = (name) => ({ name, bucket: "pass" });

function decide({
  commits = [commit(bump("1.2.3", "1.2.4"))],
  pull = {},
  checks = ["go", "rust", "web"].map(pass),
} = {}) {
  const root = mkdtempSync(join(tmpdir(), "depgraph-dependabot-merge-"));
  try {
    const pulls = [{ number: 7, state: "open", user: BOT, head: { sha: HEAD }, base: { ref: "main" }, ...pull }];
    const responses = {
      [`api repos/example/repo/commits/${HEAD}/pulls`]: pulls,
      "api repos/example/repo/pulls/7/commits": commits,
      "pr checks 7 --required --json name,bucket": checks,
    };
    const branches = Object.entries(responses).map(([args, response], index) => {
      writeFileSync(join(root, `${index}.json`), JSON.stringify(response));
      return `"${args}") cat "${join(root, `${index}.json`)}" ;;`;
    });
    writeFileSync(join(root, "gh"), `#!/bin/sh\ncase "$*" in\n${branches.join("\n")}\n*) exit 97 ;;\nesac\n`, { mode: 0o755 });
    const output = join(root, "output");
    writeFileSync(output, "");
    const result = spawnSync("bash", ["-c", gate], {
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${root}:${process.env.PATH}`,
        EXPECTED_HEAD: HEAD,
        GITHUB_OUTPUT: output,
        GITHUB_REPOSITORY: "example/repo",
      },
    });
    return { ...result, output: readFileSync(output, "utf8") };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const assertMerges = (options) => {
  const result = decide(options);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.output, `merge=true\npr_number=7\nhead_sha=${HEAD}\n`, result.stdout);
};

const assertHolds = (options, reason) => {
  const result = decide(options);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.output, "merge=false\n");
  assert.match(result.stdout, reason);
};

const withMessage = (text) => ({ commits: [commit(text)] });

const PAIR = [{ name: "one", version: "1.2.4" }, { name: '"@example/two"', version: "3.5.0" }];
const PAIR_SENTENCES = ["Bumps the example group with 2 updates.", "", "Updates `one` from 1.2.3 to 1.2.4"];

for (const [name, text] of [
  ["patch", bump("1.2.3", "1.2.4")],
  ["minor", bump("0.27.4", "0.28.1")],
  ["patch whose metadata names another patch", bump("1.2.3", "1.2.5", { version: "1.2.4" })],
  ["minor that passes nine", bump("1.9.9", "1.10.0")],
  ["v-prefixed minor", bump("v1.2.3", "v1.3.0")],
  ["group of patch and minor", message([...PAIR_SENTENCES, "Updates `@example/two` from 3.4.5 to 3.5.0"], PAIR)],
  ["declared minor", bump("1.2.3", "1.3.0", { updateType: "semver-minor" })],
]) {
  test(`merges a ${name} update`, () => assertMerges(withMessage(text)));
}

for (const [name, text] of [
  ["major", bump("1.2.3", "2.0.0")],
  ["major that only the group's second entry has", message([...PAIR_SENTENCES, "Updates `@example/two` from 2.4.5 to 3.5.0"], PAIR)],
  ["group with an entry no sentence covers", message(PAIR_SENTENCES, PAIR)],
  ["declared major", bump("1.2.3", "1.3.0", { updateType: "semver-major" })],
  ["major that only the metadata has", bump("1.2.3", "1.2.4", { version: "2.0.0" })],
  ["missing version", bump("1.2.3", "1.2.4", { version: undefined })],
  ["group with an entry that has no version", message(PAIR_SENTENCES, [PAIR[0], { name: "two" }])],
  ["two-part version", bump("4.1", "4.2")],
  ["Go pseudo-version", bump("v2.3.4+incompatible", "v2.3.5-0.20260101000000-123456abcdef+incompatible")],
  ["prerelease", bump("1.3.0-beta.1", "1.3.1")],
  ["minor downgrade", bump("1.3.0", "1.2.9")],
  ["unchanged version", bump("1.2.3", "1.2.3")],
  [
    "group with one downgrade",
    message([...PAIR_SENTENCES, "Updates `@example/two` from 3.5.1 to 3.5.0"], PAIR),
  ],
  ["commit SHA", bump("`1111111`", "`2222222`")],
  ["version requirement", message(["Updates the requirements on example to permit the latest version."], [{ version: "1.2.4" }])],
  ["empty metadata", message([], [])],
  ["missing metadata", "Bumps example from 1.2.3 to 1.2.4."],
  ["unterminated metadata", bump("1.2.3", "1.2.4").replace("\n...\n", "\n")],
]) {
  test(`leaves an update for a person: ${name}`, () =>
    assertHolds(withMessage(text), /pull request 7 is not a confirmed patch or minor update/));
}

for (const [name, overrides] of [
  ["another author", { author: { login: "someone" } }],
  ["no linked author", { author: null }],
  ["another committer", { committer: { login: "someone" } }],
  ["an unverified signature", { commit: { message: bump("1.2.3", "1.2.4"), verification: { verified: false } } }],
]) {
  test(`fails on a commit with ${name}`, () => {
    const result = decide({ commits: [commit(bump("1.2.3", "1.2.4"), overrides)] });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /is not a verified Dependabot commit/);
    assert.equal(result.output, "");
  });
}

test("holds unless the CI head is the only commit", () => {
  const other = commit(bump("1.2.3", "1.2.4"), { sha: "b".repeat(40) });
  const head = commit(bump("1.2.3", "1.2.4"));
  for (const commits of [[other], [other, head], [head, other]]) {
    assertHolds({ commits }, /is not the only commit of pull request 7/);
  }
});

for (const [name, pull] of [
  ["another author", { user: { login: "someone" } }],
  ["another base", { base: { ref: "release/0.8" } }],
  ["a newer head", { head: { sha: "b".repeat(40) } }],
  ["a closed state", { state: "closed" }],
]) {
  test(`ignores a pull request with ${name}`, () => assertHolds({ pull }, /found 0 open Dependabot/));
}

test("holds until every required check passes", () => {
  assertHolds({ checks: [pass("go"), pass("rust")] }, /required checks are missing/);
  assertHolds({ checks: [pass("go"), pass("rust"), { name: "web", bucket: "pending" }] }, /required checks are blocked/);
});
