import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { canonicalJson, contentHash, stableId } from "../src/ids";
import { compareUtf8, type JsonValue } from "../src/types";

function referenceCompareUtf8(left: string, right: string): number {
  const bytes = Buffer.compare(Buffer.from(left, "utf8"), Buffer.from(right, "utf8"));
  return bytes || (left < right ? -1 : left > right ? 1 : 0);
}

function referenceCanonicalize(value: JsonValue): JsonValue {
  if (Array.isArray(value)) return value.map(referenceCanonicalize);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([left], [right]) => referenceCompareUtf8(left, right))
        .map(([key, child]) => [key, referenceCanonicalize(child)]),
    );
  }
  return value;
}

test("canonical JSON recursively sorts object keys and preserves array order", () => {
  assert.equal(canonicalJson({ z: 1, a: { y: 2, b: 3 }, list: [2, 1] }), '{"a":{"b":3,"y":2},"list":[2,1],"z":1}');
  assert.equal(
    stableId("file", { path: "src/a.ts", package: "pkg" }),
    stableId("file", { package: "pkg", path: "src/a.ts" }),
  );
  assert.match(stableId("file", { path: "src/a.ts" }), /^file:sha256:[0-9a-f]{64}$/u);
  assert.equal(
    canonicalJson({ ["\u{10000}"]: 2, ["\uE000"]: 1 }),
    '{"\uE000":1,"\u{10000}":2}',
  );
});

test("compareUtf8 matches Buffer UTF-8 byte order across ASCII, BMP, surrogates, and prefixes", () => {
  const samples = [
    "",
    "\0",
    "a",
    "ab",
    "b",
    "src/a.ts",
    "src/b.ts",
    "src/a.ts/x",
    "\u007F",
    "\u0080",
    "\u07FF",
    "\u0800",
    "\uD7FF",
    "\uE000",
    "\uFFFD",
    "\uFFFF",
    "\u{10000}",
    "\u{1F600}",
    "\u{10FFFF}",
    "\uD800",
    "\uDBFF",
    "\uDC00",
    "\uDFFF",
    "\uD800a",
    "\uD800b",
    "\uD800\uDC00",
    "\uD800\uE000",
    "\uD800\uFFFF",
    "prefix\uE000",
    "prefix\u{10000}",
    "prefix\uD800",
    "prefix\uD800\uDC00",
    "prefix\uD800a",
    "日本語",
    "日本語a",
    "🚀",
    "🚀a",
  ];
  for (const left of samples) {
    for (const right of samples) {
      const expected = Math.sign(referenceCompareUtf8(left, right));
      const actual = Math.sign(compareUtf8(left, right));
      assert.equal(actual, expected, `mismatch for ${JSON.stringify(left)} vs ${JSON.stringify(right)}`);
    }
  }
});

test("canonicalJson and stableId match reference canonicalization on nested and large payloads", () => {
  const payload = {
    ["\u{10FFFF}"]: [1, -0, true, false, null, "line\n\"quote\"\\slash", { z: 1, a: 2 }],
    ["\uE000"]: "bmp-high",
    ["\u{10000}"]: "supplementary",
    emptyObj: {},
    emptyArr: [],
    nested: {
      b: undefined as unknown as JsonValue,
      a: 42,
      c: { d: "x".repeat(20_000), a: "y" },
    },
  } as unknown as JsonValue;
  const expectedJson = JSON.stringify(referenceCanonicalize(payload));
  assert.equal(canonicalJson(payload), expectedJson);
  const expectedId = `golden:sha256:${createHash("sha256").update(expectedJson, "utf8").digest("hex")}`;
  assert.equal(stableId("golden", payload), expectedId);
});

test("content hashes use raw UTF-8 bytes and an explicit algorithm prefix", () => {
  assert.equal(contentHash("abc"), "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});
