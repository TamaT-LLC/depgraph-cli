import { createHash, type Hash } from "node:crypto";
import { compareUtf8, type JsonValue } from "./types";

const HASH_CHUNK_FLUSH_CHARS = 16_384;

function isJsonOmitted(value: unknown): boolean {
  return value === undefined || typeof value === "function" || typeof value === "symbol";
}

function serializePrimitive(value: JsonValue): string {
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "null";
  return String(value);
}

function appendArray(value: readonly JsonValue[], sink: (chunk: string) => void): void {
  sink("[");
  for (let index = 0; index < value.length; index += 1) {
    if (index > 0) sink(",");
    const item = value[index];
    if (isJsonOmitted(item)) sink("null");
    else appendCanonical(item as JsonValue, sink);
  }
  sink("]");
}

function appendObjectEntries(
  value: { [key: string]: JsonValue },
  keys: readonly string[],
  sink: (chunk: string) => void,
): void {
  let prefix = "";
  for (const key of keys) {
    const child = value[key];
    if (isJsonOmitted(child)) continue;
    sink(`${prefix}${JSON.stringify(key)}:`);
    prefix = ",";
    appendCanonical(child as JsonValue, sink);
  }
}

function appendObject(value: { [key: string]: JsonValue }, sink: (chunk: string) => void): void {
  const keys = Object.keys(value);
  if (keys.length > 1) keys.sort(compareUtf8);
  sink("{");
  appendObjectEntries(value, keys, sink);
  sink("}");
}

function appendCanonical(value: JsonValue, sink: (chunk: string) => void): void {
  if (value === null || typeof value !== "object") {
    sink(serializePrimitive(value));
    return;
  }
  if (Array.isArray(value)) {
    appendArray(value, sink);
    return;
  }
  appendObject(value, sink);
}

export function canonicalJson(value: JsonValue): string {
  if (value === null || typeof value !== "object") return serializePrimitive(value);
  let output = "";
  appendCanonical(value, (chunk) => {
    output += chunk;
  });
  return output;
}

export function updateHashWithCanonicalJson(hash: Hash, value: JsonValue): void {
  let buffer = "";
  appendCanonical(value, (chunk) => {
    buffer += chunk;
    if (buffer.length >= HASH_CHUNK_FLUSH_CHARS) {
      hash.update(buffer, "utf8");
      buffer = "";
    }
  });
  if (buffer.length > 0) hash.update(buffer, "utf8");
}

export function stableId(namespace: string, identity: JsonValue): string {
  const hash = createHash("sha256");
  updateHashWithCanonicalJson(hash, identity);
  return `${namespace}:sha256:${hash.digest("hex")}`;
}

export function contentHash(contents: string | Uint8Array): string {
  return `sha256:${createHash("sha256").update(contents).digest("hex")}`;
}

export function compareById<T extends { id: string }>(left: T, right: T): number {
  return compareUtf8(left.id, right.id);
}
