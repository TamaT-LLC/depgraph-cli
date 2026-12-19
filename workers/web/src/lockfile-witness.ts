import { createHash } from "node:crypto";
import { compareUtf8, reportedPropertyBytes } from "./types";

/**
 * Worker capability for the lockfile read witness. Core sends
 * `lockfile_projection_queries` only to a worker that advertises it.
 */
export const LOCKFILE_WITNESS_CAPABILITY = "analysis-lockfile-witness-v1" as const;
const PROJECTION_CONTRACT = "depgraph-web-lockfile-projection-v1";
/** Every read of a recorded map, including iteration, size and missing keys. */
export const ALL_LOCKFILE_READS = "*" as const;
export const MAX_LOCKFILE_QUERIES = 64;
export const MAX_LOCKFILE_QUERY_READS = 100_000;
/** Core accepts protocol lines up to 1 MiB; the read list keeps well below it. */
export const MAX_REPORTED_READ_BYTES = 256 * 1024;
/** Core accepts read IDs of at most this many UTF-8 bytes. */
const MAX_READ_ID_BYTES = 8_192;

export type LockfileReads = string[] | typeof ALL_LOCKFILE_READS;

/**
 * Records which lockfile-derived facts an analysis looked up. A semantic
 * checkpoint is bound to the digest of exactly these facts, so an unrelated
 * lockfile entry can change without invalidating it, while any change to a
 * fact the analysis read, or to the lockfile selection and validity, does.
 */
export class LockfileReadRecorder {
  readonly #maps = new Map<string, ReadonlyMap<string, unknown>>();
  readonly #reads = new Set<string>();
  readonly #global: unknown;
  #all = false;

  /** `global`: lockfile selection, scopes and validity issues, always part of the witness. */
  constructor(global: unknown) {
    this.#global = global;
  }

  /**
   * Wrap a map whose reads become part of the witness under `label`. The
   * values are shared with the projection, so the type allows no write; they
   * are objects, so a projection can record an absent fact as `null`.
   */
  record<V extends object>(label: string, source: ReadonlyMap<string, V>): ReadonlyMap<string, Readonly<V>> {
    if (this.#maps.has(label)) throw new Error(`lockfile witness label ${label} is not unique`);
    const map = new RecordedMap<V>(this, label, source);
    this.#maps.set(label, map.unrecorded());
    return map;
  }

  noteRead(label: string, key: string): void {
    this.#reads.add(readId(label, key));
  }

  noteAll(): void {
    this.#all = true;
  }

  /**
   * The facts read so far. A list larger than `MAX_REPORTED_READ_BYTES`, or
   * with a read ID core does not accept, is reported as every fact: the
   * profile event that carries it must stay within the protocol's line limit.
   */
  reads(): LockfileReads {
    if (this.#all) return ALL_LOCKFILE_READS;
    const reads = [...this.#reads].sort(compareUtf8);
    const fits = reads.every(fitsReadId) && reportedPropertyBytes(reads) <= MAX_REPORTED_READ_BYTES;
    return fits ? reads : ALL_LOCKFILE_READS;
  }

  /** Digest of the global facts plus the facts the given reads select. */
  projection(reads: LockfileReads): string {
    const entries = reads === ALL_LOCKFILE_READS ? this.#allEntries() : this.#selectedEntries(reads);
    const payload = JSON.stringify({
      contract: PROJECTION_CONTRACT,
      global: this.#global,
      all: reads === ALL_LOCKFILE_READS,
      entries,
    });
    return createHash("sha256").update(payload, "utf8").digest("hex");
  }

  #allEntries(): Array<[string, unknown]> {
    const entries: Array<[string, unknown]> = [];
    for (const label of [...this.#maps.keys()].sort(compareUtf8)) {
      const map = this.#maps.get(label)!;
      for (const key of [...map.keys()].sort(compareUtf8)) entries.push([readId(label, key), map.get(key)]);
    }
    return entries;
  }

  #selectedEntries(reads: readonly string[]): Array<[string, unknown]> {
    return [...new Set(reads)].sort(compareUtf8).map((read) => [read, this.#fact(read)]);
  }

  /**
   * An unknown label is a fact this workspace does not have; it is recorded
   * as absent so a scope that appears later changes the digest.
   */
  #fact(read: string): unknown {
    const separator = read.indexOf("\0");
    const map = separator < 0 ? undefined : this.#maps.get(read.slice(0, separator));
    if (map === undefined) return { label_absent: true };
    return map.get(read.slice(separator + 1)) ?? null;
  }
}

function readId(label: string, key: string): string {
  return `${label}\0${key}`;
}

class RecordedMap<V extends object> extends Map<string, V> {
  readonly #recorder: LockfileReadRecorder;
  readonly #label: string;
  readonly #plain: Map<string, V>;

  constructor(recorder: LockfileReadRecorder, label: string, source: ReadonlyMap<string, V>) {
    super();
    this.#recorder = recorder;
    this.#label = label;
    this.#plain = new Map(source);
    for (const [key, value] of this.#plain) super.set(key, value);
  }

  unrecorded(): ReadonlyMap<string, V> {
    return this.#plain;
  }

  override get(key: string): V | undefined {
    this.#recorder.noteRead(this.#label, key);
    return super.get(key);
  }

  override has(key: string): boolean {
    this.#recorder.noteRead(this.#label, key);
    return super.has(key);
  }

  override set(): this {
    throw new Error("recorded lockfile facts are read-only");
  }

  override delete(): boolean {
    throw new Error("recorded lockfile facts are read-only");
  }

  override clear(): void {
    throw new Error("recorded lockfile facts are read-only");
  }

  override get size(): number {
    this.#recorder.noteAll();
    return super.size;
  }

  override forEach(callback: (value: V, key: string, map: Map<string, V>) => void, thisArg?: unknown): void {
    this.#recorder.noteAll();
    super.forEach(callback, thisArg);
  }

  override entries(): MapIterator<[string, V]> {
    this.#recorder.noteAll();
    return super.entries();
  }

  override keys(): MapIterator<string> {
    this.#recorder.noteAll();
    return super.keys();
  }

  override values(): MapIterator<V> {
    this.#recorder.noteAll();
    return super.values();
  }

  override [Symbol.iterator](): MapIterator<[string, V]> {
    this.#recorder.noteAll();
    return super[Symbol.iterator]();
  }
}

/** Validate the optional request field before it can influence a scan. */
export function parseLockfileProjectionQueries(value: unknown): LockfileReads[] {
  if (!Array.isArray(value) || value.length > MAX_LOCKFILE_QUERIES) {
    throw new Error("analysis unit request lockfile_projection_queries must be a bounded array");
  }
  return value.map((query) => {
    if (query === ALL_LOCKFILE_READS) return ALL_LOCKFILE_READS;
    if (!isReadList(query)) {
      throw new Error("analysis unit request lockfile_projection_queries contains an invalid query");
    }
    return [...query];
  });
}

function isReadList(query: unknown): query is string[] {
  return Array.isArray(query) && query.length <= MAX_LOCKFILE_QUERY_READS && query.every(isReadId);
}

function isReadId(read: unknown): boolean {
  return typeof read === "string" && read.includes("\0") && fitsReadId(read);
}

function fitsReadId(read: string): boolean {
  return Buffer.byteLength(read) <= MAX_READ_ID_BYTES;
}
