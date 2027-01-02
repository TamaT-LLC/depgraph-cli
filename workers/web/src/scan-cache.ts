import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { contentHash, stableId } from "./ids";

/** One shared value, or nothing when no unit of the scan has written it. */
export interface ScanCacheEntry<T> {
  read(): T | undefined;
  write(value: T): void;
}

/**
 * Results that the analysis units of one scan share. Several units read the
 * same context files, so without it each unit repeats their preparation. A
 * value has to depend on nothing but the `inputs` of its entry. The cache only
 * saves time: an entry that cannot be read or written is computed again.
 */
export type ScanCache = <T>(kind: string, inputs: readonly string[]) => ScanCacheEntry<T>;

const NO_ENTRY: ScanCacheEntry<never> = { read: () => undefined, write: () => undefined };
export const NO_SCAN_CACHE: ScanCache = () => NO_ENTRY;

function entryName(kind: string, inputs: readonly string[]): string {
  return `${stableId(kind, inputs.map((input) => contentHash(input))).replaceAll(":", "-")}.json`;
}

function attempt<T>(operation: () => T): T | undefined {
  try {
    return operation();
  } catch {
    return undefined;
  }
}

/** `directory` is private to one scan: core creates it and removes it with the scan. */
export function openScanCache(directory: string | undefined): ScanCache {
  if (directory === undefined || !path.isAbsolute(directory)) return NO_SCAN_CACHE;
  if (attempt(() => statSync(directory).isDirectory()) !== true) return NO_SCAN_CACHE;
  return <T>(kind: string, inputs: readonly string[]): ScanCacheEntry<T> => {
    const name = entryName(kind, inputs);
    const file = path.join(directory, name);
    const seal = (text: string): string => contentHash(`${name}\n${text}`);
    let isDamaged = false;
    return {
      read: () => attempt(() => {
        const entry = readFileSync(file, "utf8");
        const text = entry.slice(entry.indexOf("\n") + 1);
        // Only what `write` wrote for this name has the shape of `T`.
        isDamaged = entry !== `${seal(text)}\n${text}`;
        return isDamaged ? undefined : JSON.parse(text) as T;
      }),
      write: (value) => {
        if (!isDamaged && existsSync(file)) return;
        // Another unit may read or write the same entry at the same time, so
        // the entry appears only when it is complete.
        const temporary = path.join(directory, `${randomUUID()}.tmp`);
        try {
          const text = JSON.stringify(value);
          writeFileSync(temporary, `${seal(text)}\n${text}`, { flag: "wx", mode: 0o600 });
          renameSync(temporary, file);
        } catch {
          attempt(() => rmSync(temporary, { force: true }));
        }
      },
    };
  };
}
