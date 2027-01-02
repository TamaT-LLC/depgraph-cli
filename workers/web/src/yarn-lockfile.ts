import { isJsonObject, parseStaticJsonc } from "./static-jsonc";
import { unquoteLockScalar } from "./lock-scalar";

/** One entry of `yarn.lock`. A field that the entry does not have is empty. */
export interface YarnLockEntry {
  /** The descriptors that lead to the entry, as the key of the entry lists them. */
  descriptor: string;
  version: string;
  /** What Yarn 2 and later installed, such as `ms@npm:2.1.3`. */
  resolution: string;
  /** Where Yarn 1 took the package from. */
  resolved: string;
}

interface YarnLock {
  readonly entries: readonly YarnLockEntry[];
  /** The version of the format, 0 from Yarn 1. */
  readonly formatVersion: number;
  readonly isRecognized: boolean;
}

/** The key that starts an entry. Yarn writes one of more than 1,024 characters as `? key`, with the `:` on the next line. */
function yarnEntryKey(line: string): string | undefined {
  return line.match(/^\? (.+?)\s*$/u)?.[1] ?? line.match(/^(\S.*):\s*$/u)?.[1];
}

const ENTRY_FIELD = /^\s+(?<field>version|resolution|resolved)(?::\s*|\s+)(?<value>.+?)\s*$/u;

function setEntryField(entry: YarnLockEntry | undefined, line: string): void {
  const fields = line.match(ENTRY_FIELD)?.groups;
  if (entry !== undefined && fields !== undefined) entry[fields.field as "version"] = unquoteLockScalar(fields.value!);
}

function yarnTextEntries(source: string): YarnLockEntry[] {
  const entries: YarnLockEntry[] = [];
  for (const line of source.split(/\r?\n/u)) {
    const descriptor = yarnEntryKey(line);
    if (descriptor === undefined) setEntryField(entries.at(-1), line);
    else entries.push({ descriptor, version: "", resolution: "", resolved: "" });
  }
  return entries;
}

function isYarnText(source: string): boolean {
  return [
    /^# yarn lockfile v1\s*$/mu,
    /^__metadata:\s*$/mu,
    /^\S.*:\s*$[\s\S]*?^\s+version(?::\s*|\s+)/mu,
  ].some((pattern) => pattern.test(source));
}

/** What Yarn 2 to 4 write in YAML, and Yarn 1 in a form of its own. */
function parseYarnText(source: string): YarnLock {
  return {
    entries: yarnTextEntries(source),
    formatVersion: Number(source.match(/^__metadata:\s+version: (\d+)/mu)?.[1] ?? 0),
    isRecognized: source.trim() === "" || isYarnText(source),
  };
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function yarnJsonEntry([key, entry]: [string, unknown]): YarnLockEntry[] {
  const install = isJsonObject(entry) ? entry.resolution : null;
  if (!isJsonObject(install)) return [];
  // Names the workspace package that a relative path starts from.
  const descriptor = key.replaceAll(/::parent=[^,]*/gu, "");
  return [{ descriptor, version: text(install.version), resolution: text(install.resolution), resolved: "" }];
}

/** Yarn 6 writes JSON, and leaves the workspace packages out. */
function parseYarnJson(source: string): YarnLock {
  const lock = parseStaticJsonc(source);
  const metadata = lock?.__metadata;
  if (!isJsonObject(metadata)) return { entries: [], formatVersion: 0, isRecognized: false };
  return {
    entries: Object.entries(lock!.entries ?? {}).flatMap(yarnJsonEntry),
    formatVersion: Number(metadata.version),
    isRecognized: true,
  };
}

export function parseYarnLock(source: string): YarnLock {
  return source.trimStart().startsWith("{") ? parseYarnJson(source) : parseYarnText(source);
}
