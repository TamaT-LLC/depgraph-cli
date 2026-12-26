import path from "node:path";
import { readUtf8 } from "./fs";
import { parseStaticJsonc } from "./imports";
import { withoutComments } from "./routes";
import { owningPackage, type Workspace } from "./workspace";

type EntryReader = (config: string) => unknown[];

const ENTRY_READERS: ReadonlyMap<string, EntryReader> = new Map<string, EntryReader>([
  ["wrangler.json", jsonEntries],
  ["wrangler.jsonc", jsonEntries],
  ["wrangler.toml", tomlEntries],
  ["cloudflare.config.ts", cloudflareEntries],
]);

function isTable(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function jsonEntries(config: string): unknown[] {
  const settings = parseStaticJsonc(config) ?? {};
  const environments = isTable(settings.env) ? Object.values(settings.env).filter(isTable) : [];
  return [settings, ...environments].map(({ main }) => main);
}

const ENVIRONMENT_TABLE = /^\s*\[\s*env\s*\.\s*(?:[\w-]+|"[^"]*"|'[^']*')\s*\]/u;

/** Reads `main` before the first table and in `[env.<name>]`. */
function tomlEntries(config: string): unknown[] {
  const [top = "", ...tables] = config.split(/^(?=[ \t]*\[)/mu);
  return [top, ...tables.filter((table) => ENVIRONMENT_TABLE.test(table))]
    .flatMap((table) => [...table.matchAll(/^[ \t]*main[ \t]*=[ \t]*(["'])([^"'\\\r\n]*)\1/gmu)].map((match) => match[2]));
}

function cloudflareEntries(config: string): unknown[] {
  return [...withoutComments(config).matchAll(/\bentrypoint["']?\s*:\s*(["'`])([^"'`\\]*)\1/gu)].map((match) => match[2]);
}

async function entriesOf(root: string, file: string): Promise<string[]> {
  const reader = ENTRY_READERS.get(path.basename(file));
  const config = reader === undefined ? null : await readUtf8(root, file);
  if (config === null) return [];
  const entries = reader!(config).filter((entry) => typeof entry === "string");
  return entries.map((entry) => path.resolve(path.dirname(file), entry));
}

/**
 * The files that a Cloudflare configuration starts a Worker with. No source imports them.
 * Another package's file does not count, because a change of the configuration does not run that package's analysis again.
 */
export async function workerEntryFiles(workspace: Workspace, allFiles: readonly string[]): Promise<Set<string>> {
  const files = new Set<string>();
  for (const file of allFiles) {
    const entries = await entriesOf(workspace.root, file);
    const owner = owningPackage(workspace, file).id;
    for (const entry of entries.filter((target) => owningPackage(workspace, target).id === owner)) files.add(entry);
  }
  return files;
}
