import path from "node:path";
import { isWithinRoot, readUtf8 } from "./fs";
import { parseStaticJsonc } from "./imports";
import { withoutComments } from "./routes";
import { owningPackage, type Workspace } from "./workspace";

type EntryReader = (config: string) => string[];

const ENTRY_READERS: ReadonlyMap<string, EntryReader> = new Map<string, EntryReader>([
  ["wrangler.json", jsonEntries],
  ["wrangler.jsonc", jsonEntries],
  ["wrangler.toml", tomlEntries],
  ["cloudflare.config.ts", cloudflareEntries],
]);

function isTable(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function jsonEntries(config: string): string[] {
  const settings = parseStaticJsonc(config) ?? {};
  const environments = isTable(settings.env) ? Object.values(settings.env).filter(isTable) : [];
  return [settings, ...environments].map(({ main }) => main).filter((main) => typeof main === "string");
}

const ENVIRONMENT_TABLE = /^\s*\[\s*env\s*\.\s*(?:[\w-]+|"[^"]*"|'[^']*')\s*\]/u;

/** Reads `main` before the first table and in `[env.<name>]`. Other spellings, such as `env.staging.main`, are not read. */
function tomlEntries(config: string): string[] {
  const [top = "", ...tables] = config.replace(/^\uFEFF/u, "").split(/^(?=[ \t]*\[)/mu);
  return [top, ...tables.filter((table) => ENVIRONMENT_TABLE.test(table))]
    .flatMap((table) => quotedValues(table, /^[ \t]*main[ \t]*=[ \t]*(["'])([^"'\\\r\n]*)\1/gmu));
}

function cloudflareEntries(config: string): string[] {
  return quotedValues(withoutComments(config), /\bentrypoint["']?\s*:\s*(["'`])([^"'`\\]*)\1/gu);
}

function quotedValues(text: string, pattern: RegExp): string[] {
  return [...text.matchAll(pattern)].map((match) => match[2]!);
}

/**
 * Whether a change of the configuration analyzes the entry again. Without that, a cached unit would describe the file in the old way.
 * `cloudflare.config.ts` is a source of its own package. The core gives the other files to every package inside and around their directory.
 */
function reachesEntry(workspace: Workspace, config: string, entry: string): boolean {
  const packageRoot = owningPackage(workspace, entry).absolutePath;
  const inPackage = isWithinRoot(packageRoot, config);
  if (path.basename(config) === "cloudflare.config.ts") return inPackage && owningPackage(workspace, config).absolutePath === packageRoot;
  return inPackage || isWithinRoot(path.dirname(config), packageRoot);
}

/** The files that a Cloudflare configuration starts a Worker with. No source imports them. */
export async function workerEntryFiles(workspace: Workspace, allFiles: readonly string[]): Promise<Set<string>> {
  const entries = new Set<string>();
  for (const file of allFiles.filter((candidate) => ENTRY_READERS.has(path.basename(candidate)))) {
    const config = await readUtf8(workspace.root, file) ?? "";
    const named = ENTRY_READERS.get(path.basename(file))!(config).map((entry) => path.resolve(path.dirname(file), entry));
    for (const entry of named.filter((candidate) => reachesEntry(workspace, file, candidate))) entries.add(entry);
  }
  return entries;
}
