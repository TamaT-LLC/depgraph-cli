import path from "node:path";
import { SyntaxKind } from "typescript/unstable/ast";
import { isWithinRoot, readUtf8 } from "./fs";
import { scanTypeScriptSyntaxTokens } from "./imports";
import { parseStaticJsonc } from "./static-jsonc";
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

const TOML_STRING_OR_COMMENT = /"""(?:\\[\s\S]|[^\\])*?(?:"""|$)|'''[\s\S]*?(?:'''|$)|"(?:\\.|[^"\\\r\n])*"?|'[^'\r\n]*'?|#[^\r\n]*/gu;
/** A line such as `[env.staging]`. What follows an element of an array, such as `["src"]`, is a comma or the end of the array. */
const TOML_TABLE = /^(?=[ \t]*\[.*\][ \t\r]*$(?!\s*[\],]))/mu;
const ENVIRONMENT_TABLE = /^\s*\[\s*env\s*\.\s*(?:[\w-]+|"[^"]*"|'[^']*')\s*\]/u;

/**
 * Reads `main` before the first table and in `[env.<name>]`, when its value is a string of one line.
 * Other spellings, such as `env.staging.main`, are not read.
 */
function tomlEntries(config: string): string[] {
  const lines = config.replace(/^\uFEFF/u, "").replace(TOML_STRING_OR_COMMENT, (text) => /^(?:#|"""|''')/u.test(text) ? "" : text);
  // The line in front keeps a table on the first line apart from the top level.
  const [top = "", ...tables] = `\n${lines}`.split(TOML_TABLE);
  return [top, ...tables.filter((table) => ENVIRONMENT_TABLE.test(table))]
    .flatMap((table) => [...table.matchAll(/^[ \t]*main[ \t]*=[ \t]*(["'])([^"'\\\r\n]*)\1[ \t\r]*$/gmu)])
    .map((match) => match[2]!);
}

/** The tokens of `entrypoint: "<path>"` in an object, with the tokens on both sides that show where the property starts and ends. */
const ENTRYPOINT_PROPERTY: ReadonlyArray<ReadonlySet<SyntaxKind>> = [
  new Set([SyntaxKind.OpenBraceToken, SyntaxKind.CommaToken]),
  new Set([SyntaxKind.Identifier, SyntaxKind.StringLiteral]),
  new Set([SyntaxKind.ColonToken]),
  new Set([SyntaxKind.StringLiteral, SyntaxKind.NoSubstitutionTemplateLiteral]),
  new Set([SyntaxKind.CommaToken, SyntaxKind.CloseBraceToken]),
];

const TYPE_OPERATORS = new Set([SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword]);
const TYPE_PUNCTUATION = new Set([SyntaxKind.AmpersandToken, SyntaxKind.BarToken, SyntaxKind.DotToken, SyntaxKind.EqualsGreaterThanToken]);
const TYPE_BRACKETS: ReadonlyMap<SyntaxKind, number> = new Map([
  [SyntaxKind.OpenBraceToken, 1],
  [SyntaxKind.OpenBracketToken, 1],
  [SyntaxKind.OpenParenToken, 1],
  [SyntaxKind.LessThanToken, 1],
  [SyntaxKind.CloseBraceToken, -1],
  [SyntaxKind.CloseBracketToken, -1],
  [SyntaxKind.CloseParenToken, -1],
  [SyntaxKind.GreaterThanToken, -1],
]);

type SyntaxToken = ReturnType<typeof scanTypeScriptSyntaxTokens>[number];

function hasKind(token: SyntaxToken | undefined, kinds: ReadonlySet<SyntaxKind>): boolean {
  return token !== undefined && kinds.has(token.kind);
}

function continuesType(kind: SyntaxKind): boolean {
  return kind < SyntaxKind.FirstPunctuation || kind > SyntaxKind.LastPunctuation || TYPE_PUNCTUATION.has(kind);
}

/** The first token after a type. A comma or an operator inside brackets, as in `Path<"a", "b">`, belongs to the type. */
function tokenAfterType(tokens: readonly SyntaxToken[]): SyntaxToken | undefined {
  let depth = 0;
  return tokens.find(({ kind }) => {
    const step = TYPE_BRACKETS.get(kind) ?? 0;
    const isInside = depth > 0 || step > 0;
    depth += step;
    return !isInside && !continuesType(kind);
  });
}

/** The tokens around the key at the index, without the types after the value, such as `as const satisfies string`. */
function propertyAround(tokens: readonly SyntaxToken[], index: number): Array<SyntaxToken | undefined> {
  const start = index + 3;
  const property = tokens.slice(Math.max(index - 1, 0), start);
  return [...property, hasKind(tokens[start], TYPE_OPERATORS) ? tokenAfterType(tokens.slice(start)) : tokens[start]];
}

/** A value that continues after the string, such as `"./a" + name`, is not read. */
function cloudflareEntries(config: string): string[] {
  const tokens = scanTypeScriptSyntaxTokens(config);
  return tokens.flatMap(({ value }, index) => {
    if (value !== "entrypoint") return [];
    const property = propertyAround(tokens, index);
    return ENTRYPOINT_PROPERTY.every((kinds, offset) => hasKind(property[offset], kinds)) ? [property[3]!.value] : [];
  });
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
