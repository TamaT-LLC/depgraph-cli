/**
 * `packages` and `include` of pnpm-workspace.yaml. The analysis plan applies the
 * same rules in `pnpm_workspace.rs`, and both are tested with
 * `fixtures/pnpm-workspace-packages-v1.json` and
 * `fixtures/pnpm-workspace-include-v1.json`.
 */
import { isPnpmPatternText, parsePnpmScalar } from "./pnpm-scalar";
import { isJsonObject } from "./static-jsonc";

/**
 * Spaces, line ends, and comments. Wide spaces are ordinary characters in YAML,
 * so `\s` is not used. A comment takes its whole line, so there is one way to
 * match.
 */
const GAP = String.raw`[ \t\n]*(?:(?<=^|[ \t\n])#[^\n]*(?:\n[ \t\n]*|$))*`;
const ANCHOR = String.raw`&[^ \t\n,[\]{}]+`;
const QUOTED = String.raw`"(?:\\.|[^"\\\n])*"|'(?:''|[^'\n])*'`;
const PLAIN_START = String.raw`(?:[^ \t\n\-?:,[\]{}#&*!|>'"%@\x60]|[-?:](?=[^ \t\n]))`;

/** Words after the first cannot start a comment, and none can end a key. */
function plainScalar(excluded: string): string {
  const character = String.raw`(?:[^ \t\n:${excluded}]|:(?=[^ \t\n]))`;
  return String.raw`${PLAIN_START}${character}*(?:[ \t]+(?!#)${character}+)*`;
}

function item(excluded: string): string {
  return String.raw`(?:${ANCHOR}[ \t]+)?(?<scalar>${QUOTED}|${plainScalar(excluded)})`;
}

const LINE_END = String.raw`[ \t]*(?:(?<=[ \t])#[^\n]*)?(?:\n|$)`;
const BLOCK_ENTRY = new RegExp(String.raw`-[ \t]+${item("")}${LINE_END}${GAP}`, "guy");
const FLOW_ENTRY = new RegExp(String.raw`${item(String.raw`,[\]{}`)}${GAP}(?:,${GAP}|(?=\]))`, "guy");
const FLOW_START = new RegExp(String.raw`^\[${GAP}`, "u");
const FLOW_END = new RegExp(String.raw`^\]${GAP}$`, "u");

const DOCUMENT_START = new RegExp(String.raw`^${GAP}(?:---(?=[ \t\n])${GAP})?`, "u");
/** The first line that is no part of the value: a key or a document marker. */
const KEY_START = String.raw`(?![ \t\n#\]]|-(?:[ \t\n]|$)|$)`;
const NEXT_KEY = new RegExp(String.raw`(?<=\n)${KEY_START}`, "u");
const VALUE_START = new RegExp(String.raw`^${GAP}(?:${ANCHOR}(?=[ \t\n])${GAP})?`, "u");

/** The source of an included setting, and what follows it. */
const INCLUDE_ENTRY = new RegExp(String.raw`^${item("")}[ \t]*:(?=[ \t\n]|$)`, "u");
const ALL_SETTINGS = new RegExp(String.raw`^${GAP}(?:'\*'|"\*")${LINE_END}${GAP}$`, "u");
const EMPTY_MAPPING = new RegExp(String.raw`^\{${GAP}\}${GAP}$`, "u");

const NULL_VALUE = new RegExp(String.raw`^(?:null|~)${GAP}$`, "u");

/** What pnpm reads as null, a boolean, a number, or a date. It then rejects the file. It reads `-.5` as a string. */
const OTHER_TYPE = new RegExp(`^(?:${[
  String.raw`~|null|Null|NULL|true|True|TRUE|false|False|FALSE|\.(?:nan|NaN|NAN)|[-+]?\.(?:inf|Inf|INF)`,
  String.raw`[-+]?0(?:b[01]+|o[0-7]+|x[\da-fA-F]+)`,
  String.raw`(?:[-+]?\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?`,
  String.raw`\d{4}-\d{2}-\d{2}|\d{4}-\d{1,2}-\d{1,2}(?:[Tt]|[ \t]+)\d{1,2}:\d{2}:\d{2}(?:\.\d*)?(?:[ \t]*(?:Z|[-+]\d{1,2}(?::\d{2})?))?`,
].join("|")})$`, "u");

function isOtherType(scalar: string): boolean {
  // pnpm keeps a number that is too large as a string. `Number` reads no sign before `0x`.
  return OTHER_TYPE.test(scalar) && Number(scalar.replace(/^[-+]/u, "")) !== Infinity;
}

function decodeScalar(scalar: string): string | null {
  if (/^['"]/u.test(scalar)) return parsePnpmScalar(scalar);
  return isPnpmPatternText(scalar) && !isOtherType(scalar) ? scalar : null;
}

/** The indents of the lines that start with an item. */
function itemIndents(value: string): string[] {
  return [...value.matchAll(/\n([ \t]*)-(?=[ \t])/gu)].map(([, indent]) => indent!);
}

/** A deeper `-` continues the scalar above it, and one beside the key is an error. */
function isAligned(indents: readonly string[], count: number): boolean {
  return indents.length === count && new Set(indents).size <= 1;
}

function readList(text: string, entry: RegExp, end: RegExp): string[] | null {
  // The entries are sticky, so this removes them from the start only.
  if (!end.test(text.replace(entry, ""))) return null;
  const patterns = [...text.matchAll(entry)].map(({ groups }) => decodeScalar(groups!.scalar!));
  return patterns.every((pattern) => pattern !== null) ? patterns : null;
}

function readBlockList(list: string, indents: readonly string[]): string[] | null {
  const patterns = readList(list, BLOCK_ENTRY, /^$/u);
  return patterns !== null && isAligned(indents, patterns.length) ? patterns : null;
}

function readValue(value: string): string[] | null {
  const list = value.replace(VALUE_START, "").replace(NULL_VALUE, "");
  return list.startsWith("[")
    ? readList(list.replace(FLOW_START, ""), FLOW_ENTRY, FLOW_END)
    : readBlockList(list, itemIndents(value));
}

function isPatternList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((pattern) => typeof pattern === "string" && isPnpmPatternText(pattern));
}

/** Whether what `include` delegates to a source can hold `packages`, or `null` when it is not known. */
function delegatesPackages(settings: string): boolean | null {
  return ALL_SETTINGS.test(settings) || (readValue(settings)?.includes("packages") ?? null);
}

function readIncludeEntry(entry: string): { source: string; hasPackages: boolean } | null {
  const key = entry.match(INCLUDE_ENTRY);
  if (key === null) return null;
  const source = decodeScalar(key.groups!.scalar!);
  const hasPackages = delegatesPackages(entry.slice(key[0].length));
  return source === null || hasPackages === null ? null : { source, hasPackages };
}

function packagesSources(entries: readonly ReturnType<typeof readIncludeEntry>[]): string[] | null {
  return entries.every((entry) => entry !== null)
    ? entries.filter(({ hasPackages }) => hasPackages).map(({ source }) => source)
    : null;
}

function readInclude(value: string): string[] | null {
  const entries = value.replace(VALUE_START, "").replace(NULL_VALUE, "").replace(EMPTY_MAPPING, "");
  if (entries === "") return [];
  const indent = value.slice(0, value.length - entries.length).match(/\n([ \t]*)$/u)?.[1];
  if (indent === undefined) return null;
  const nextEntry = new RegExp(String.raw`(?<=\n)${indent}${KEY_START}`, "u");
  return packagesSources(entries.split(nextEntry).map(readIncludeEntry));
}

function isDelegation(value: unknown): value is string | string[] {
  return value === "*" || isPatternList(value);
}

function includeFromJson(value: unknown): string[] | null {
  if (!isJsonObject(value)) return null;
  return packagesSources(Object.entries(value).map(([source, settings]) => (
    isDelegation(settings) ? { source, hasPackages: settings === "*" || settings.includes("packages") } : null
  )));
}

/** Reads one key at the top of the file. Both functions give `null` for a form that is not read. */
function settingReader(
  name: string,
  fromText: (value: string) => string[] | null,
  fromJson: (value: unknown) => string[] | null,
): (source: string) => string[] | null {
  /** Each letter can be an escape. */
  const doubleQuoted = `"${Array.from(name, (letter) => {
    const code = letter.charCodeAt(0).toString(16).replaceAll(/[a-f]/gu, (digit) => `[${digit}${digit.toUpperCase()}]`);
    return String.raw`(?:${letter}|\\x${code}|\\u00${code}|\\U000000${code})`;
  }).join("")}"`;
  const mention = new RegExp(String.raw`${name}(?!\w)|${doubleQuoted}`, "u");
  const keys = new RegExp(String.raw`(?<![^\n])(?:${name}|${doubleQuoted}|'${name}')[ \t]*:(?=[ \t\n]|$)`, "gu");

  const readJson = (source: string): string[] | null => {
    try {
      const value = (JSON.parse(source) as Record<string, unknown>)[name];
      return value === undefined || value === null ? [] : fromJson(value);
    } catch {
      return null;
    }
  };
  const readBlockMapping = (content: string): string[] | null => {
    const [key, duplicate] = [...content.matchAll(keys)];
    if (duplicate !== undefined) return null;
    // Keys such as `? packages`, `!!str packages`, `*alias`, `<<`, and
    // those after a `%YAML` line are not read.
    if (key === undefined) return /(?<![^\n])(?:[?!&%*]|<<)/u.test(content) ? null : [];
    return fromText(content.slice(key.index + key[0].length).split(NEXT_KEY, 1)[0]!);
  };
  const readDocument = (start: string, content: string): string[] | null => {
    if (content.startsWith("{")) return readJson(content);
    const isIndented = content !== "" && /[ \t]$/u.test(start);
    return isIndented ? null : readBlockMapping(content);
  };
  return (source) => {
    // Other settings alone tell nothing about it, whatever their form is.
    if (!mention.test(source)) return [];
    const text = source.replace(/^\uFEFF/u, "").replaceAll(/\r\n?/gu, "\n");
    const [start] = text.match(DOCUMENT_START)!;
    return readDocument(start, text.slice(start.length));
  };
}

/**
 * The patterns of `packages`, or `null` when the file has a form that is not
 * read. Aliases, tags, and scalars on several lines must not widen the
 * workspace, so they are not read either.
 */
export const pnpmWorkspacePackages = settingReader("packages", readValue, (value) => (isPatternList(value) ? value : null));

/** The sources in `include` that can define `packages`, or `null` when `include` has a form that is not read. */
export const pnpmPackagesSources = settingReader("include", readInclude, includeFromJson);

/** A setting at the top of `pnpm-workspace.yaml` that is `true` or `false`, or `null` without one. */
export function pnpmWorkspaceFlag(source: string, name: string): boolean | null {
  const text = source.replace(/^\uFEFF/u, "");
  // The form of JSON has the key inside braces.
  const line = /^\s*\{/u.test(text) ? String.raw`"${name}"\s*:\s*(true|false)\s*[,}]` : String.raw`^(?:${name}|"${name}"|'${name}')[ \t]*:[ \t]+(true|false|True|False|TRUE|FALSE)[ \t\r]*(?:#.*)?$`;
  const value = text.match(new RegExp(line, "mu"))?.[1];
  return value === undefined ? null : value.toLowerCase() === "true";
}
