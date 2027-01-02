/**
 * The `packages` list of pnpm-workspace.yaml. The analysis plan applies the
 * same rules in `pnpm_workspace.rs`, and both are tested with
 * `fixtures/pnpm-workspace-packages-v1.json`.
 */
import { isPnpmPatternText, parsePnpmScalar } from "./pnpm-scalar";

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
/** Each letter can be an escape. */
const DOUBLE_QUOTED_KEY = `"${Array.from("packages", (letter) => {
  const code = letter.charCodeAt(0).toString(16).replace("b", "[bB]");
  return String.raw`(?:${letter}|\\x${code}|\\u00${code}|\\U000000${code})`;
}).join("")}"`;
const PACKAGES_KEY = new RegExp(String.raw`(?<![^\n])(?:packages|${DOUBLE_QUOTED_KEY}|'packages')[ \t]*:(?=[ \t\n]|$)`, "gu");
const PACKAGES_NAME = new RegExp(`packages|${DOUBLE_QUOTED_KEY}`, "u");
/** The first line that is no part of the value: a key or a document marker. */
const NEXT_KEY = /(?<=\n)(?![ \t\n#\]]|-(?:[ \t\n]|$)|$)/u;
const VALUE_START = new RegExp(String.raw`^${GAP}(?:${ANCHOR}(?=[ \t\n])${GAP})?`, "u");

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

function readJson(source: string): string[] | null {
  try {
    const { packages } = JSON.parse(source) as { packages?: unknown };
    const patterns = packages ?? [];
    return isPatternList(patterns) ? patterns : null;
  } catch {
    return null;
  }
}

function readBlockMapping(content: string): string[] | null {
  const [key, duplicate] = [...content.matchAll(PACKAGES_KEY)];
  if (duplicate !== undefined) return null;
  // Keys such as `? packages`, `!!str packages`, `*alias`, `<<`, and
  // those after a `%YAML` line are not read.
  if (key === undefined) return /(?<![^\n])(?:[?!&%*]|<<)/u.test(content) ? null : [];
  return readValue(content.slice(key.index + key[0].length).split(NEXT_KEY, 1)[0]!);
}

function readDocument(start: string, content: string): string[] | null {
  if (content.startsWith("{")) return readJson(content);
  const isIndented = content !== "" && /[ \t]$/u.test(start);
  return isIndented ? null : readBlockMapping(content);
}

/**
 * The patterns of `packages`, or `null` when the file has a form that is not
 * read. Aliases, tags, and scalars on several lines must not widen the
 * workspace, so they are not read either.
 */
export function pnpmWorkspacePackages(source: string): string[] | null {
  // Settings alone declare no packages, whatever their form is.
  if (!PACKAGES_NAME.test(source)) return [];
  const text = source.replace(/^\uFEFF/u, "").replaceAll(/\r\n?/gu, "\n");
  const [start] = text.match(DOCUMENT_START)!;
  return readDocument(start, text.slice(start.length));
}

/** A setting at the top of `pnpm-workspace.yaml` that is `true` or `false`, or `null` without one. */
export function pnpmWorkspaceFlag(source: string, name: string): boolean | null {
  const text = source.replace(/^\uFEFF/u, "");
  // The form of JSON has the key inside braces.
  const line = /^\s*\{/u.test(text) ? String.raw`"${name}"\s*:\s*(true|false)\s*[,}]` : String.raw`^(?:${name}|"${name}"|'${name}')[ \t]*:[ \t]+(true|false|True|False|TRUE|FALSE)[ \t\r]*(?:#.*)?$`;
  const value = text.match(new RegExp(line, "mu"))?.[1];
  return value === undefined ? null : value.toLowerCase() === "true";
}
