/**
 * The `packages` list of pnpm-workspace.yaml. The analysis plan applies the
 * same rules in `pnpm_workspace.rs`, and both are tested with
 * `fixtures/pnpm-workspace-packages-v1.json`.
 */
import { hasPnpmPatternBounds, parsePnpmPattern } from "./pnpm-scalar";

/** Spaces, line ends, and comments. A comment takes its whole line, so there is one way to match. */
const GAP = String.raw`\s*(?:(?<=^|\s)#[^\n]*(?:\n\s*|$))*`;
const ANCHOR = String.raw`&[^\s,[\]{}]+`;
const QUOTED = String.raw`"(?:\\.|[^"\\\n])*"|'(?:''|[^'\n])*'`;
const PLAIN_START = String.raw`(?:[^ \t\n\-?:,[\]{}#&*!|>'"%@\x60]|[-?:](?=[^ \t\n]))`;

/** Only spaces and tabs separate words in YAML. Words after the first cannot start a comment, and none can end a key. */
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

const DOCUMENT_START = new RegExp(String.raw`^\uFEFF?${GAP}(?:---(?=\s)${GAP})?`, "u");
const PACKAGES_KEY = /^(?:packages|"packages"|'packages')[ \t]*:(?=\s|$)/gmu;
/** The first line that is no part of the value: a key or a document marker. */
const NEXT_KEY = /(?<=\n)(?![\s#\]]|-(?:\s|$)|$)/u;
const VALUE_START = new RegExp(String.raw`^${GAP}(?:${ANCHOR}(?=\s)${GAP})?`, "u");

const NULL_VALUE = new RegExp(String.raw`^(?:null|~)${GAP}$`, "u");

function decodeScalar(scalar: string): string | null {
  if (/^['"]/u.test(scalar)) return parsePnpmPattern(scalar);
  return hasPnpmPatternBounds(scalar) ? scalar : null;
}

function readList(text: string, entry: RegExp, end: RegExp): string[] | null {
  // The entries are sticky, so this removes them from the start only.
  if (!end.test(text.replace(entry, ""))) return null;
  const patterns = [...text.matchAll(entry)].map(({ groups }) => decodeScalar(groups!.scalar!));
  return patterns.every((pattern) => pattern !== null) ? patterns : null;
}

function readValue(value: string): string[] | null {
  const list = value.replace(VALUE_START, "").replace(NULL_VALUE, "");
  return list.startsWith("[")
    ? readList(list.replace(FLOW_START, ""), FLOW_ENTRY, FLOW_END)
    : readList(list, BLOCK_ENTRY, /^$/u);
}

function isPatternList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((pattern) => typeof pattern === "string" && hasPnpmPatternBounds(pattern));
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
  // A key such as `? packages` or `!!str packages` is not read.
  if (key === undefined) return /^[?!&]/mu.test(content) ? null : [];
  return readValue(content.slice(key.index + key[0].length).split(NEXT_KEY, 1)[0]!);
}

/**
 * The patterns of `packages`, or `null` when the file has a form that is not
 * read. Aliases, tags, and scalars on several lines must not widen the
 * workspace, so they are not read either.
 */
export function pnpmWorkspacePackages(source: string): string[] | null {
  // Settings alone declare no packages, whatever their form is.
  if (!source.includes("packages")) return [];
  const text = source.replaceAll("\r\n", "\n");
  const start = text.match(DOCUMENT_START)![0];
  const content = text.slice(start.length);
  if (content.startsWith("{")) return readJson(content);
  const isIndented = content !== "" && /[ \t]$/u.test(start);
  return isIndented ? null : readBlockMapping(content);
}
