import type { AttributeNode, Node as AstroNode } from "@astrojs/compiler/types";
import { SyntaxKind } from "typescript/unstable/ast";
import type { CollectionFiles, ContentFiles } from "./astro-content-config";
import { dottedName, isNameToken, splitItems, type SyntaxToken } from "./astro-tokens";
import { MAX_GLOB_MATCHES } from "./glob-imports";
import { isStringToken, matchingParen, scanTypeScriptSyntaxTokens } from "./imports";

/** One collection or entry that a call of `astro:content` loads. A null name is known only when the code runs. */
export interface ContentCall {
  api: string;
  collection: string | null;
  /** Undefined for a whole collection. */
  entry: string | null | undefined;
  startOffset: number;
  endOffset: number;
}

/** Code inside a file, and where it starts. */
export interface PlacedCode {
  tokens: readonly SyntaxToken[];
  start: number;
}

type Tokens = readonly SyntaxToken[];

/** The functions that load content, and whether they load entries or a whole collection. */
const LOADS_ENTRIES: ReadonlyMap<string, boolean> = new Map([
  ["getCollection", false],
  ["getEntries", true],
  ["getEntry", true],
  ["getLiveCollection", false],
  ["getLiveEntry", true],
]);

/** The collections of these functions come from `src/live.config.ts`, whose loaders run for each request. */
const LIVE_CONTENT_APIS: ReadonlySet<string> = new Set(["getLiveCollection", "getLiveEntry"]);

function literalOf(tokens: Tokens | undefined): string | null {
  const token = tokens?.length === 1 ? tokens[0] : undefined;
  return isStringToken(token) ? token.value : null;
}

/** What is between the brackets of an expression that starts with `opening`. */
function itemsIn(tokens: Tokens, opening: SyntaxKind): Tokens[] | null {
  return tokens[0]?.kind === opening ? splitItems(tokens.slice(1, -1)) : null;
}

const hasSpread = (properties: readonly Tokens[]): boolean => properties.some(([first]) => first?.kind === SyntaxKind.DotDotDotToken);

/** The value of the first of the names that an object has, or null where the code does not state it. */
function propertyOf(properties: readonly Tokens[], names: readonly string[]): string | null {
  if (hasSpread(properties)) return null;
  const found = properties.find(([name]) => name !== undefined && names.includes(name.value));
  return found?.[1]?.kind === SyntaxKind.ColonToken ? literalOf(found.slice(2)) : null;
}

type LoadedContent = Pick<ContentCall, "collection" | "entry">;

/** `getEntry({ collection: "blog", id: "hello" })` and `getCollection({ name: "blog" })`. */
const contentOfObject = (properties: readonly Tokens[]): { collection: string | null; entry: string | null } => ({
  collection: propertyOf(properties, ["collection", "name"]),
  entry: propertyOf(properties, ["id", "slug"]),
});

/** `getEntry("blog", "hello")` and the forms with an object. */
function loadedContent(args: readonly Tokens[], loadsEntry: boolean): LoadedContent {
  const properties = itemsIn(args[0] ?? [], SyntaxKind.OpenBraceToken);
  const { collection, entry } = properties ? contentOfObject(properties) : { collection: literalOf(args[0]), entry: literalOf(args[1]) };
  return { collection, entry: loadsEntry ? entry : undefined };
}

interface Call {
  api: string;
  name: Tokens;
  args: Tokens;
  /** The last token of the call. */
  last: SyntaxToken;
}

const placed = (start: number, first: SyntaxToken, last: SyntaxToken): Pick<ContentCall, "startOffset" | "endOffset"> => ({
  startOffset: start + first.start,
  endOffset: start + last.end,
});

function loadsOf({ api, name, args, last }: Call, start: number): ContentCall[] {
  const items = splitItems(args);
  const entries = api === "getEntries" ? itemsIn(items[0] ?? [], SyntaxKind.OpenBracketToken) : null;
  if (entries) return entries.filter(({ length }) => length > 0).map((entry) => ({ api, ...loadedContent([entry], true), ...placed(start, entry[0]!, entry.at(-1)!) }));
  return [{ api, ...loadedContent(items, LOADS_ENTRIES.get(api)!), ...placed(start, name[0]!, last) }];
}

const isDotAt = (tokens: Tokens, index: number): boolean => tokens[index]?.kind === SyntaxKind.DotToken;

/** The tokens of `getEntry` or `content.getEntry` at an index. The `getEntry` of `content.getEntry` starts no name. */
function nameAt(tokens: Tokens, index: number): Tokens {
  const isStart = isNameToken(tokens[index]) && !isDotAt(tokens, index - 1);
  return isStart ? tokens.slice(index, index + (isDotAt(tokens, index + 1) ? 3 : 1)) : [];
}

type ApiOf = (name: string) => string | null;

function contentApiOf(name: Tokens, apiOf: ApiOf): string | null {
  const written = dottedName(name);
  const api = written && apiOf(written);
  return api && LOADS_ENTRIES.has(api) ? api : null;
}

/** The index of the `)` of a call, or the end, because a template divides a call around the tags inside it. */
const closeOf = (tokens: Tokens, open: number): number => matchingParen(tokens, open) ?? tokens.length;

function callAt(tokens: Tokens, index: number, apiOf: ApiOf): Call | null {
  const name = nameAt(tokens, index);
  const open = index + name.length;
  const api = tokens[open]?.kind === SyntaxKind.OpenParenToken ? contentApiOf(name, apiOf) : null;
  if (api === null) return null;
  const close = closeOf(tokens, open);
  return { api, name, args: tokens.slice(open + 1, close), last: tokens.slice(0, close + 1).at(-1)! };
}

/** The calls in a file that load content. `apiOf` tells which function of `astro:content` a name stands for. */
export function contentCalls(code: readonly PlacedCode[], apiOf: ApiOf): ContentCall[] {
  return code.flatMap(({ tokens, start }) => tokens.flatMap((token, index) => {
    const call = callAt(tokens, index, apiOf);
    return call ? loadsOf(call, start) : [];
  })).sort((left, right) => left.startOffset - right.startOffset);
}

const CODE_ATTRIBUTES: ReadonlySet<AttributeNode["kind"]> = new Set(["expression", "spread", "template-literal"]);

type OffsetOf = (byteOffset: number) => number;

/** The compiler counts bytes, and a place in the source is a count of UTF-16 units. */
function offsetsIn(source: string): OffsetOf {
  const bytes = Buffer.from(source);
  return (byteOffset) => bytes.subarray(0, byteOffset).toString().length;
}

const placedCode = (code: string, start: number): PlacedCode => ({ tokens: scanTypeScriptSyntaxTokens(code, true), start });

function attributeCode({ kind, name, value, raw, position }: AttributeNode, source: string, offsetOf: OffsetOf): PlacedCode[] {
  const text = { spread: name, "template-literal": raw }[kind as string] ?? value;
  if (!CODE_ATTRIBUTES.has(kind) || !position) return [];
  const start = offsetOf(position.start.offset);
  return [placedCode(text, Math.max(start, source.indexOf(text, start)))];
}

const childrenOf = (node: AstroNode): AstroNode[] => ("children" in node ? node.children : []);

/** The code in the braces of a template. */
export function templateCode(root: AstroNode, source: string): PlacedCode[] {
  const offsetOf = offsetsIn(source);
  const textCode = (node: AstroNode): PlacedCode[] => (node.type === "text" ? [placedCode(node.value, offsetOf(node.position!.start.offset))] : []);
  const codeOf = (node: AstroNode): PlacedCode[] => [
    ...("attributes" in node ? node.attributes.flatMap((attribute) => attributeCode(attribute, source, offsetOf)) : []),
    ...(node.type === "expression" ? node.children.flatMap(textCode) : []),
    ...childrenOf(node).flatMap(codeOf),
  ];
  return codeOf(root);
}

const LITERAL_NAME = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/u;

const isLiteralName = (name: string | null): name is string => name !== null && LITERAL_NAME.test(name);

/** The files that a call can load, and the reason where the code does not tell them. */
export interface LoadedFiles {
  paths: readonly string[];
  reason: string | null;
}

const isKnownEntry = (entry: ContentCall["entry"]): entry is string | undefined => entry === undefined || isLiteralName(entry);

const unknownFiles = (reason: string): LoadedFiles => ({ paths: [], reason });

const filesOfCollection = (paths: readonly string[]): LoadedFiles => (
  paths.length > MAX_GLOB_MATCHES ? unknownFiles("glob_match_limit_exceeded") : { paths, reason: null }
);

/** The files of a collection that one of its entries can come from, or all without an entry. */
function filesOfEntry(files: ContentFiles | string, entry: string | undefined): LoadedFiles {
  if (typeof files === "string") return unknownFiles(files);
  const { paths, hasEntry } = files;
  if (entry === undefined) return filesOfCollection(paths);
  return hasEntry ? { paths: paths.filter((file) => hasEntry(file, entry)), reason: null } : unknownFiles("astro_content_entry_id_not_static");
}

export function loadedContentFiles({ api, collection, entry }: ContentCall, collectionFiles: CollectionFiles): LoadedFiles {
  if (LIVE_CONTENT_APIS.has(api)) return unknownFiles("astro_content_live_loader");
  if (!isLiteralName(collection) || !isKnownEntry(entry)) return unknownFiles("astro_content_specifier_non_literal_or_unsafe");
  return filesOfEntry(collectionFiles(collection), entry);
}

export function contentSpecifier({ api, collection, entry }: ContentCall): string {
  return collection === null ? `astro:content/${api}/<computed>` : ["astro:content", collection, ...(entry ? [entry] : [])].join("/");
}
