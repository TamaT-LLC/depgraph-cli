import type { AttributeNode, ElementNode, FrontmatterNode, Node as AstroNode, RootNode, TagLikeNode } from "@astrojs/compiler/types";

interface SourceRange {
  start: number;
  end: number;
}

/** Code of an Astro template. An expression has a part on each side of an element that it contains. */
export interface AstroTemplateCode {
  kind: "script" | "expression";
  parts: readonly SourceRange[];
}

/** The `src` attribute of a script that Astro bundles. */
export interface AstroScriptSource extends SourceRange {
  specifier: string;
}

export interface AstroTemplateSources {
  code: AstroTemplateCode[];
  scriptSources: AstroScriptSource[];
}

interface Collector extends AstroTemplateSources {
  source: string;
  /** Found in the code to collect. */
  wanted: RegExp;
  sourceOffset(byteOffset: number): number;
}

/** The compiler does not process scripts below these elements, unless an expression is in between. */
const UNPROCESSED_SCRIPT_ANCESTORS: ReadonlySet<string> = new Set(["svg", "noscript", "template"]);
/** Astro bundles neither remote scripts nor files of `public/`. `/src/` is a path from the project root. */
const UNBUNDLED_SCRIPT_SOURCE = /^(?:\/(?!src\/)|https?:|data:|$)/iu;
const HOIST_KINDS: ReadonlySet<AttributeNode["kind"]> = new Set(["empty", "quoted", "expression"]);
const MODULE_LOAD_KEYWORD = /\b(?:import|export|require)\b/u;
/** The property of an attribute that holds its code. */
const ATTRIBUTE_CODE: Partial<Record<AttributeNode["kind"], "name" | "value">> = {
  expression: "value",
  spread: "name",
};

/**
 * The compiler reports UTF-8 byte offsets. Its line numbers also count
 * characters such as U+2028 as line breaks, so only the offsets are used.
 * Reading them in document order decodes the source once.
 */
export function createByteOffsetReader(source: string): (byteOffset: number) => number {
  const bytes = Buffer.from(source, "utf8");
  if (bytes.length === source.length) return (byteOffset) => byteOffset;
  let last = { byteOffset: 0, offset: 0 };
  return (byteOffset) => {
    const from = byteOffset < last.byteOffset ? { byteOffset: 0, offset: 0 } : last;
    last = { byteOffset, offset: from.offset + bytes.toString("utf8", from.byteOffset, byteOffset).length };
    return last.offset;
  };
}

function startByteOffset(node: AstroNode | AttributeNode): number {
  return node.position?.start.offset ?? 0;
}

/** Where the text of the frontmatter starts in `source`, or a negative number when it is not there. */
export function frontmatterStart(source: string, frontmatter: FrontmatterNode): number {
  return source.indexOf(frontmatter.value, createByteOffsetReader(source)(startByteOffset(frontmatter)));
}

export function attributesOf(node: AstroNode): readonly AttributeNode[] {
  return "attributes" in node ? node.attributes : [];
}

export function childrenOf(node: AstroNode): readonly AstroNode[] {
  return "children" in node ? node.children : [];
}

/** The code in the braces of the attributes of a node, and where it starts in `source`. */
export function attributeCode(node: AstroNode, source: string): Array<{ text: string; start: number }> {
  const sourceOffset = createByteOffsetReader(source);
  return attributesOf(node).flatMap((attribute) => {
    const property = ATTRIBUTE_CODE[attribute.kind];
    const text = property ? attribute[property] : "";
    const start = source.indexOf(text, sourceOffset(startByteOffset(attribute)));
    return text === "" || start < 0 ? [] : [{ text, start }];
  });
}

interface CodeText {
  text: string;
  /** Starts at or before the text. */
  node: AstroNode | AttributeNode;
}

function rangeOf({ source, sourceOffset }: Collector, { text, node }: CodeText): SourceRange {
  const start = source.indexOf(text, sourceOffset(startByteOffset(node)));
  return { start, end: start + text.length };
}

/** Records code with a wanted word. */
function addCode(collector: Collector, kind: AstroTemplateCode["kind"], texts: readonly CodeText[]): void {
  if (!texts.some(({ text }) => collector.wanted.test(text))) return;
  const parts = texts.map((text) => rangeOf(collector, text));
  if (parts.every(({ start }) => start >= 0)) collector.code.push({ kind, parts });
}

function textsBelow(node: AstroNode): CodeText[] {
  return childrenOf(node).flatMap((child) => child.type === "text" ? [{ text: child.value, node: child }] : []);
}

/** Whether the text of the attribute is its value. An expression in `src` makes Astro ignore the script. */
function isLiteralAttribute({ kind, value }: AttributeNode): boolean {
  return kind === "quoted" || (kind === "template-literal" && !value.includes("${"));
}

function addScriptSource(collector: Collector, attribute: AttributeNode): void {
  if (!isLiteralAttribute(attribute) || UNBUNDLED_SCRIPT_SOURCE.test(attribute.value)) return;
  const start = collector.sourceOffset(startByteOffset(attribute));
  const rawValue = attribute.raw ?? "";
  collector.scriptSources.push({
    specifier: attribute.value,
    start,
    end: Math.max(start, collector.source.indexOf(rawValue, start) + rawValue.length),
  });
}

/** Older versions required `hoist` to process a script. The compiler accepts these values. */
function isHoist({ name, kind, value }: AttributeNode): boolean {
  return name === "hoist" && HOIST_KINDS.has(kind) && (value === "" || value === "true");
}

/** Any attribute except one `src` implies `is:inline`, which leaves the script as it is, unless `hoist` is there. */
function isProcessedScript({ attributes }: ElementNode): boolean {
  if (attributes.some(isHoist)) return !attributes.some(({ name }) => name === "is:inline");
  return attributes.length <= 1 && attributes.every(({ name }) => name === "src");
}

function addScript(collector: Collector, script: ElementNode): void {
  if (!isProcessedScript(script)) return;
  const source = script.attributes.find(({ name }) => name === "src");
  if (source === undefined) addCode(collector, "script", textsBelow(script));
  else addScriptSource(collector, source);
}

/** The elements at or above `node` that make the compiler output a script below them as it is. */
function unprocessedAncestors(node: AstroNode, ancestors: readonly ElementNode[]): readonly ElementNode[] {
  if (node.type === "expression") return [];
  return node.type === "element" && UNPROCESSED_SCRIPT_ANCESTORS.has(node.name) ? [...ancestors, node] : ancestors;
}

/** The tags below `node` that start before `limit`. An expression closes the tags that it opens. */
function tagsBefore(node: AstroNode, limit: number): readonly TagLikeNode[] {
  return childrenOf(node)
    .filter((child) => child.type !== "expression" && startByteOffset(child) < limit)
    .flatMap((child) => ["children" in child && "name" in child ? [child] : [], tagsBefore(child, limit)].flat());
}

/**
 * Where the closing tag that ends the node starts. When a child has no closing
 * tag, the compiler ends it at the closing tag of its parent, and counts the end
 * as if that tag had the name of the child.
 */
function closingTagByteOffset({ name, position }: TagLikeNode): number {
  return (position?.end?.offset ?? Number.POSITIVE_INFINITY) - `</${name}>`.length;
}

/** The name in the closing tag that ends the node before `limit`. */
function closedBy({ source, sourceOffset }: Collector, tag: TagLikeNode, limit: number): string | undefined {
  const byteOffset = closingTagByteOffset(tag);
  if (byteOffset >= limit) return undefined;
  const closingTag = /^<\/([^\s/>]*)/u.exec(source.slice(sourceOffset(byteOffset)));
  // A tag such as `<path />` ends itself.
  return closingTag === null ? tag.name : closingTag[1];
}

/**
 * Whether the element ends before the script. After a child without a closing
 * tag, the compiler puts what follows the element below the element.
 */
function endsBefore(collector: Collector, element: ElementNode, script: ElementNode): boolean {
  const limit = startByteOffset(script);
  const unmatched = tagsBefore(element, limit)
    .map((tag) => ({ opened: tag.name, closed: closedBy(collector, tag, limit) }))
    .filter(({ opened, closed }) => opened !== closed);
  const opening = unmatched.filter(({ opened }) => opened === element.name);
  const closing = unmatched.filter(({ closed }) => closed?.toLowerCase() === element.name);
  return closing.length > opening.length;
}

/** The compiler cuts the end of `raw` by what decoding HTML entities removes, so the source gives the end. */
function templateLiteralOf({ source, sourceOffset }: Collector, attribute: AttributeNode): string {
  const raw = attribute.raw ?? "";
  const start = source.indexOf(raw, sourceOffset(startByteOffset(attribute)));
  const end = source.indexOf("`", start + Math.max(raw.length - 1, 1));
  return start < 0 || end < 0 ? raw : source.slice(start, end + 1);
}

function addAttributeCode(collector: Collector, attribute: AttributeNode): void {
  if (attribute.kind === "template-literal") {
    addCode(collector, "expression", [{ text: templateLiteralOf(collector, attribute), node: attribute }]);
    return;
  }
  const property = ATTRIBUTE_CODE[attribute.kind];
  if (property !== undefined) addCode(collector, "expression", [{ text: attribute[property] ?? "", node: attribute }]);
}

function isScript(node: AstroNode): node is ElementNode {
  return node.type === "element" && node.name === "script";
}

function visit(collector: Collector, node: AstroNode, ancestors: readonly ElementNode[]): void {
  if (node.type === "expression") addCode(collector, "expression", textsBelow(node));
  attributesOf(node).forEach((attribute) => { addAttributeCode(collector, attribute); });
  if (!isScript(node)) {
    const forChildren = unprocessedAncestors(node, ancestors);
    childrenOf(node).forEach((child) => { visit(collector, child, forChildren); });
  } else if (ancestors.every((ancestor) => endsBefore(collector, ancestor, node))) {
    addScript(collector, node);
  }
}

/** Finds the code outside the frontmatter that has a wanted word, in the order of the template. Without one, it finds the code that can load modules. */
export function collectAstroTemplateSources(root: RootNode, source: string, wanted = MODULE_LOAD_KEYWORD): AstroTemplateSources {
  const collector: Collector = { code: [], scriptSources: [], source, wanted, sourceOffset: createByteOffsetReader(source) };
  visit(collector, root, []);
  return { code: collector.code, scriptSources: collector.scriptSources };
}
