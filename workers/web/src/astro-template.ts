import type { AttributeNode, ElementNode, Node as AstroNode, RootNode } from "@astrojs/compiler/types";

/** Code of an Astro template, as offsets into the source text. */
export interface AstroTemplateCode {
  kind: "script" | "expression";
  start: number;
  end: number;
}

/** The `src` attribute of a script that Astro bundles. */
export interface AstroScriptSource {
  specifier: string;
  start: number;
  end: number;
}

export interface AstroTemplateSources {
  code: AstroTemplateCode[];
  scriptSources: AstroScriptSource[];
}

interface VisitContext {
  inExpression: boolean;
  /** Whether the compiler outputs a script here without processing it. */
  isBelowUnprocessedElement: boolean;
}

interface Collector extends AstroTemplateSources {
  source: string;
  sourceOffset(byteOffset: number): number;
}

/** The compiler does not process scripts below these elements, unless an expression is in between. */
const UNPROCESSED_SCRIPT_ANCESTORS: ReadonlySet<string> = new Set(["svg", "noscript", "template"]);
/** Astro bundles neither remote scripts nor files of `public/`. `/src/` is a path from the project root. */
const UNBUNDLED_SCRIPT_SOURCE = /^(?:\/(?!src\/)|https?:|data:|$)/iu;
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
function createByteOffsetReader(source: string): (byteOffset: number) => number {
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

function attributesOf(node: AstroNode): readonly AttributeNode[] {
  return "attributes" in node ? node.attributes : [];
}

function childrenOf(node: AstroNode): readonly AstroNode[] {
  return "children" in node ? node.children : [];
}

/** Records code that can load a module. `node` starts at or before the code. */
function addCode(collector: Collector, kind: AstroTemplateCode["kind"], code: string, node: AstroNode | AttributeNode): void {
  if (!MODULE_LOAD_KEYWORD.test(code)) return;
  const start = collector.source.indexOf(code, collector.sourceOffset(startByteOffset(node)));
  if (start >= 0) collector.code.push({ kind, start, end: start + code.length });
}

function addTextCode(collector: Collector, kind: AstroTemplateCode["kind"], node: AstroNode): void {
  if (node.type === "text") addCode(collector, kind, node.value, node);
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

/**
 * Astro processes a script without attributes, or with `src` alone. Any other
 * attribute implies `is:inline`, except `hoist`, which older versions required.
 */
function addScript(collector: Collector, script: ElementNode): void {
  const attributes = script.attributes.filter(({ name }) => name !== "hoist");
  const [attribute] = attributes;
  if (attribute === undefined) script.children.forEach((child) => { addTextCode(collector, "script", child); });
  else if (attributes.length === 1 && attribute.name === "src") addScriptSource(collector, attribute);
}

function childContext(node: AstroNode, context: VisitContext): VisitContext {
  if (node.type === "expression") return { inExpression: true, isBelowUnprocessedElement: false };
  return {
    inExpression: false,
    isBelowUnprocessedElement: context.isBelowUnprocessedElement || (node.type === "element" && UNPROCESSED_SCRIPT_ANCESTORS.has(node.name)),
  };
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
    addCode(collector, "expression", templateLiteralOf(collector, attribute), attribute);
    return;
  }
  const property = ATTRIBUTE_CODE[attribute.kind];
  if (property !== undefined) addCode(collector, "expression", attribute[property] ?? "", attribute);
}

function isScript(node: AstroNode): node is ElementNode {
  return node.type === "element" && node.name === "script";
}

function visit(collector: Collector, node: AstroNode, context: VisitContext): void {
  if (context.inExpression) addTextCode(collector, "expression", node);
  attributesOf(node).forEach((attribute) => { addAttributeCode(collector, attribute); });
  if (!isScript(node)) {
    const forChildren = childContext(node, context);
    childrenOf(node).forEach((child) => { visit(collector, child, forChildren); });
  } else if (!context.isBelowUnprocessedElement) {
    addScript(collector, node);
  }
}

/** Finds the code outside the frontmatter that can load modules, in the order of the template. */
export function collectAstroTemplateSources(root: RootNode, source: string): AstroTemplateSources {
  const collector: Collector = { code: [], scriptSources: [], source, sourceOffset: createByteOffsetReader(source) };
  visit(collector, root, { inExpression: false, isBelowUnprocessedElement: false });
  return { code: collector.code, scriptSources: collector.scriptSources };
}
