import type { AttributeNode, ElementNode, Node as AstroNode, RootNode } from "@astrojs/compiler/types";
import { sourceOffset } from "./source-positions";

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
}

/** The compiler does not process scripts below these elements, unless an expression is in between. */
const UNPROCESSED_SCRIPT_ANCESTORS: ReadonlySet<string> = new Set(["svg", "noscript", "template"]);
/** Astro bundles neither remote scripts nor files of `public/`. `/src/` is a path from the project root. */
const UNBUNDLED_SCRIPT_SOURCE = /^(?:\/(?!src\/)|https?:|data:|$)/iu;
const MODULE_LOAD_KEYWORD = /\b(?:import|require)\b/u;
/** The property of an attribute that holds its code. */
const ATTRIBUTE_CODE: Partial<Record<AttributeNode["kind"], "name" | "value" | "raw">> = {
  expression: "value",
  spread: "name",
  "template-literal": "raw",
};

function startOffset(source: string, { position }: AstroNode | AttributeNode): number {
  return position === undefined ? 0 : sourceOffset(source, position.start);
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
  const start = collector.source.indexOf(code, startOffset(collector.source, node));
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
  const start = startOffset(collector.source, attribute);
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

function addAttributeCode(collector: Collector, attribute: AttributeNode): void {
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
  const collector: Collector = { code: [], scriptSources: [], source };
  visit(collector, root, { inExpression: false, isBelowUnprocessedElement: false });
  return { code: collector.code, scriptSources: collector.scriptSources };
}
