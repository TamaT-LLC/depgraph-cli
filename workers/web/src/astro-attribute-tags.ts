import type { ComponentNode, Node as AstroNode, RootNode } from "@astrojs/compiler/types";
import { SyntaxKind } from "typescript/unstable/ast";
import { canStartValue } from "./astro-regex-repair";
import { attributeCode, childrenOf } from "./astro-template";
import { parseAstroUncached, scanTypeScriptSyntaxTokens } from "./imports";
import { memoize } from "./memoize";

/** The tags of components in a template, also in its attributes. */
export interface AstroTags {
  components: readonly ComponentNode[];
  /** Whether the compiler could not read the code of an attribute, so tags can be missing. */
  isIncomplete: boolean;
}

/** The code of one attribute as a template. Every line and column is the one of the file. */
interface AttributeTemplate {
  root: RootNode;
  source: string;
}

const TAG_START = /<[\w$>]/u;

/** What comes before a tag inside another tag. */
const MARKUP_PREFIXES: ReadonlySet<SyntaxKind | undefined> = new Set([
  SyntaxKind.CloseBraceToken,
  SyntaxKind.GreaterThanToken,
  SyntaxKind.JsxText,
  SyntaxKind.JsxTextAllWhiteSpaces,
]);

/** Whether the kinds start with the type parameters of `<T,>(item: T) => item` or `<T extends Post>(…) => …`. */
function startsTypeParameters([, , next, afterNext]: readonly SyntaxKind[]): boolean {
  return next === SyntaxKind.CommaToken || (next === SyntaxKind.ExtendsKeyword && afterNext === SyntaxKind.Identifier);
}

const canStartTag = (kinds: readonly SyntaxKind[], index: number): boolean => MARKUP_PREFIXES.has(kinds[index - 1]) || canStartValue(kinds, index);

/** The code with a space for each `<` that starts no tag, as in a comparison or in `Array<Post>`. */
function withoutOperators(code: string): string {
  const tokens = scanTypeScriptSyntaxTokens(code, true);
  const kinds = tokens.map(({ kind }) => kind);
  const operators = tokens.filter(({ kind }, index) => (
    kind === SyntaxKind.LessThanToken && (!canStartTag(kinds, index) || startsTypeParameters(kinds.slice(index, index + 4)))
  ));
  return operators.reduce((text, { start }) => `${text.slice(0, start)} ${text.slice(start + 1)}`, code);
}

// Each UTF-16 unit becomes one space, because the nodes are found by line and column.
const spaces = (text: string): string => text.replace(/[^\r\n]/g, " ");

/** The code of the attributes of a node that has tags, as in `icon={<Icon />}`. The compiler leaves it as text. */
function attributeTemplates(node: AstroNode, source: string): string[] {
  return attributeCode(node, source)
    .filter(({ text }) => TAG_START.test(text))
    .map(({ text, start }) => `${spaces(source.slice(0, start - 1))}{${withoutOperators(text)}}`);
}

function parseTemplate(source: string): AttributeTemplate | null {
  try {
    const { ast, isMisread, diagnostics } = parseAstroUncached(source);
    return isMisread || diagnostics.some(({ severity }) => severity === 1) ? null : { root: ast, source };
  } catch {
    return null;
  }
}

function tagsBelow(node: AstroNode, source: string): AstroTags {
  const templates = attributeTemplates(node, source).map(parseTemplate);
  const tags = [
    ...templates.flatMap((template) => (template ? [tagsBelow(template.root, template.source)] : [])),
    ...childrenOf(node).map((child) => tagsBelow(child, source)),
  ];
  return {
    components: [...(node.type === "component" ? [node] : []), ...tags.flatMap(({ components }) => components)],
    isIncomplete: templates.includes(null) || tags.some(({ isIncomplete }) => isIncomplete),
  };
}

const tagsByRoot = new WeakMap<RootNode, AstroTags>();

export const astroTags = (root: RootNode, source: string): AstroTags => memoize(tagsByRoot, root, () => tagsBelow(root, source));
