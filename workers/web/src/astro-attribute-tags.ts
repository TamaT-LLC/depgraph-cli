import type { ComponentNode, Node as AstroNode, RootNode } from "@astrojs/compiler/types";
import { SyntaxKind } from "typescript/unstable/ast";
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

/** What can come before `<` in a comparison or in `Array<Post>`, but not before a tag. */
const OPERAND_ENDS: ReadonlySet<SyntaxKind | undefined> = new Set([
  SyntaxKind.Identifier,
  SyntaxKind.NumericLiteral,
  SyntaxKind.StringLiteral,
  SyntaxKind.NoSubstitutionTemplateLiteral,
  SyntaxKind.TemplateTail,
  SyntaxKind.CloseParenToken,
  SyntaxKind.CloseBracketToken,
]);

/** The code with a space for each `<` that starts no tag. */
function withoutOperators(code: string): string {
  const operators = scanTypeScriptSyntaxTokens(code, true)
    .filter(({ kind }, index, tokens) => kind === SyntaxKind.LessThanToken && OPERAND_ENDS.has(tokens[index - 1]?.kind));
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
