import {
  isCallExpression,
  isIdentifier,
  isJsxAttribute,
  isJsxElement,
  isJsxFragment,
  isJsxOpeningElement,
  isJsxSelfClosingElement,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isVariableDeclaration,
  isVariableStatement,
  type Identifier,
  type JsxTagNameExpression,
  type Node,
  type SourceFile,
} from "typescript/unstable/ast";
import { visit, withoutTypes } from "./tanstack-ast";
import type { TypeScriptRawDefinitionDelta } from "./typescript-semantic";

type RawDefinition = TypeScriptRawDefinitionDelta["definitions"][number];

/** A component of a file, and the tags and `dynamic()` calls that belong to it. */
export interface FileComponent {
  key: string;
  tags: readonly JsxTagNameExpression[];
  /** Whether the component has a call, or uses the variable that holds its result. */
  ownsCall: (call: Node) => boolean;
}

/** The name that leads to the component of a tag, such as `ui` for `<ui.Card>`. */
export function jsxTagRoot(node: JsxTagNameExpression): string | null {
  let current: Node = node;
  while (isPropertyAccessExpression(current)) current = current.expression;
  return isIdentifier(current) ? current.text : null;
}

/** The tags of a file that render a component, and no HTML element. */
export function componentTags(sourceFile: SourceFile): JsxTagNameExpression[] {
  const tags: JsxTagNameExpression[] = [];
  visit(sourceFile, (node) => {
    if (isJsxOpeningElement(node) || isJsxSelfClosingElement(node)) tags.push(node.tagName);
  });
  return tags.filter((tag) => !isIdentifier(tag) || !/^[a-z]/u.test(tag.text));
}

/** The name of the variable that holds the value of an expression, as in `const Menu = dynamic(...)`. */
function variableAround(node: Node | undefined): string | null {
  if (!node) return null;
  if (!isVariableDeclaration(node)) return variableAround(node.parent);
  return isIdentifier(node.name) ? node.name.text : null;
}

const isComponentName = (name: string): boolean => /^\p{Lu}/u.test(name);

/** The definitions that can be a component. */
const COMPONENT_KINDS: ReadonlySet<string> = new Set(["anonymous_function", "function", "function_variable", "local_function", "class"]);

/** A statement, or a single variable of `const a = 1, b = 2`, with what it declares. */
interface FilePart {
  node: Node;
  tags: readonly JsxTagNameExpression[];
  component: RawDefinition | undefined;
}

const declaringNodes = (sourceFile: SourceFile): Node[] => sourceFile.statements.flatMap((statement): Node[] => (
  isVariableStatement(statement) ? [...statement.declarationList.declarations] : [statement]
));

/** Whether a node declares a component out of a function without a name, as in `const Brand = memo(() => <b />)`. */
function wrapsComponent(node: Node): boolean {
  if (!isVariableDeclaration(node) || !node.initializer) return false;
  return isComponentName(String(variableAround(node))) && isCallExpression(withoutTypes(node.initializer));
}

const isInside = (offset: number, node: Node): boolean => node.pos <= offset && offset < node.end;

/** The variable that gets the wrapped function, or else that function. */
function wrappedComponent(definitions: readonly RawDefinition[], tags: readonly Node[]): RawDefinition | undefined {
  return definitions.find(({ semanticKind }) => semanticKind === "variable")
    ?? definitions.find(({ startOffset, endOffset }) => tags.some(({ pos }) => startOffset <= pos && pos < endOffset));
}

function filePart(node: Node, allTags: readonly JsxTagNameExpression[], definitions: readonly RawDefinition[], defaultKeys: readonly string[]): FilePart {
  const tags = allTags.filter((tag) => isInside(tag.pos, node));
  const own = definitions.filter(({ endOffset }) => isInside(endOffset - 1, node));
  const named = own.find(({ key, displayName, semanticKind }) => COMPONENT_KINDS.has(semanticKind) && (isComponentName(displayName) || defaultKeys.includes(key)));
  return { node, tags, component: named ?? (wrapsComponent(node) ? wrappedComponent(own, tags) : undefined) };
}

const isJsx = (node: Node): boolean => isJsxElement(node) || isJsxSelfClosingElement(node) || isJsxFragment(node);

function hasJsx(node: Node): boolean {
  let isFound = false;
  visit(node, (child) => { isFound ||= isJsx(child); });
  return isFound;
}

/** The parts with a component. Classes and functions without JSX count only when no other part has one. */
function componentParts(parts: readonly FilePart[]): FilePart[] {
  const declared = parts.filter(({ component }) => component !== undefined);
  const drawing = declared.filter(({ node }) => hasJsx(node));
  return drawing.length > 0 ? drawing : declared;
}

const KEYED_NODES = [isPropertyAssignment, isJsxAttribute, isVariableDeclaration, isPropertyAccessExpression] as const;

/** Whether a name stands for a value, and not for a member, a key or a new variable. */
const isReference = (node: Node): boolean => (
  isIdentifier(node) && !KEYED_NODES.some((isKeyed) => isKeyed(node.parent) && node.parent.name === node)
);

function referencesIn(nodes: readonly Node[]): ReadonlySet<string | null> {
  const names = new Set<string>();
  for (const part of nodes) visit(part, (node) => { if (isReference(node)) names.add((node as Identifier).text); });
  return names;
}

/** Splits the tags of a file between its components. The definitions are those at the outside of the file. */
export function fileComponents(sourceFile: SourceFile, definitions: readonly RawDefinition[], defaultKeys: readonly string[]): FileComponent[] {
  const allTags = componentTags(sourceFile);
  if (allTags.length === 0) return [];
  const parts = declaringNodes(sourceFile).map((node) => filePart(node, allTags, definitions, defaultKeys));
  const components = componentParts(parts);
  // A helper outside of the components can only work for the single one.
  const helpers = components.length === 1 ? parts.filter(({ component }) => component === undefined) : [];
  return components.map((part) => {
    const own = [part, ...helpers];
    const names = referencesIn(own.map(({ node }) => node));
    return {
      key: part.component!.key,
      tags: own.flatMap(({ tags }) => tags),
      ownsCall: (call: Node) => isInside(call.pos, part.node) || names.has(variableAround(call)),
    };
  }).filter(({ tags }) => tags.length > 0);
}
