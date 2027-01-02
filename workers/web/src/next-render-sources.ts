import {
  isCallExpression,
  isIdentifier,
  isJsxAttribute,
  isJsxElement,
  isJsxFragment,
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
import { isIntrinsic, isJsxOpening } from "./tanstack-navigation";
import { memberRootName } from "./tanstack-route-options";
import type { TypeScriptRawDefinition } from "./typescript-semantic";

/** A component of a file, and the tags and `dynamic()` calls that belong to it. */
export interface FileComponent {
  key: string;
  tags: readonly JsxTagNameExpression[];
  /** Whether the component has a call, or uses the variable that holds its result. */
  ownsCall: (call: Node) => boolean;
}

/** The name that leads to the component of a tag, such as `ui` for `<ui.Card>`. */
export const jsxTagRoot = (tag: JsxTagNameExpression): string | null => memberRootName(tag)?.text ?? null;

/** The tags of a file that render a component, and no HTML element. */
export function renderingTags(sourceFile: SourceFile): JsxTagNameExpression[] {
  const tags: JsxTagNameExpression[] = [];
  visit(sourceFile, (node) => {
    if (isJsxOpening(node) && !isIntrinsic(node)) tags.push(node.tagName);
  });
  return tags;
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
  component: TypeScriptRawDefinition | undefined;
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
function wrappedComponent(definitions: readonly TypeScriptRawDefinition[], tags: readonly Node[]): TypeScriptRawDefinition | undefined {
  return definitions.find(({ semanticKind }) => semanticKind === "variable")
    ?? definitions.find(({ startOffset, endOffset }) => tags.some(({ pos }) => startOffset <= pos && pos < endOffset));
}

function filePart(node: Node, allTags: readonly JsxTagNameExpression[], definitions: readonly TypeScriptRawDefinition[], defaultKeys: readonly string[]): FilePart {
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
const isReference = (node: Node): node is Identifier => (
  isIdentifier(node) && !KEYED_NODES.some((isKeyed) => isKeyed(node.parent) && node.parent.name === node)
);

function referencesIn(nodes: readonly Node[]): ReadonlySet<string | null> {
  const names = new Set<string>();
  for (const part of nodes) visit(part, (node) => { if (isReference(node)) names.add(node.text); });
  return names;
}

/** The variables of a file without JSX that hold a component, as in `export const Menu = dynamic(...)`. */
function componentVariables(sourceFile: SourceFile, definitions: readonly TypeScriptRawDefinition[]): FileComponent[] {
  const holders = declaringNodes(sourceFile).filter(wrapsComponent);
  return definitions.filter(({ semanticKind }) => semanticKind === "variable").flatMap(({ key, endOffset }) => {
    const holder = holders.find((node) => isInside(endOffset - 1, node));
    return holder ? [{ key, tags: [], ownsCall: (call: Node) => isInside(call.pos, holder) }] : [];
  });
}

/** Splits the tags of a file between its components. The definitions are those at the outside of the file. */
export function fileComponents(sourceFile: SourceFile, definitions: readonly TypeScriptRawDefinition[], defaultKeysOf: () => readonly string[]): FileComponent[] {
  const allTags = renderingTags(sourceFile);
  if (allTags.length === 0) return componentVariables(sourceFile, definitions);
  const defaultKeys = defaultKeysOf();
  const parts = declaringNodes(sourceFile).map((node) => filePart(node, allTags, definitions, defaultKeys));
  const components = componentParts(parts);
  // A helper outside of the components can only work for the single one.
  const helpers = components.length === 1 ? parts.filter(({ component }) => component === undefined) : [];
  return components.map((part) => {
    const own = [part, ...helpers];
    let names: ReadonlySet<string | null> | undefined;
    return {
      key: part.component!.key,
      tags: own.flatMap(({ tags }) => tags),
      ownsCall: (call: Node) => {
        // Only files with `next/dynamic` ask for it.
        names ??= referencesIn(own.map(({ node }) => node));
        return isInside(call.pos, part.node) || names.has(variableAround(call));
      },
    };
  }).filter(({ tags }) => tags.length > 0);
}
