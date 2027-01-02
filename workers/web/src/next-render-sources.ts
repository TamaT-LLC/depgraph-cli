import {
  isCallExpression,
  isIdentifier,
  isJsxOpeningElement,
  isJsxSelfClosingElement,
  isPropertyAccessExpression,
  isVariableDeclaration,
  isVariableStatement,
  type JsxTagNameExpression,
  type Node,
  type SourceFile,
} from "typescript/unstable/ast";
import { visit } from "./tanstack-ast";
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
const COMPONENT_KINDS: ReadonlySet<string> = new Set(["anonymous_function", "function", "function_variable", "class"]);

/** The parts of a file that each declare something: its statements, and the single variables of `const a = 1, b = 2`. */
const declaringNodes = (sourceFile: SourceFile): Node[] => sourceFile.statements.flatMap((statement): Node[] => (
  isVariableStatement(statement) ? [...statement.declarationList.declarations] : [statement]
));

/** Whether a part declares a component that has no definition, such as `const Brand = memo(...)`. */
const isOtherComponent = (part: Node): boolean => (
  isVariableDeclaration(part) && isComponentName(String(variableAround(part))) && isCallExpression(part.initializer ?? part)
);

function namesIn(part: Node | undefined): ReadonlySet<string | null> {
  const names = new Set<string>();
  if (part) visit(part, (node) => { if (isIdentifier(node)) names.add(node.text); });
  return names;
}

/** Splits the tags of a file between its components. The definitions are those at the outside of the file. */
export function fileComponents(sourceFile: SourceFile, definitions: readonly RawDefinition[], defaultKeys: readonly string[]): FileComponent[] {
  const parts = declaringNodes(sourceFile);
  const partAt = (offset: number): Node | undefined => parts.find((part) => part.pos <= offset && offset < part.end);
  const tags = Map.groupBy(componentTags(sourceFile), (tag) => partAt(tag.pos));
  if (tags.size === 0) return [];
  const components = definitions.filter(({ key, displayName, semanticKind }) => (
    COMPONENT_KINDS.has(semanticKind) && (isComponentName(displayName) || defaultKeys.includes(key))
  ));
  // A helper function outside of the components can only work for the single one.
  const helpers = components.length === 1 ? parts.filter((part) => !isOtherComponent(part)) : [];
  return components.map(({ key, endOffset }) => {
    const own = partAt(endOffset - 1);
    const ownParts = new Set([own, ...helpers]);
    const names = namesIn(own);
    return {
      key,
      tags: [...ownParts].flatMap((part) => tags.get(part) ?? []),
      ownsCall: (call: Node) => ownParts.has(partAt(call.pos)) || names.has(variableAround(call)),
    };
  }).filter((component) => component.tags.length > 0);
}
