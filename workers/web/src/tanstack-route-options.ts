import {
  SyntaxKind,
  isIdentifier,
  isObjectLiteralExpression,
  isPropertyAccessExpression,
  type Expression,
  type Identifier,
  type Node,
  type ObjectLiteralExpression,
} from "typescript/unstable/ast";
import { visit } from "./tanstack-ast";
import { isJsxOpening } from "./tanstack-navigation";
import { member } from "./tanstack-start-syntax";

/** The options of a route that name a component. Only a root route has `shellComponent`. */
export const COMPONENT_OPTIONS = ["component", "errorComponent", "pendingComponent", "notFoundComponent", "shellComponent"] as const;

/** The options of a route that name a function, with the edge from the route to it. */
export const HOOK_OPTIONS = [["loader", "loads"], ["context", "loads"], ["beforeLoad", "before_load"]] as const;

/** `errorComponent: false` turns the default component off. */
const isTurnedOff = (value: Node): boolean => (
  value.kind === SyntaxKind.FalseKeyword || value.kind === SyntaxKind.NullKeyword || (isIdentifier(value) && value.text === "undefined")
);

/** An object that does not state its `handler` stands for itself, because a spread can hold the handler. */
const handlerOf = (loader: Node | null): Node | null => (
  loader && isObjectLiteralExpression(loader) ? member(loader, "handler") ?? loader : loader
);

/** The value of an option, or its method. Null for a route that does not use the option. */
export function routeOption(options: ObjectLiteralExpression, name: string): Node | null {
  const stated = member(options, name);
  const value = name === "loader" ? handlerOf(stated) : stated;
  return value && !isTurnedOff(value) ? value : null;
}

/** An element like `<Hero />`. `root` is null when a tag does not start with a name. */
export interface ComponentTag {
  node: Node;
  root: Identifier | null;
}

function rootOf(tag: Expression): Identifier | null {
  if (isPropertyAccessExpression(tag)) return rootOf(tag.expression);
  return isIdentifier(tag) ? tag : null;
}

const isHtmlTag = (tag: Expression): boolean => isIdentifier(tag) && /^[a-z]/u.test(tag.text);

/** The first element of each component in the code of a function. HTML elements are left out. */
export function componentTags(code: Node): ComponentTag[] {
  const tags = new Map<string, ComponentTag>();
  visit(code, (node) => {
    if (!isJsxOpening(node) || isHtmlTag(node.tagName)) return;
    const name = node.tagName.getText();
    if (!tags.has(name)) tags.set(name, { node: node.tagName, root: rootOf(node.tagName) });
  });
  return [...tags.values()];
}
