import {
  SyntaxKind,
  isIdentifier,
  isMethodDeclaration,
  isObjectLiteralExpression,
  isPropertyAccessExpression,
  type Expression,
  type Identifier,
  type Node,
  type ObjectLiteralExpression,
} from "typescript/unstable/ast";
import { propertyExpression, propertyName, visit, withoutTypes } from "./tanstack-ast";
import { isIntrinsic, isJsxOpening } from "./tanstack-navigation";

/** The options of a route that name a component. Only a root route has `shellComponent`. */
export const COMPONENT_OPTIONS = ["component", "errorComponent", "pendingComponent", "notFoundComponent", "shellComponent"] as const;

/** The options of a route that name a function, with the edge from the route to it. */
export const HOOK_OPTIONS = [["loader", "loads"], ["context", "loads"], ["beforeLoad", "before_load"]] as const;

/** `errorComponent: false` turns the default component off. */
const isTurnedOff = (value: Node): boolean => (
  value.kind === SyntaxKind.FalseKeyword || value.kind === SyntaxKind.NullKeyword || (isIdentifier(value) && value.text === "undefined")
);

/** The value of `{ name: value }`, or the method of `{ name() {} }`. A spread after it can hold another one, but no diagnostic says so. */
function member(object: ObjectLiteralExpression, name: string): Node | null {
  const value = propertyExpression(object, name);
  if (value) return withoutTypes(value);
  return object.properties.find((item) => isMethodDeclaration(item) && propertyName(item.name) === name) ?? null;
}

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

/** The name in front of `Posts.Page`, or the name itself. */
export function memberRootName(tag: Node): Identifier | null {
  if (isPropertyAccessExpression(tag)) return memberRootName(tag.expression);
  return isIdentifier(tag) ? tag : null;
}

/** The first tag of each component in the code of a function. HTML elements are left out. */
export function componentTags(code: Node): Expression[] {
  const tags = new Map<string, Expression>();
  visit(code, (node) => {
    if (!isJsxOpening(node) || isIntrinsic(node)) return;
    const name = node.tagName.getText();
    if (!tags.has(name)) tags.set(name, node.tagName);
  });
  return [...tags.values()];
}
