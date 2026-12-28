import {
  SyntaxKind,
  isIdentifier,
  isMethodDeclaration,
  isObjectLiteralExpression,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isShorthandPropertyAssignment,
  isSpreadAssignment,
  type Expression,
  type Identifier,
  type Node,
  type ObjectLiteralExpression,
} from "typescript/unstable/ast";
import { effectiveItem, propertyName, replacementsOf, visit, withoutTypes } from "./tanstack-ast";
import { isIntrinsic, isJsxOpening } from "./tanstack-navigation";
import { bindingScope } from "./tanstack-scope";

/** The options of a route that name a component. Only a root route has `shellComponent`. */
export const COMPONENT_OPTIONS = ["component", "errorComponent", "pendingComponent", "notFoundComponent", "shellComponent"] as const;

/** The options of a route that name a function, with the edge from the route to it. */
export const HOOK_OPTIONS = [["loader", "loads"], ["context", "loads"], ["beforeLoad", "before_load"]] as const;

/** `errorComponent: false` turns the default component off. */
const isTurnedOff = (value: Node): boolean => (
  value.kind === SyntaxKind.FalseKeyword || value.kind === SyntaxKind.NullKeyword || (isIdentifier(value) && value.text === "undefined")
);

/** The value that an item gives to its name. A method is its own value, and a getter does not state one. */
function statedValue(item: Node): Node | null {
  if (isPropertyAssignment(item)) return withoutTypes(item.initializer);
  if (isShorthandPropertyAssignment(item)) return item.name;
  return isMethodDeclaration(item) ? item : null;
}

/** The item that can replace the value of a name, as a node that is no value: the spread, or the key of `[key]() {}`. */
function replacementOf(object: ObjectLiteralExpression, name: string): Node | null {
  const item = replacementsOf(object, name).at(-1);
  return item && !isSpreadAssignment(item) ? item.name : item ?? null;
}

/** The value that a name of an object has in the end. A later item that can replace a stated value stands in its place, and leads to no definition. */
function member(object: ObjectLiteralExpression, name: string): Node | null {
  const effective = effectiveItem(object, name);
  if (effective) return statedValue(effective);
  const isStated = object.properties.some((item) => !isSpreadAssignment(item) && propertyName(item.name) === name);
  return isStated ? replacementOf(object, name) : null;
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

/** The first tag of each component in the code of a function. A parameter can have the name of another component. HTML elements are left out. */
export function componentTags(code: Node): Expression[] {
  const tags: Expression[] = [];
  visit(code, (node) => {
    if (isJsxOpening(node) && !isIntrinsic(node)) tags.push(node.tagName);
  });
  const byScope = Map.groupBy(tags, (tag) => bindingScope(tag, memberRootName(tag)?.text ?? ""));
  return [...byScope.values()].flatMap((inScope) => [...Map.groupBy(inScope, (tag) => tag.getText()).values()].map(([first]) => first!));
}
