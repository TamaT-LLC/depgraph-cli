import {
  isElementAccessExpression,
  isForInStatement,
  isForOfStatement,
  isIdentifier,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isShorthandPropertyAssignment,
  SyntaxKind,
  type ElementAccessExpression,
  type Identifier,
  type Node,
  type PropertyAccessExpression,
} from "typescript/unstable/ast";
import { accessedProperty, isAssignment, visit, withoutTypes } from "./tanstack-ast";
import { bindingScope, varNames } from "./tanstack-scope";

/** What can stand between a name and the `=` that sets it: `[make] = makers`, `({ ...make } = other)`, `(make as unknown) = other`. */
const TARGET_WRAPPERS: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.ArrayLiteralExpression,
  SyntaxKind.AsExpression,
  SyntaxKind.NonNullExpression,
  SyntaxKind.ObjectLiteralExpression,
  SyntaxKind.ParenthesizedExpression,
  SyntaxKind.SatisfiesExpression,
  SyntaxKind.SpreadAssignment,
  SyntaxKind.SpreadElement,
  SyntaxKind.TypeAssertionExpression,
]);

/** The part of an assignment, of a loop or of an item in a pattern that gets a value. */
function assignedPart(node: Node): Node | undefined {
  if (isAssignment(node)) return node.left;
  if (isForOfStatement(node) || isForInStatement(node)) return node.initializer;
  return undefined;
}

function itemTarget(node: Node): Node | undefined {
  if (isPropertyAssignment(node)) return node.initializer;
  return isShorthandPropertyAssignment(node) ? node.name : undefined;
}

/** Whether running the code sets this expression. */
function isAssigned(node: Node): boolean {
  const { parent } = node;
  if (assignedPart(parent) === node) return true;
  return (TARGET_WRAPPERS.has(parent.kind) || itemTarget(parent) === node) && isAssigned(parent);
}

export const isMember = (node: Node): node is PropertyAccessExpression | ElementAccessExpression => (
  isPropertyAccessExpression(node) || isElementAccessExpression(node)
);

/** The variable that changes when this expression is set. `tools.count = 1` leaves the `createHandlers` of `tools` as it is. */
function changedVariable(node: Node): Node | null {
  if (!isMember(node)) return node;
  // `tools[key] = make` can set each property.
  const property = accessedProperty(node) ?? "createHandlers";
  return property === "createHandlers" ? withoutTypes(node.expression) : null;
}

/** A place in the code that sets a property of a variable, such as `options.to = "/posts"`. */
export interface PropertyWrite {
  variable: Identifier;
  /** Null for `options[key]`, which can be each property. */
  property: string | null;
}

export function propertyWrites(container: Node): PropertyWrite[] {
  const writes: PropertyWrite[] = [];
  visit(container, (node) => {
    if (!isMember(node) || !isAssigned(node)) return;
    const variable = withoutTypes(node.expression);
    if (isIdentifier(variable)) writes.push({ variable, property: accessedProperty(node) });
  });
  return writes;
}

/** Whether a node is a use of this variable. A name of the file itself has no scope. */
export const isVariable = (node: Node | null, name: string, scope: Node | undefined): boolean => (
  node !== null && isIdentifier(node) && node.text === name && bindingScope(node, name) === scope
);

function isChanged(name: string, scope: Node): boolean {
  let changed = false;
  visit(scope, (node) => { changed ||= isVariable(changedVariable(node), name, scope) && isAssigned(node); });
  return changed;
}

/** Whether a second `var` in the function can give the variable another value. */
const isRepeated = (name: string, scope: Node): boolean => varNames(scope).filter((declared) => declared === name).length > 1;

/** Whether a name stands for the variable of this function or body, and no code in it gives the variable another value. */
export function keepsValue(name: Node, scope: Node): boolean {
  return isIdentifier(name) && isVariable(name, name.text, scope) && !isRepeated(name.text, scope) && !isChanged(name.text, scope);
}
