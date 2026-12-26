import {
  isIdentifier,
  isNoSubstitutionTemplateLiteral,
  isParenthesizedExpression,
  isPropertyAssignment,
  isShorthandPropertyAssignment,
  isStringLiteral,
  type Expression,
  type Node,
  type ObjectLiteralExpression,
  type PropertyAssignment,
  type ShorthandPropertyAssignment,
} from "typescript/unstable/ast";

export function visit(node: Node, action: (node: Node) => void): void {
  action(node);
  node.forEachChild((child) => visit(child, action));
}

export function unwrap(expression: Expression): Expression {
  let current = expression;
  while (isParenthesizedExpression(current)) current = current.expression;
  return current;
}

export function literal(expression: Expression | null | undefined): string | null {
  if (!expression) return null;
  const value = unwrap(expression);
  return isStringLiteral(value) || isNoSubstitutionTemplateLiteral(value) ? value.text : null;
}

export function propertyName(node: Node): string | null {
  if (isIdentifier(node) || isStringLiteral(node) || isNoSubstitutionTemplateLiteral(node)) return node.text;
  return null;
}

type NamedProperty = PropertyAssignment | ShorthandPropertyAssignment;

export function property(object: ObjectLiteralExpression | null, name: string): NamedProperty | null {
  const isNamed = (item: Node): item is NamedProperty => isPropertyAssignment(item) || isShorthandPropertyAssignment(item);
  return object?.properties.filter(isNamed).find((item) => propertyName(item.name) === name) ?? null;
}

export function propertyExpression(object: ObjectLiteralExpression | null, name: string): Expression | null {
  const item = property(object, name);
  if (!item) return null;
  if (isPropertyAssignment(item)) return item.initializer;
  return isIdentifier(item.name) ? item.name : null;
}
