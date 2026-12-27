import {
  isComputedPropertyName,
  isAsExpression,
  isIdentifier,
  isImportDeclaration,
  isNamedImports,
  isNoSubstitutionTemplateLiteral,
  isParenthesizedExpression,
  isPropertyAssignment,
  isSatisfiesExpression,
  isShorthandPropertyAssignment,
  isStringLiteral,
  type Expression,
  type Node,
  type ObjectLiteralExpression,
  type PropertyAssignment,
  type ShorthandPropertyAssignment,
  type SourceFile,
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

/** Leaves out `as` and `satisfies` too. */
export function withoutTypes(expression: Expression): Expression {
  const value = unwrap(expression);
  return isAsExpression(value) || isSatisfiesExpression(value) ? withoutTypes(value.expression) : value;
}

export function literal(expression: Expression | null | undefined): string | null {
  if (!expression) return null;
  const value = unwrap(expression);
  return isStringLiteral(value) || isNoSubstitutionTemplateLiteral(value) ? value.text : null;
}

/** Reads `"/posts" as const` too. */
export function typedLiteral(expression: Expression | null | undefined): string | null {
  return expression ? literal(withoutTypes(expression)) : null;
}

export function propertyName(node: Node): string | null {
  if (isComputedPropertyName(node)) return literal(node.expression);
  return isIdentifier(node) ? node.text : literal(node as Expression);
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

/** Imported names by local name, for the named imports of a file from some modules. */
export function namedImports(sourceFile: SourceFile, modules: ReadonlySet<string>): Map<string, string> {
  return new Map(sourceFile.statements
    .filter(isImportDeclaration)
    .filter(({ moduleSpecifier }) => isStringLiteral(moduleSpecifier) && modules.has(moduleSpecifier.text))
    .map(({ importClause }) => importClause?.namedBindings)
    .flatMap((bindings) => (bindings && isNamedImports(bindings) ? [...bindings.elements] : []))
    .map(({ name, propertyName: imported }) => [name.text, (imported ?? name).text] as const));
}
