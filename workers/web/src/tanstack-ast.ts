import {
  isAsExpression,
  isComputedPropertyName,
  isIdentifier,
  isImportDeclaration,
  isNamedImports,
  isNoSubstitutionTemplateLiteral,
  isParenthesizedExpression,
  isPropertyAssignment,
  isSatisfiesExpression,
  isShorthandPropertyAssignment,
  isSpreadAssignment,
  isStringLiteral,
  type Expression,
  type Node,
  type ObjectLiteralElementLike,
  type ObjectLiteralExpression,
  type PropertyAssignment,
  type ShorthandPropertyAssignment,
  type SourceFile,
  type SpreadAssignment,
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

export function propertyName(node: Node): string | null {
  if (isComputedPropertyName(node)) return literal(node.expression);
  return isIdentifier(node) ? node.text : literal(node as Expression);
}

type NamedProperty = PropertyAssignment | ShorthandPropertyAssignment;

const isNamedProperty = (item: Node): item is NamedProperty => isPropertyAssignment(item) || isShorthandPropertyAssignment(item);

function propertyValue(item: NamedProperty): Expression | null {
  if (isPropertyAssignment(item)) return item.initializer;
  return isIdentifier(item.name) ? item.name : null;
}

export function property(object: ObjectLiteralExpression | null, name: string): NamedProperty | null {
  return object?.properties.filter(isNamedProperty).find((item) => propertyName(item.name) === name) ?? null;
}

export function propertyExpression(object: ObjectLiteralExpression | null, name: string): Expression | null {
  const item = property(object, name);
  return item && propertyValue(item);
}

/** Whether only running the code tells the names that an item of an object sets. */
export function isUnclearItem(item: ObjectLiteralElementLike): boolean {
  return isSpreadAssignment(item) || (isComputedPropertyName(item.name) && propertyName(item.name) === null);
}

type NamedItem = Exclude<ObjectLiteralElementLike, SpreadAssignment>;

export function setsName(item: ObjectLiteralElementLike, name: string): item is NamedItem {
  return !isSpreadAssignment(item) && propertyName(item.name) === name;
}

/** The item that sets a name of an object: undefined without one, null where a later item can replace it. */
export function effectiveItem({ properties }: ObjectLiteralExpression, name: string): NamedItem | null | undefined {
  const last = properties.findLast((item) => isUnclearItem(item) || setsName(item, name));
  return last && (setsName(last, name) ? last : null);
}

/** The value that a name of an object has in the end, or null where the code does not state it as an expression. */
export function effectiveExpression(object: ObjectLiteralExpression | null, name: string): Expression | null {
  const item = object && effectiveItem(object, name);
  return item && isNamedProperty(item) ? propertyValue(item) : null;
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
