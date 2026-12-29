import {
  isAsExpression,
  isAssignmentOperator,
  isBinaryExpression,
  isComputedPropertyName,
  isConditionalExpression,
  isElementAccessExpression,
  isIdentifier,
  isImportDeclaration,
  isNamedImports,
  isNonNullExpression,
  isNoSubstitutionTemplateLiteral,
  isObjectLiteralExpression,
  isParenthesizedExpression,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isSatisfiesExpression,
  isShorthandPropertyAssignment,
  isSpreadAssignment,
  isStringLiteral,
  isTypeAssertion,
  SyntaxKind,
  type AsExpression,
  type BinaryExpression,
  type Expression,
  type Node,
  type NonNullExpression,
  type ObjectLiteralElementLike,
  type ObjectLiteralExpression,
  type PropertyAssignment,
  type SatisfiesExpression,
  type ShorthandPropertyAssignment,
  type SourceFile,
  type SpreadAssignment,
  type TypeAssertion,
} from "typescript/unstable/ast";

export function visit(node: Node, action: (node: Node) => void): void {
  action(node);
  node.forEachChild((child) => visit(child, action));
}

/** `a = b`, and also `a ??= b` and `a += b`. */
export const isAssignment = (node: Node): node is BinaryExpression => isBinaryExpression(node) && isAssignmentOperator(node.operatorToken.kind);

export function unwrap(expression: Expression): Expression {
  let current = expression;
  while (isParenthesizedExpression(current)) current = current.expression;
  return current;
}

/** `value as Type`, `<Type>value`, `value satisfies Type` and `value!`. Running the code leaves only the value. */
const isTyped = (node: Node): node is AsExpression | TypeAssertion | SatisfiesExpression | NonNullExpression => (
  isAsExpression(node) || isTypeAssertion(node) || isSatisfiesExpression(node) || isNonNullExpression(node)
);

export function withoutTypes(expression: Expression): Expression {
  const value = unwrap(expression);
  return isTyped(value) ? withoutTypes(value.expression) : value;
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

/** The property that `routes.push` or `routes["push"]` names. */
export function accessedProperty(node: Node): string | null {
  if (isPropertyAccessExpression(node)) return node.name.text;
  return isElementAccessExpression(node) ? literal(node.argumentExpression) : null;
}

export function propertyName(node: Node): string | null {
  if (isComputedPropertyName(node)) return literal(withoutTypes(node.expression));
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

function setsName(item: ObjectLiteralElementLike, name: string): item is NamedItem {
  return !isSpreadAssignment(item) && propertyName(item.name) === name;
}

/** Whether a spread of the value adds nothing. */
export const addsNothing = (value: Expression): boolean => (
  value.kind === SyntaxKind.NullKeyword || value.kind === SyntaxKind.FalseKeyword || (isIdentifier(value) && value.text === "undefined")
);

const isAnd = (value: Expression): value is BinaryExpression => isBinaryExpression(value) && value.operatorToken.kind === SyntaxKind.AmpersandAmpersandToken;

/** The values that `a ? b : c` or `a && b` can have, without the `a` that a spread leaves out. Null for other expressions. */
export function branches(value: Expression): Expression[] | null {
  if (isConditionalExpression(value)) return [value.whenTrue, value.whenFalse];
  if (isAnd(value)) return [value.right];
  return addsNothing(value) ? [] : null;
}

/** The objects that a spread adds: both sides of `...(dev ? { ssr: false } : {})`. Null where one of them is not written in place. */
function spreadObjects(expression: Expression): ObjectLiteralExpression[] | null {
  const value = withoutTypes(expression);
  if (isObjectLiteralExpression(value)) return [value];
  const objects = branches(value)?.map(spreadObjects) ?? [null];
  return objects.every((found) => found !== null) ? objects.flat() : null;
}

/** Whether an item can set a name, though the code does not state that it does. */
function canSetName(item: ObjectLiteralElementLike, name: string): boolean {
  if (!isSpreadAssignment(item)) return isUnclearItem(item);
  const objects = spreadObjects(item.expression);
  return objects === null || objects.some(({ properties }) => properties.some((inner) => canAffectName(inner, name)));
}

const canAffectName = (item: ObjectLiteralElementLike, name: string): boolean => setsName(item, name) || canSetName(item, name);

/** The items that can replace one of the names of an object, or add it where there is none. */
export function replacementsOf({ properties }: ObjectLiteralExpression, ...names: string[]): ObjectLiteralElementLike[] {
  return properties.filter((item, index) => names.some((name) => (
    canSetName(item, name) && !properties.slice(index + 1).some((later) => setsName(later, name))
  )));
}

/** The item that sets a name of an object: undefined without one, null where a later item can replace it. */
export function effectiveItem({ properties }: ObjectLiteralExpression, name: string): NamedItem | null | undefined {
  const last = properties.findLast((item) => canAffectName(item, name));
  return last && (setsName(last, name) ? last : null);
}

/** The value that a name of an object has in the end, or null where the code does not state it as an expression. */
export function effectiveExpression(object: ObjectLiteralExpression | null, name: string): Expression | null {
  const item = object && effectiveItem(object, name);
  return item && isNamedProperty(item) ? propertyValue(item) : null;
}

/** Imported names by local name, for the named imports of a file from some modules, or from all. */
export function namedImports(sourceFile: SourceFile, modules?: ReadonlySet<string>): Map<string, string> {
  return new Map(sourceFile.statements
    .filter(isImportDeclaration)
    .filter(({ moduleSpecifier }) => !modules || (isStringLiteral(moduleSpecifier) && modules.has(moduleSpecifier.text)))
    .map(({ importClause }) => importClause?.namedBindings)
    .flatMap((bindings) => (bindings && isNamedImports(bindings) ? [...bindings.elements] : []))
    .map(({ name, propertyName: imported }) => [name.text, (imported ?? name).text] as const));
}
