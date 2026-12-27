import {
  isArrowFunction,
  isBlock,
  isCaseBlock,
  isCatchClause,
  isForInStatement,
  isForOfStatement,
  isForStatement,
  isFunctionDeclaration,
  isFunctionExpression,
  isMethodDeclaration,
  isVariableDeclarationList,
  type ArrowFunction,
  type Expression,
  type ForInStatement,
  type ForOfStatement,
  type ForStatement,
  type FunctionDeclaration,
  type FunctionExpression,
  type MethodDeclaration,
  type Node,
  type Statement,
  type VariableDeclaration,
} from "typescript/unstable/ast";
import { boundNames, declaredNames, declaredValue } from "./tanstack-module-names";

type FunctionNode = ArrowFunction | FunctionExpression | FunctionDeclaration | MethodDeclaration;

export const isFunctionNode = (node: Node): node is FunctionNode => (
  isArrowFunction(node) || isFunctionExpression(node) || isFunctionDeclaration(node) || isMethodDeclaration(node)
);

/** The statements that share the scope of a block or of a `switch`. */
function scopeStatements(scope: Node): readonly Statement[] {
  if (isCaseBlock(scope)) return scope.clauses.flatMap(({ statements }) => [...statements]);
  return isBlock(scope) ? scope.statements : [];
}

const isLoop = (node: Node): node is ForStatement | ForOfStatement | ForInStatement => (
  isForStatement(node) || isForOfStatement(node) || isForInStatement(node)
);

function loopDeclarations({ initializer }: ForStatement | ForOfStatement | ForInStatement): readonly VariableDeclaration[] {
  return initializer && isVariableDeclarationList(initializer) ? initializer.declarations : [];
}

/** The variables of `for (const post of posts)` and of `catch (error)`. */
function headDeclarations(scope: Node): readonly VariableDeclaration[] {
  if (isLoop(scope)) return loopDeclarations(scope);
  return isCatchClause(scope) && scope.variableDeclaration ? [scope.variableDeclaration] : [];
}

const NO_NAMES: ReadonlySet<string> = new Set();
const namesByScope = new WeakMap<Node, ReadonlySet<string>>();

function localNames(scope: Node): ReadonlySet<string> {
  const known = namesByScope.get(scope);
  if (known) return known;
  const heads = isFunctionNode(scope) ? scope.parameters : headDeclarations(scope);
  const declared = [...heads.flatMap(({ name }) => boundNames(name)), ...scopeStatements(scope).flatMap(declaredNames)];
  // Most nodes around a call declare nothing.
  const names = declared.length === 0 ? NO_NAMES : new Set(declared);
  namesByScope.set(scope, names);
  return names;
}

/** The function or the block around a node that binds the name. */
export function bindingScope(node: Node, name: string): Node | undefined {
  let scope: Node | undefined = node.parent;
  while (scope && !localNames(scope).has(name)) scope = scope.parent;
  return scope;
}

/** The value of a name that a function around the node binds: null when the function does not state it, and undefined for another name. */
export function localValue(node: Node, name: string): Expression | null | undefined {
  const scope = bindingScope(node, name);
  if (!scope) return undefined;
  return declaredValue({ statements: scopeStatements(scope) }, name) ?? null;
}

/** Whether a function around a node binds the name. */
export function isLocalName(node: Node, name: string): boolean {
  return bindingScope(node, name) !== undefined;
}
