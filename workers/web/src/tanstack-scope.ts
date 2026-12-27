import {
  isBlock,
  isCaseBlock,
  isCatchClause,
  isForInStatement,
  isForOfStatement,
  isForStatement,
  isFunctionExpression,
  isFunctionLikeDeclaration,
  isVariableDeclarationList,
  NodeFlags,
  type ForInStatement,
  type ForOfStatement,
  type ForStatement,
  type FunctionLikeDeclaration,
  type Node,
  type Statement,
  type VariableDeclaration,
} from "typescript/unstable/ast";
import { boundNames, declaredNames } from "./tanstack-module-names";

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

/** The names of the `var` declarations of a function. They leave the blocks inside it, but not the functions inside it. */
function varNames(node: Node): string[] {
  const names = isVariableDeclarationList(node) && (node.flags & NodeFlags.BlockScoped) === 0 ? node.declarations.flatMap(({ name }) => boundNames(name)) : [];
  node.forEachChild((child) => { if (!isFunctionLikeDeclaration(child)) names.push(...varNames(child)); });
  return names;
}

function functionNames(scope: FunctionLikeDeclaration): string[] {
  // Only the code inside a function expression can use the name of the function.
  const ownName = isFunctionExpression(scope) && scope.name ? [scope.name.text] : [];
  return [...ownName, ...scope.parameters.flatMap(({ name }) => boundNames(name)), ...varNames(scope)];
}

const NO_NAMES: ReadonlySet<string> = new Set();
const namesByScope = new WeakMap<Node, ReadonlySet<string>>();

function localNames(scope: Node): ReadonlySet<string> {
  const known = namesByScope.get(scope);
  if (known) return known;
  const heads = isFunctionLikeDeclaration(scope) ? functionNames(scope) : headDeclarations(scope).flatMap(({ name }) => boundNames(name));
  const declared = [...heads, ...scopeStatements(scope).flatMap(declaredNames)];
  // Most nodes around a call declare nothing.
  const names = declared.length === 0 ? NO_NAMES : new Set(declared);
  namesByScope.set(scope, names);
  return names;
}

/** The function or the block around a node that binds the name. */
function bindingScope(node: Node, name: string): Node | undefined {
  let scope: Node | undefined = node.parent;
  while (scope && !localNames(scope).has(name)) scope = scope.parent;
  return scope;
}

/** Whether a function around a node binds the name. */
export function isLocalName(node: Node, name: string): boolean {
  return bindingScope(node, name) !== undefined;
}
