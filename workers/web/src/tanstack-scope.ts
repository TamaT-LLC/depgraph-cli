import {
  isBlock,
  isCaseBlock,
  isCatchClause,
  isClassStaticBlockDeclaration,
  isForInStatement,
  isForOfStatement,
  isForStatement,
  isFunctionExpression,
  isFunctionLikeDeclaration,
  isVariableDeclarationList,
  NodeFlags,
  type Expression,
  type ForInStatement,
  type ForOfStatement,
  type ForStatement,
  type Node,
  type Statement,
  type VariableDeclaration,
} from "typescript/unstable/ast";
import { boundNames, declaredNames, declaredValue } from "./tanstack-module-names";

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

/** Whether a node keeps the `var` declarations inside it. */
const isVarScope = (node: Node): boolean => isFunctionLikeDeclaration(node) || isClassStaticBlockDeclaration(node);

const isVarBody = (node: Node): boolean => isBlock(node) && isVarScope(node.parent);

/** The names of the `var` declarations inside a node. They leave the blocks around them, but not the function. */
export function varNames(node: Node): string[] {
  const names = isVariableDeclarationList(node) && (node.flags & NodeFlags.BlockScoped) === 0 ? node.declarations.flatMap(({ name }) => boundNames(name)) : [];
  node.forEachChild((child) => { if (!isVarScope(child)) names.push(...varNames(child)); });
  return names;
}

/** The names for the whole function. Those of its body are not there for the parameters. */
function functionNames(scope: Node): string[] {
  if (isVarBody(scope)) return varNames(scope);
  // Only the code inside a function expression can use the name of the function.
  return isFunctionExpression(scope) && scope.name ? [scope.name.text] : [];
}

const NO_NAMES: ReadonlySet<string> = new Set();
const namesByScope = new WeakMap<Node, ReadonlySet<string>>();

function localNames(scope: Node): ReadonlySet<string> {
  const known = namesByScope.get(scope);
  if (known) return known;
  const heads = isFunctionLikeDeclaration(scope) ? scope.parameters : headDeclarations(scope);
  const declared = [...functionNames(scope), ...heads.flatMap(({ name }) => boundNames(name)), ...scopeStatements(scope).flatMap(declaredNames)];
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
