import {
  isArrayLiteralExpression,
  isArrowFunction,
  isBlock,
  isCallExpression,
  isCaseBlock,
  isCatchClause,
  isForInStatement,
  isForOfStatement,
  isForStatement,
  isFunctionDeclaration,
  isFunctionExpression,
  isIdentifier,
  isMethodDeclaration,
  isObjectLiteralExpression,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isReturnStatement,
  isShorthandPropertyAssignment,
  isSpreadAssignment,
  isVariableDeclarationList,
  isVariableStatement,
  NodeFlags,
  type ArrowFunction,
  type Block,
  type CallExpression,
  type Expression,
  type ForInStatement,
  type ForOfStatement,
  type ForStatement,
  type FunctionDeclaration,
  type FunctionExpression,
  type MethodDeclaration,
  type Node,
  type ObjectLiteralElementLike,
  type ObjectLiteralExpression,
  type ReturnStatement,
  type SourceFile,
  type SpreadAssignment,
  type Statement,
  type VariableDeclaration,
} from "typescript/unstable/ast";
import { propertyExpression, propertyName, withoutTypes } from "./tanstack-ast";
import { callChain, type CallChain } from "./tanstack-call-chain";
import { boundNames, declaredNames, declaredValue, type FileName } from "./tanstack-module-names";

/** A variable whose value is a chain of calls, or a function that returns one. */
export interface ChainDeclaration extends FileName, CallChain {
  declaration: VariableDeclaration | FunctionDeclaration;
  isConstant: boolean;
  /** `const allow = (role) => createMiddleware()` makes a chain for each call. */
  isFunction: boolean;
}

/** One HTTP method in the `server.handlers` of a route. */
export interface RouteHandler {
  method: string;
  /** Null where no function is stated. */
  handler: Node | null;
  middleware: Expression | null;
  node: Node;
  /** The spreads beside the handler. They can add middleware. */
  spreads: Node[];
}

type FunctionNode = ArrowFunction | FunctionExpression | FunctionDeclaration | MethodDeclaration;

export const isFunctionNode = (node: Node): node is FunctionNode => (
  isArrowFunction(node) || isFunctionExpression(node) || isFunctionDeclaration(node) || isMethodDeclaration(node)
);

/** The `return` statements of a function body, without those of the functions inside it. */
function returnsIn(node: Node): ReturnStatement[] {
  const returns: ReturnStatement[] = isReturnStatement(node) ? [node] : [];
  node.forEachChild((child) => { if (!isFunctionNode(child)) returns.push(...returnsIn(child)); });
  return returns;
}

/** The value of the only `return`. With another one, or below an `if`, the value depends on running the code. */
function blockValue(block: Block): Expression | null {
  const returns = returnsIn(block);
  const value = returns.length === 1 && block.statements.includes(returns[0]!) ? returns[0]!.expression : undefined;
  return value ? withoutTypes(value) : null;
}

/** The value that a function returns in its body or in its only `return`. */
function returnedValue(node: Node): Expression | null {
  const body = isFunctionNode(node) ? node.body : undefined;
  if (!body) return null;
  return isBlock(body) ? blockValue(body) : withoutTypes(body);
}

export function asObject(value: Node | null | undefined): ObjectLiteralExpression | null {
  const object = value && withoutTypes(value as Expression);
  return object && isObjectLiteralExpression(object) ? object : null;
}

/** An object that is written in place, or that a function written in place returns. */
export function returnedObject(value: Node | undefined): ObjectLiteralExpression | null {
  return asObject((value && returnedValue(value)) ?? value);
}

/** A chain from a top-level name. The argument of a function can hide one. */
function topLevelChain(call: CallExpression): CallChain | null {
  const chain = callChain(call);
  return chain && !isLocalName(call, chain.root) ? chain : null;
}

function chainOf(value: Node): Pick<ChainDeclaration, "root" | "steps" | "isFunction"> | null {
  const returned = returnedValue(value);
  const call = returned ?? value;
  const chain = isCallExpression(call) ? topLevelChain(call) : null;
  return chain && { ...chain, isFunction: returned !== null };
}

function variableChains(relativePath: string, statement: Statement): ChainDeclaration[] {
  if (!isVariableStatement(statement)) return [];
  const { declarationList } = statement;
  const isConstant = (declarationList.flags & NodeFlags.Const) !== 0;
  return declarationList.declarations.flatMap((declaration) => {
    const { name, initializer } = declaration;
    const chain = initializer && chainOf(withoutTypes(initializer));
    return chain && isIdentifier(name) ? [{ ...chain, relativePath, name: name.text, declaration, isConstant }] : [];
  });
}

function functionChains(relativePath: string, statement: Statement): ChainDeclaration[] {
  if (!isFunctionDeclaration(statement) || !statement.name) return [];
  const chain = chainOf(statement);
  return chain ? [{ ...chain, relativePath, name: statement.name.text, declaration: statement, isConstant: true }] : [];
}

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

const namesByScope = new WeakMap<Node, ReadonlySet<string>>();

function localNames(scope: Node): ReadonlySet<string> {
  const known = namesByScope.get(scope);
  if (known) return known;
  const heads = isFunctionNode(scope) ? scope.parameters : headDeclarations(scope);
  const names = new Set([...heads.flatMap(({ name }) => boundNames(name)), ...scopeStatements(scope).flatMap(declaredNames)]);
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

/** The top-level names of a file that stand for a chain of calls. */
export function chainDeclarations(relativePath: string, { statements }: SourceFile): ChainDeclaration[] {
  return statements.flatMap((statement) => [...variableChains(relativePath, statement), ...functionChains(relativePath, statement)]);
}

/** The items of a list. Another expression stands for itself, because only running the code tells its items. */
export function listItems(expression: Expression | null | undefined): Expression[] {
  if (!expression) return [];
  const list = withoutTypes(expression);
  return isArrayLiteralExpression(list) ? [...list.elements] : [expression];
}

/** The value of `{ name: value }`, or the method of `{ name() {} }`. */
export function member(object: ObjectLiteralExpression, name: string): Node | null {
  const value = propertyExpression(object, name);
  if (value) return withoutTypes(value);
  return object.properties.find((item) => isMethodDeclaration(item) && propertyName(item.name) === name) ?? null;
}

function statedHandler(item: Exclude<ObjectLiteralElementLike, SpreadAssignment>): Omit<RouteHandler, "method" | "node"> {
  if (isShorthandPropertyAssignment(item)) return { handler: item.name, middleware: null, spreads: [] };
  if (!isPropertyAssignment(item)) return { handler: item, middleware: null, spreads: [] };
  const value = withoutTypes(item.initializer);
  return isObjectLiteralExpression(value)
    ? { handler: member(value, "handler"), middleware: propertyExpression(value, "middleware"), spreads: value.properties.filter(isSpreadAssignment) }
    : { handler: value, middleware: null, spreads: [] };
}

function routeHandler(item: ObjectLiteralElementLike): RouteHandler | null {
  if (isSpreadAssignment(item)) return null;
  const method = propertyName(item.name);
  return method === null ? null : { ...statedHandler(item), method, node: item };
}

function isCreateHandlers(callee: Expression): boolean {
  const name = isPropertyAccessExpression(callee) ? callee.name : callee;
  return isIdentifier(name) && name.text === "createHandlers";
}

/** The object of `{ GET }` or of `({ createHandlers }) => createHandlers({ GET })`. */
function handlersObject(value: Node): ObjectLiteralExpression | null {
  const stated = returnedValue(value) ?? value;
  if (!isCallExpression(stated)) return asObject(stated);
  return isCreateHandlers(stated.expression) ? asObject(stated.arguments[0]) : null;
}

export interface RouteHandlers {
  handlers: RouteHandler[];
  /** The parts that only running the code tells. */
  unread: Node[];
}

function handlersIn(value: Node): RouteHandlers {
  const object = handlersObject(value);
  if (!object) return { handlers: [], unread: [value] };
  return {
    handlers: object.properties.flatMap((item) => routeHandler(item) ?? []),
    unread: object.properties.flatMap((item) => routeHandler(item)?.spreads ?? [item]),
  };
}

/** Reads the `server` option of a route. */
export function routeHandlers(server: Expression | null): RouteHandlers {
  if (!server) return { handlers: [], unread: [] };
  const object = asObject(server);
  if (!object) return { handlers: [], unread: [server] };
  const value = member(object, "handlers");
  const { handlers, unread } = value ? handlersIn(value) : { handlers: [], unread: [] };
  return { handlers, unread: [...object.properties.filter(isSpreadAssignment), ...unread] };
}
