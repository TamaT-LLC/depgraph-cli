import {
  isArrayLiteralExpression,
  isArrowFunction,
  isBlock,
  isCallExpression,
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
  isVariableStatement,
  NodeFlags,
  type ArrowFunction,
  type Expression,
  type FunctionDeclaration,
  type FunctionExpression,
  type MethodDeclaration,
  type Node,
  type ObjectLiteralElementLike,
  type ObjectLiteralExpression,
  type SourceFile,
  type SpreadAssignment,
  type Statement,
  type VariableDeclaration,
} from "typescript/unstable/ast";
import { propertyExpression, propertyName, unwrap, withoutTypes } from "./tanstack-ast";
import { callChain, type CallChain } from "./tanstack-call-chain";
import type { FileName } from "./tanstack-module-names";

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
}

type FunctionNode = ArrowFunction | FunctionExpression | FunctionDeclaration | MethodDeclaration;

const isFunctionNode = (node: Node): node is FunctionNode => (
  isArrowFunction(node) || isFunctionExpression(node) || isFunctionDeclaration(node) || isMethodDeclaration(node)
);

function lastReturned(statement: Statement | undefined): Expression | null {
  return statement && isReturnStatement(statement) && statement.expression ? withoutTypes(statement.expression) : null;
}

/** The value that a function returns in its body or in its last statement. */
function returnedValue(node: Node): Expression | null {
  const body = isFunctionNode(node) ? node.body : undefined;
  if (!body) return null;
  return isBlock(body) ? lastReturned(body.statements.at(-1)) : withoutTypes(body);
}

export function asObject(expression: Expression | null | undefined): ObjectLiteralExpression | null {
  const value = expression && withoutTypes(expression);
  return value && isObjectLiteralExpression(value) ? value : null;
}

/** An object that is written in place, or that a function written in place returns. */
export function returnedObject(value: Node | null | undefined): ObjectLiteralExpression | null {
  if (!value) return null;
  return asObject(returnedValue(value) ?? value as Expression);
}

function chainOf(value: Node): Pick<ChainDeclaration, "root" | "steps" | "isFunction"> | null {
  const returned = returnedValue(value);
  const call = returned ?? value;
  const chain = isCallExpression(call) ? callChain(call) : null;
  return chain && { ...chain, isFunction: returned !== null };
}

function variableChains(relativePath: string, statement: Statement): ChainDeclaration[] {
  if (!isVariableStatement(statement)) return [];
  const { declarationList } = statement;
  const isConstant = (declarationList.flags & NodeFlags.Const) !== 0;
  return declarationList.declarations.flatMap((declaration) => {
    const { name, initializer } = declaration;
    const chain = initializer && chainOf(unwrap(initializer));
    return chain && isIdentifier(name) ? [{ ...chain, relativePath, name: name.text, declaration, isConstant }] : [];
  });
}

function functionChains(relativePath: string, statement: Statement): ChainDeclaration[] {
  if (!isFunctionDeclaration(statement) || !statement.name) return [];
  const chain = chainOf(statement);
  return chain ? [{ ...chain, relativePath, name: statement.name.text, declaration: statement, isConstant: true }] : [];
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
function member(object: ObjectLiteralExpression, name: string): Node | null {
  const value = propertyExpression(object, name);
  if (value) return withoutTypes(value);
  return object.properties.find((item) => isMethodDeclaration(item) && propertyName(item.name) === name) ?? null;
}

function statedHandler(item: Exclude<ObjectLiteralElementLike, SpreadAssignment>): Pick<RouteHandler, "handler" | "middleware"> {
  if (isShorthandPropertyAssignment(item)) return { handler: item.name, middleware: null };
  if (!isPropertyAssignment(item)) return { handler: item, middleware: null };
  const value = withoutTypes(item.initializer);
  return isObjectLiteralExpression(value)
    ? { handler: member(value, "handler"), middleware: propertyExpression(value, "middleware") }
    : { handler: value, middleware: null };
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
  const returned = returnedValue(value);
  if (!returned || !isCallExpression(returned)) return returnedObject(value);
  return isCreateHandlers(returned.expression) ? asObject(returned.arguments[0]) : null;
}

export interface RouteHandlers {
  handlers: RouteHandler[];
  /** The parts that only running the code tells. */
  unread: Node[];
}

function handlersIn(value: Node): RouteHandlers {
  const object = handlersObject(value);
  if (!object) return { handlers: [], unread: [value] };
  const items = object.properties.map((item) => ({ item, handler: routeHandler(item) }));
  return {
    handlers: items.flatMap(({ handler }) => handler ?? []),
    unread: items.filter(({ handler }) => !handler).map(({ item }) => item),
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
