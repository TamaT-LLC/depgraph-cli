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

type FunctionNode = ArrowFunction | FunctionExpression | FunctionDeclaration;

const isFunctionNode = (node: Node): node is FunctionNode => (
  isArrowFunction(node) || isFunctionExpression(node) || isFunctionDeclaration(node)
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

function asObject(value: Expression): ObjectLiteralExpression | null {
  return isObjectLiteralExpression(value) ? value : null;
}

/** An object that is written in place, or that a function written in place returns. */
export function statedObject(expression: Expression | null | undefined): ObjectLiteralExpression | null {
  if (!expression) return null;
  const value = withoutTypes(expression);
  return asObject(returnedValue(value) ?? value);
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

/** The function of `{ handler: run }` or `{ handler() {} }`. */
function handlerMember(object: ObjectLiteralExpression): Node | null {
  const method = object.properties.find((item) => isMethodDeclaration(item) && propertyName(item.name) === "handler");
  return method ?? propertyExpression(object, "handler");
}

function statedHandler(item: Exclude<ObjectLiteralElementLike, SpreadAssignment>): Pick<RouteHandler, "handler" | "middleware"> {
  if (isShorthandPropertyAssignment(item)) return { handler: item.name, middleware: null };
  if (!isPropertyAssignment(item)) return { handler: item, middleware: null };
  const value = withoutTypes(item.initializer);
  return isObjectLiteralExpression(value)
    ? { handler: handlerMember(value), middleware: propertyExpression(value, "middleware") }
    : { handler: value, middleware: null };
}

function routeHandler(item: ObjectLiteralElementLike): RouteHandler | null {
  if (isSpreadAssignment(item)) return null;
  const method = propertyName(item.name);
  return method === null ? null : { ...statedHandler(item), method, node: item };
}

/** The object of `{ GET }` or of `({ createHandlers }) => createHandlers({ GET })`. */
function handlersObject(expression: Expression): ObjectLiteralExpression | null {
  const value = withoutTypes(expression);
  const returned = returnedValue(value);
  return statedObject(returned && isCallExpression(returned) ? returned.arguments[0] : value);
}

export interface RouteHandlers {
  handlers: RouteHandler[];
  /** The parts that only running the code tells. */
  unread: Node[];
}

export function routeHandlers(server: ObjectLiteralExpression | null): RouteHandlers {
  const expression = propertyExpression(server, "handlers");
  if (!expression) return { handlers: [], unread: [] };
  const object = handlersObject(expression);
  if (!object) return { handlers: [], unread: [expression] };
  const items = object.properties.map((item) => ({ item, handler: routeHandler(item) }));
  return {
    handlers: items.flatMap(({ handler }) => handler ?? []),
    unread: items.filter(({ handler }) => !handler).map(({ item }) => item),
  };
}
