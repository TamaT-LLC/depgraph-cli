import {
  isArrayLiteralExpression,
  isBindingElement,
  isBlock,
  isCallExpression,
  isFunctionDeclaration,
  isFunctionLikeDeclaration,
  isIdentifier,
  isMethodDeclaration,
  isObjectLiteralExpression,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isReturnStatement,
  isShorthandPropertyAssignment,
  isSpreadAssignment,
  isVariableDeclaration,
  isVariableStatement,
  NodeFlags,
  type BindingElement,
  type BindingName,
  type Block,
  type CallExpression,
  type Expression,
  type FunctionDeclaration,
  type Identifier,
  type Node,
  type ObjectLiteralElementLike,
  type ObjectLiteralExpression,
  type ReturnStatement,
  type SourceFile,
  type SpreadAssignment,
  type Statement,
  type VariableDeclaration,
} from "typescript/unstable/ast";
import { effectiveExpression, effectiveItem, isAssignment, isUnclearItem, propertyName, replacementsOf, visit, withoutTypes } from "./tanstack-ast";
import { callChain, type CallChain } from "./tanstack-call-chain";
import type { FileName } from "./tanstack-module-names";
import { bindingScope, isLocalName } from "./tanstack-scope";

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
  /** The items beside the handler that can add or replace middleware. */
  unclear: Node[];
}

/** The `return` statements of a function body, without those of the functions inside it. */
function returnsIn(node: Node): ReturnStatement[] {
  const returns: ReturnStatement[] = isReturnStatement(node) ? [node] : [];
  node.forEachChild((child) => { if (!isFunctionLikeDeclaration(child)) returns.push(...returnsIn(child)); });
  return returns;
}

/** The value of the only `return`. With another one, or below an `if`, the value depends on running the code. */
function blockValue(block: Block): Expression | null {
  const returns = returnsIn(block);
  const value = returns.length === 1 && block.statements.includes(returns[0]!) ? returns[0]!.expression : undefined;
  return value ? withoutTypes(value) : null;
}

const functionBody = (node: Node): Block | Expression | undefined => (isFunctionLikeDeclaration(node) ? node.body : undefined);

/** The value that a function returns in its body or in its only `return`. */
function returnedValue(node: Node): Expression | null {
  const body = functionBody(node);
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
  const value = effectiveExpression(object, name);
  if (value) return withoutTypes(value);
  const item = effectiveItem(object, name);
  return item && isMethodDeclaration(item) ? item : null;
}

function statedHandler(item: Exclude<ObjectLiteralElementLike, SpreadAssignment>): Omit<RouteHandler, "method" | "node"> {
  if (isShorthandPropertyAssignment(item)) return { handler: item.name, middleware: null, unclear: [] };
  if (!isPropertyAssignment(item)) return { handler: item, middleware: null, unclear: [] };
  const value = withoutTypes(item.initializer);
  return isObjectLiteralExpression(value)
    ? { handler: member(value, "handler"), middleware: effectiveExpression(value, "middleware"), unclear: replacementsOf(value, "handler", "middleware") }
    : { handler: value, middleware: null, unclear: [] };
}

function routeHandler(object: ObjectLiteralExpression, item: ObjectLiteralElementLike): RouteHandler | null {
  if (isSpreadAssignment(item)) return null;
  const method = propertyName(item.name);
  return method === null || effectiveItem(object, method) !== item ? null : { ...statedHandler(item), method, node: item };
}

const isNamed = (node: Node | undefined, name: string): boolean => node !== undefined && isIdentifier(node) && node.text === name;

/** Whether `{ createHandlers }` or `{ createHandlers: name }` gives the function a local name. */
const bindsCreateHandlers = ({ name, propertyName: property }: BindingElement, localName: string): boolean => (
  isNamed(name, localName) && isNamed(property ?? name, "createHandlers")
);

const isMemberCreateHandlers = (callee: Expression, object: string): boolean => (
  isPropertyAccessExpression(callee) && isNamed(callee.name, "createHandlers") && isNamed(callee.expression, object)
);

function identifiersIn(node: Node): Identifier[] {
  const names: Identifier[] = [];
  visit(node, (child) => { if (isIdentifier(child)) names.push(child); });
  return names;
}

/** Whether an assignment to this part gives the name, or its `createHandlers`, a new value: not in `cache.make = 1` or `tools.count = 1`. */
function isAssigned(name: Identifier): boolean {
  const { parent } = name;
  if (isPropertyAccessExpression(parent)) return parent.expression === name && isNamed(parent.name, "createHandlers");
  return !(isPropertyAssignment(parent) && parent.name === name);
}

const isNamedValue = (node: Node): node is VariableDeclaration | FunctionDeclaration => (
  isFunctionDeclaration(node) || (isVariableDeclaration(node) && node.initializer !== undefined)
);

/** The names that `make = other`, `({ make } = other)`, `var make = other` or `function make() {}` gives a new value. */
function replacedNamesAt(node: Node): Identifier[] {
  if (isAssignment(node)) return identifiersIn(node.left).filter(isAssigned);
  // The names of a pattern are not replaced: this is how a function reads its parameter.
  return isNamedValue(node) ? [node.name].filter((name) => name !== undefined).filter(isIdentifier) : [];
}

/** The parameters and variables of a function that get another value in it. Those of the functions inside it are other variables. */
function replacedNames(node: Node): Set<string> {
  const scopes: (Node | undefined)[] = [node, functionBody(node)];
  const names: Identifier[] = [];
  visit(node, (child) => { names.push(...replacedNamesAt(child)); });
  return new Set(names.filter((name) => scopes.includes(bindingScope(name, name.text))).map(({ text }) => text));
}

/** Whether a call uses the `createHandlers` that the router gives to a function in this parameter or pattern. */
function isCreateHandlers(callee: Expression, parameter: BindingName): boolean {
  if (isIdentifier(parameter)) return isMemberCreateHandlers(callee, parameter.text);
  return isIdentifier(callee) && parameter.elements.filter(isBindingElement).some((element) => bindsCreateHandlers(element, callee.text));
}

const isReplaced = (name: Node, replaced: ReadonlySet<string>): boolean => isIdentifier(name) && replaced.has(name.text);

const firstParameter = (node: Node): BindingName | undefined => (isFunctionLikeDeclaration(node) ? node.parameters[0]?.name : undefined);

/** The parameter of a function, and the patterns that its body reads from it: `const { createHandlers } = tools`. */
function parameterBindings(node: Node, replaced: ReadonlySet<string>): BindingName[] {
  const name = firstParameter(node);
  if (!name || isReplaced(name, replaced)) return [];
  return isIdentifier(name) ? [name, ...patternsOf(functionBody(node), name.text)] : [name];
}

function patternsOf(body: Node | undefined, parameter: string): BindingName[] {
  const statements = body && isBlock(body) ? body.statements.filter(isVariableStatement) : [];
  return statements.flatMap(({ declarationList }) => [...declarationList.declarations])
    .filter(({ name, initializer }) => !isIdentifier(name) && isNamed(initializer, parameter))
    .map(({ name }) => name);
}

/** The object that a function gives to the `createHandlers` of its parameter. */
function createdHandlers(node: Node, { expression, arguments: [object] }: CallExpression): ObjectLiteralExpression | null {
  const replaced = replacedNames(node);
  const isGiven = !isReplaced(expression, replaced)
    && parameterBindings(node, replaced).some((binding) => isCreateHandlers(expression, binding));
  return isGiven ? asObject(object) : null;
}

/** The object of `{ GET }` or of `({ createHandlers }) => createHandlers({ GET })`. */
function handlersObject(value: Node): ObjectLiteralExpression | null {
  const stated = returnedValue(value) ?? value;
  return isCallExpression(stated) ? createdHandlers(value, stated) : asObject(stated);
}

export interface RouteHandlers {
  handlers: RouteHandler[];
  /** The parts that only running the code tells. */
  unread: Node[];
}

function handlersIn(value: Node): RouteHandlers {
  const object = handlersObject(value);
  if (!object) return { handlers: [], unread: [value] };
  const handlers = object.properties.flatMap((item) => routeHandler(object, item) ?? []);
  return {
    handlers,
    unread: [...object.properties.filter(isUnclearItem), ...handlers.flatMap(({ unclear }) => unclear)],
  };
}

/** Reads the `server` option of a route. */
export function routeHandlers(server: Expression | null): RouteHandlers {
  if (!server) return { handlers: [], unread: [] };
  const object = asObject(server);
  if (!object) return { handlers: [], unread: [server] };
  const value = member(object, "handlers");
  const { handlers, unread } = value ? handlersIn(value) : { handlers: [], unread: [] };
  return { handlers, unread: [...replacementsOf(object, "handlers", "middleware"), ...unread] };
}
