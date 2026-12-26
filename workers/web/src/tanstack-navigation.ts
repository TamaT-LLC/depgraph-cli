import {
  isArrowFunction,
  isCallExpression,
  isFunctionExpression,
  isIdentifier,
  isJsxAttribute,
  isJsxExpression,
  isJsxOpeningElement,
  isJsxSelfClosingElement,
  isJsxSpreadAttribute,
  isObjectLiteralExpression,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isSpreadAssignment,
  type CallExpression,
  type Expression,
  type Identifier,
  type JsxAttribute,
  type JsxOpeningElement,
  type JsxSelfClosingElement,
  type Node,
  type ObjectLiteralExpression,
  type PropertyAccessExpression,
  type SourceFile,
} from "typescript/unstable/ast";
import { literal, propertyName, visit, withoutTypes } from "./tanstack-ast";
import { boundNames, declaredValue, fileNameKey, type FileName } from "./tanstack-module-names";
import { localValue } from "./tanstack-start-syntax";

/** An expression in a file. */
export interface Located {
  relativePath: string;
  expression: Expression;
}

/** The route on which a relative target such as `..` is based. */
export type NavigationOrigin =
  | { kind: "path"; path: string }
  /** The ID that `getRouteApi` takes. */
  | { kind: "route-id"; routeId: string }
  | { kind: "route"; route: FileName };

export interface Navigation {
  relativePath: string;
  /** The call or the JSX element that navigates. */
  node: Node;
  /** The part of the file that states the target. */
  place: Node;
  kind: "navigates_to" | "masks_to";
  /** Null when `linkOptions` hides the target. */
  target: Expression | null;
  origin: NavigationOrigin | null;
  occurrence: string;
}

export interface NavigationInput {
  /** The files that can declare a link, a route or options. */
  sourceFiles: ReadonlyMap<string, SourceFile>;
  /** The names that each file imports from the router, by local name. */
  routerImports: ReadonlyMap<string, ReadonlyMap<string, string>>;
  declarationOf(used: FileName): FileName | null;
  isRoute(name: FileName): boolean;
}

type ToolRole = "navigate" | "redirect" | "link" | "hook" | "link-factory" | "options" | "route-api";

/** A value of the router that navigates, or that makes one that does. */
interface Tool {
  role: ToolRole;
  origin: NavigationOrigin | null;
}

const ROUTER_TOOLS: ReadonlyMap<string, ToolRole> = new Map([
  ["useNavigate", "hook"],
  ["redirect", "redirect"],
  ["Link", "link"],
  ["Navigate", "link"],
  ["createLink", "link-factory"],
  ["linkOptions", "options"],
  ["getRouteApi", "route-api"],
]);
/** What the call of a tool returns. */
const MADE_ROLES: ReadonlyMap<ToolRole, ToolRole> = new Map([["hook", "navigate"], ["link-factory", "link"]]);
/** The members of a route and of a route API that navigate. The route is the origin of a relative target. */
const ROUTE_TOOLS: ReadonlyMap<string, ToolRole> = new Map([["useNavigate", "hook"], ["redirect", "redirect"], ["Link", "link"]]);
/** The members of a route that give its place. */
const ROUTE_PLACES: ReadonlySet<string> = new Set(["fullPath", "id", "to"]);
const CALL_OCCURRENCES: ReadonlyMap<ToolRole, string> = new Map([["navigate", "tanstack_navigation_call"], ["redirect", "tanstack_redirect"]]);

type OptionItem = { name: string | null; value: Expression | null } | { spread: Expression };
/** An option and the file that states it, or null when nothing states it. The expression is null when `linkOptions` hides it. */
type StatedOption = { relativePath: string; expression: Expression | null } | null;
type JsxOpening = JsxOpeningElement | JsxSelfClosingElement;

const isJsxOpening = (node: Node): node is JsxOpening => isJsxOpeningElement(node) || isJsxSelfClosingElement(node);

function objectItems({ properties }: ObjectLiteralExpression): OptionItem[] {
  return properties.map((item) => {
    if (isSpreadAssignment(item)) return { spread: item.expression };
    const value = isPropertyAssignment(item) ? item.initializer : item.name;
    return { name: propertyName(item.name), value: value as Expression };
  });
}

function attributeValue({ initializer }: JsxAttribute): Expression | null {
  const value = initializer && isJsxExpression(initializer) ? initializer.expression : initializer;
  return (value as Expression | undefined) ?? null;
}

function jsxItems({ attributes }: JsxOpening): OptionItem[] {
  return attributes.properties.map((item) => (
    isJsxSpreadAttribute(item) ? { spread: item.expression } : { name: propertyName(item.name), value: attributeValue(item) }
  ));
}

function argumentItems(call: CallExpression): OptionItem[] {
  return call.arguments.slice(0, 1).map((options) => ({ spread: options }));
}

function objectArgument(call: CallExpression): ObjectLiteralExpression | null {
  const [value] = call.arguments.map(withoutTypes);
  return value && isObjectLiteralExpression(value) ? value : null;
}

function isWithin(node: Node, container: Node): boolean {
  let current: Node | undefined = node;
  while (current && current !== container) current = current.parent;
  return current === container;
}

/** The parameter that a component passes on: `props`, or `rest` of `({ size, ...rest })`. */
function passedNames(component: Node): string[] {
  return isArrowFunction(component) || isFunctionExpression(component)
    ? component.parameters.slice(0, 1).flatMap(({ name }) => boundNames(name))
    : [];
}

/** The elements to which a component passes its own properties. */
function elementsWithPassedProperties(component: Node): JsxOpening[] {
  const names = passedNames(component);
  const elements: JsxOpening[] = [];
  if (names.length > 0) visit(component, (node) => {
    if (!isJsxOpening(node)) return;
    const spreads = jsxItems(node).flatMap((item) => ("spread" in item ? [item.spread] : []));
    if (spreads.some((spread) => isIdentifier(spread) && names.includes(spread.text))) elements.push(node);
  });
  return elements;
}

/** Finds the navigations of a file. The names that they use can come from other files. */
export function navigationReader(input: NavigationInput): (relativePath: string) => Navigation[] {
  const tools = new Map<string, Tool | null>();
  const reading = new Set<Expression>();
  /** Reads an expression, or returns null for one that leads back to itself. */
  const readOnce = <Result>(expression: Expression, read: () => Result | null): Result | null => {
    if (reading.has(expression)) return null;
    reading.add(expression);
    const result = read();
    reading.delete(expression);
    return result;
  };

  const importedName = (relativePath: string, { text }: Identifier): string | undefined => input.routerImports.get(relativePath)?.get(text);
  /** The top-level name that an identifier stands for. */
  const topLevelName = (relativePath: string, identifier: Identifier): FileName | null => (
    localValue(identifier, identifier.text) === undefined ? input.declarationOf({ relativePath, name: identifier.text }) : null
  );
  const topLevelValue = (name: FileName | null): Located | null => {
    const sourceFile = name && input.sourceFiles.get(name.relativePath);
    const expression = sourceFile && declaredValue(sourceFile, name.name);
    return expression ? { relativePath: name.relativePath, expression } : null;
  };
  /** The value of the variable that an identifier stands for. */
  const variableValue = (relativePath: string, identifier: Identifier): Located | null => {
    const local = localValue(identifier, identifier.text);
    if (local) return { relativePath, expression: local };
    return topLevelValue(topLevelName(relativePath, identifier));
  };

  const importedTool = (name: string): Tool | null => {
    const role = ROUTER_TOOLS.get(name);
    return role ? { role, origin: null } : null;
  };
  const declaredTool = (name: FileName | null): Tool | null => {
    if (!name) return null;
    const known = tools.get(fileNameKey(name));
    if (known !== undefined) return known;
    const value = topLevelValue(name);
    const tool = value && toolOf(value);
    tools.set(fileNameKey(name), tool);
    return tool;
  };
  const namedTool = (relativePath: string, identifier: Identifier): Tool | null => {
    const local = localValue(identifier, identifier.text);
    if (local !== undefined) return local && toolOf({ relativePath, expression: local });
    const imported = importedName(relativePath, identifier);
    return imported === undefined ? declaredTool(topLevelName(relativePath, identifier)) : importedTool(imported);
  };
  const memberTool = (relativePath: string, { name, expression }: PropertyAccessExpression): Tool | null => {
    const role = ROUTE_TOOLS.get(name.text);
    const origin = role ? routeOf({ relativePath, expression }) : null;
    return role && origin ? { role, origin } : null;
  };
  const madeTool = (relativePath: string, call: CallExpression): Tool | null => {
    const maker = toolOf({ relativePath, expression: call.expression });
    const role = maker && MADE_ROLES.get(maker.role);
    return role ? { role, origin: statedOrigin(relativePath, argumentItems(call)) ?? maker.origin } : null;
  };
  /** The tool of `(props) => <CreatedLink {...props} />`. */
  const componentTool = (relativePath: string, component: Expression): Tool | null => (
    elementsWithPassedProperties(component)
      .map(({ tagName }) => toolOf({ relativePath, expression: tagName as Expression }))
      .find((tool) => tool?.role === "link") ?? null
  );
  function toolOf({ relativePath, expression }: Located): Tool | null {
    const value = withoutTypes(expression);
    if (isIdentifier(value)) return readOnce(value, () => namedTool(relativePath, value));
    if (isPropertyAccessExpression(value)) return memberTool(relativePath, value);
    return readOnce(value, () => (isCallExpression(value) ? madeTool(relativePath, value) : componentTool(relativePath, value)));
  }

  const hasRole = (relativePath: string, { expression }: CallExpression, role: ToolRole): boolean => toolOf({ relativePath, expression })?.role === role;
  /** The route of `getRouteApi("/posts")`. */
  const apiRoute = ({ relativePath, expression }: Located): NavigationOrigin | null => {
    const call = withoutTypes(expression);
    if (!isCallExpression(call) || !hasRole(relativePath, call, "route-api")) return null;
    const routeId = literal(call.arguments[0]);
    return routeId === null ? null : { kind: "route-id", routeId };
  };
  const declaredRoute = (route: FileName | null): NavigationOrigin | null => (route && input.isRoute(route) ? { kind: "route", route } : null);
  const namedRoute = (relativePath: string, identifier: Identifier): NavigationOrigin | null => {
    const route = declaredRoute(topLevelName(relativePath, identifier));
    const value = route ? null : variableValue(relativePath, identifier);
    return value ? apiRoute(value) : route;
  };
  function routeOf({ relativePath, expression }: Located): NavigationOrigin | null {
    const value = withoutTypes(expression);
    return isIdentifier(value) ? namedRoute(relativePath, value) : apiRoute({ relativePath, expression: value });
  }
  /** The route of `Route.fullPath`. */
  const memberRoute = ({ relativePath, expression }: Located): NavigationOrigin | null => {
    const value = withoutTypes(expression);
    return isPropertyAccessExpression(value) && ROUTE_PLACES.has(value.name.text) ? routeOf({ relativePath, expression: value.expression }) : null;
  };
  function statedOrigin(relativePath: string, items: readonly OptionItem[]): NavigationOrigin | null {
    const from = statedOption(relativePath, items, "from");
    if (!from?.expression) return null;
    const path = literal(from.expression);
    return path === null ? memberRoute({ relativePath: from.relativePath, expression: from.expression }) : { kind: "path", path };
  }

  const sharedOption = (relativePath: string, call: CallExpression, name: string): StatedOption => {
    if (!hasRole(relativePath, call, "options")) return null;
    const options = objectArgument(call);
    return options ? statedOption(relativePath, objectItems(options), name) : { relativePath, expression: null };
  };
  const variableOption = (relativePath: string, identifier: Identifier, name: string): StatedOption => {
    const value = variableValue(relativePath, identifier);
    return value && objectOption(value, name);
  };
  /** The option in an object that a call takes or that a spread adds. */
  function objectOption({ relativePath, expression }: Located, name: string): StatedOption {
    const value = withoutTypes(expression);
    return readOnce(value, () => {
      if (isObjectLiteralExpression(value)) return statedOption(relativePath, objectItems(value), name);
      if (isCallExpression(value)) return sharedOption(relativePath, value, name);
      return isIdentifier(value) ? variableOption(relativePath, value, name) : null;
    });
  }
  const itemOption = (relativePath: string, item: OptionItem, name: string): StatedOption => {
    if ("spread" in item) return objectOption({ relativePath, expression: item.spread }, name);
    return item.name === name && item.value ? { relativePath, expression: item.value } : null;
  };
  /** The last item that states an option wins. */
  function statedOption(relativePath: string, items: readonly OptionItem[], name: string): StatedOption {
    for (const item of items.toReversed()) {
      const stated = itemOption(relativePath, item, name);
      if (stated) return stated;
    }
    return null;
  }
  /** The `to` of `mask={{ to: "/posts" }}`. A mask that cannot be read stands for itself. */
  const maskOption = (mask: Located): StatedOption => (
    objectOption(mask, "to") ?? (isObjectLiteralExpression(withoutTypes(mask.expression)) ? null : mask)
  );
  const maskTarget = (mask: StatedOption): StatedOption => (
    mask?.expression ? maskOption({ relativePath: mask.relativePath, expression: mask.expression }) : null
  );
  const navigations = (relativePath: string, node: Node, items: readonly OptionItem[], tool: Tool, occurrences: readonly [string, string]): Navigation[] => {
    const origin = statedOrigin(relativePath, items) ?? tool.origin;
    const navigation = (option: StatedOption, kind: Navigation["kind"], occurrence: string): Navigation[] => {
      if (option === null) return [];
      const target = option.expression;
      return [{ relativePath, node, place: target && isWithin(target, node) ? target : node, kind, target, origin, occurrence }];
    };
    return [
      ...navigation(statedOption(relativePath, items, "to"), "navigates_to", occurrences[0]),
      ...navigation(maskTarget(statedOption(relativePath, items, "mask")), "masks_to", occurrences[1]),
    ];
  };
  /** Any `.navigate({ to })` counts in a file that uses the router, because the router comes from hooks, contexts and arguments. */
  const calledTool = (relativePath: string, { expression }: CallExpression): Tool | null => {
    const isRouterMethod = isPropertyAccessExpression(expression) && expression.name.text === "navigate" && input.routerImports.has(relativePath);
    return isRouterMethod ? { role: "navigate", origin: null } : toolOf({ relativePath, expression });
  };
  const callNavigations = (relativePath: string, call: CallExpression): Navigation[] => {
    if (call.arguments.length === 0) return [];
    const tool = calledTool(relativePath, call);
    const occurrence = tool && CALL_OCCURRENCES.get(tool.role);
    return occurrence ? navigations(relativePath, call, argumentItems(call), tool, [occurrence, "tanstack_navigation_mask"]) : [];
  };
  const jsxNavigations = (relativePath: string, opening: JsxOpening): Navigation[] => {
    const tool = toolOf({ relativePath, expression: opening.tagName as Expression });
    return tool?.role === "link"
      ? navigations(relativePath, opening, jsxItems(opening), tool, ["tanstack_jsx_navigation", "tanstack_jsx_mask"])
      : [];
  };

  return (relativePath) => {
    const found: Navigation[] = [];
    visit(input.sourceFiles.get(relativePath)!, (node) => {
      if (isCallExpression(node)) found.push(...callNavigations(relativePath, node));
      else if (isJsxOpening(node)) found.push(...jsxNavigations(relativePath, node));
    });
    return found;
  };
}

function nextSegments(segments: readonly string[], segment: string): readonly string[] {
  if (segment === "..") return segments.slice(0, -1);
  return segment === "." || segment === "" ? segments : [...segments, segment];
}

/** Resolves a target as `resolvePath` of TanStack Router does. */
export function resolveNavigationPath(origin: string, target: string): string {
  if (target.startsWith("/")) return target;
  return `/${target.split("/").reduce(nextSegments, origin.split("/").filter(Boolean)).join("/")}`;
}
