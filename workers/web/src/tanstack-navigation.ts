import {
  isArrowFunction,
  isBindingElement,
  isBinaryExpression,
  isCallExpression,
  isFunctionExpression,
  isIdentifier,
  isJsxAttribute,
  isJsxExpression,
  isJsxOpeningElement,
  isJsxSelfClosingElement,
  isJsxSpreadAttribute,
  isObjectBindingPattern,
  isObjectLiteralExpression,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isSpreadAssignment,
  NodeFlags,
  type BindingName,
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
import { addsNothing, branches, propertyName, typedLiteral, visit, withoutTypes } from "./tanstack-ast";
import { boundNames, declaredValue, fileNameKey, type FileName } from "./tanstack-module-names";
import { isMember, isVariable, propertyWrites, type PropertyWrite } from "./tanstack-reassignment";
import { bindingScope, isLocalName, localValue } from "./tanstack-scope";
import { asObject } from "./tanstack-start-syntax";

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
  | { kind: "route"; route: FileName }
  /** The code states another origin than the default one, in a way that cannot be read. */
  | { kind: "unknown" };

export interface Navigation {
  relativePath: string;
  /** The call or the JSX element that navigates. */
  node: Node;
  /** The part of the file that states the target. */
  place: Node;
  kind: "navigates_to" | "masks_to";
  /** Null when the source does not show the target. */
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
const ROUTE_PLACES: ReadonlySet<string> = new Set(["fullPath", "to"]);
/** The kinds of evidence of a call and of its mask. */
const CALL_OCCURRENCES: ReadonlyMap<ToolRole, readonly [string, string]> = new Map([
  ["navigate", ["tanstack_navigation_call", "tanstack_navigation_mask"]],
  ["redirect", ["tanstack_redirect", "tanstack_redirect_mask"]],
]);

type OptionItem = { name: string | null; value: Expression | null } | { spread: Expression };
/** An option and the file that states it, or null when nothing states it. The expression is null when the source does not show the value. */
type StatedOption = { relativePath: string; expression: Expression | null } | null;
type JsxOpening = JsxOpeningElement | JsxSelfClosingElement;

export const isJsxOpening = (node: Node): node is JsxOpening => isJsxOpeningElement(node) || isJsxSelfClosingElement(node);

/** Whether an element is of HTML, such as `<div>`, and not a component. */
export const isIntrinsic = ({ tagName }: JsxOpening): boolean => isIdentifier(tagName) && /^[a-z]/u.test(tagName.text);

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

/** The values that a condition such as `a ? b : c` and `a ?? b` can have. Null for other expressions. */
const choices = (value: Expression): Expression[] | null => (
  branches(value) ?? (isBinaryExpression(value) ? [value.left, value.right] : null)
);

/** The `links` of `links.home` and of `links.tabs[0]`. */
function memberRoot(value: Expression): Identifier | null {
  if (!isMember(value)) return null;
  const holder = withoutTypes(value.expression);
  return isIdentifier(holder) ? holder : memberRoot(holder);
}

function holdsCall(container: Node, isWanted: (call: CallExpression) => boolean): boolean {
  let isHeld = false;
  visit(container, (node) => { isHeld ||= isCallExpression(node) && isWanted(node); });
  return isHeld;
}

function isWithin(node: Node, container: Node): boolean {
  let current: Node | undefined = node;
  while (current && current !== container) current = current.parent;
  return current === container;
}

/** `getRouteApi(id).redirect` starts from the ID itself, unlike the `Link` and `useNavigate` beside it. */
function memberOrigin(role: ToolRole, origin: NavigationOrigin): NavigationOrigin {
  return role === "redirect" && origin.kind === "route-id" ? { kind: "path", path: origin.routeId } : origin;
}

function isConstant({ parent: declaration }: Expression): boolean {
  return (declaration.parent.flags & NodeFlags.Const) !== 0;
}

/** The options that decide where a navigation leads. A link that states one behind the passed properties ignores that of its user. */
const DESTINATION_OPTIONS: ReadonlySet<string> = new Set(["to", "from", "mask", "unsafeRelative"]);

/** `props`, or `rest` of `{ size, ...rest }`. With `{ to, ...rest }` the component decides about the destination itself. */
function passedName(parameter: BindingName): string[] {
  if (isIdentifier(parameter)) return [parameter.text];
  // The elements of `([, value]) => value` can lack a name.
  if (!isObjectBindingPattern(parameter)) return [];
  const elements = [...parameter.elements].filter(isBindingElement);
  if (elements.some(({ propertyName: taken, name }) => DESTINATION_OPTIONS.has(propertyName(taken ?? name!) ?? ""))) return [];
  return elements.filter(({ dotDotDotToken }) => dotDotDotToken).flatMap(({ name }) => boundNames(name!));
}

/** The names of the properties that a component passes on. */
function passedNames(component: Node): string[] {
  if (!isArrowFunction(component) && !isFunctionExpression(component)) return [];
  return component.parameters.slice(0, 1).flatMap(({ name }) => passedName(name));
}

interface PassingElement {
  element: JsxOpening;
  /** The items that replace the passed properties. */
  laterItems: OptionItem[];
}

/** The elements to which a component passes its own properties. */
function elementsWithPassedProperties(component: Node): PassingElement[] {
  const names = passedNames(component);
  const isPassed = (spread: Expression): boolean => {
    const value = withoutTypes(spread);
    return isIdentifier(value) && names.includes(value.text) && bindingScope(value, value.text) === component;
  };
  const elements: PassingElement[] = [];
  if (names.length > 0) visit(component, (node) => {
    if (!isJsxOpening(node)) return;
    const items = jsxItems(node);
    const passed = items.findIndex((item) => "spread" in item && isPassed(item.spread));
    if (passed >= 0) elements.push({ element: node, laterItems: items.slice(passed + 1) });
  });
  return elements;
}

/** Finds the navigations of a file. The names that they use can come from other files. */
export function navigationReader(input: NavigationInput): (relativePath: string) => Navigation[] {
  /** How often a name led back to itself. */
  let cycles = 0;
  /** Reads each expression once, and returns null for one that leads back to itself. */
  const readsOnce = <Result>(read: (located: Located) => Result | null) => {
    const results = new Map<Expression, Result | null>();
    const reading = new Set<Expression>();
    const readNew = (located: Located): Result | null => {
      const earlierCycles = cycles;
      reading.add(located.expression);
      const result = read(located);
      reading.delete(located.expression);
      // Inside a cycle the answer depends on where the reading started.
      if (cycles === earlierCycles) results.set(located.expression, result);
      return result;
    };
    return (located: Located): Result | null => {
      const known = results.get(located.expression);
      if (known !== undefined) return known;
      if (!reading.has(located.expression)) return readNew(located);
      cycles += 1;
      return null;
    };
  };

  const importedName = (relativePath: string, { text }: Identifier): string | undefined => input.routerImports.get(relativePath)?.get(text);
  /** The top-level name that an identifier stands for. */
  const topLevelName = (relativePath: string, identifier: Identifier): FileName | null => (
    isLocalName(identifier, identifier.text) ? null : input.declarationOf({ relativePath, name: identifier.text })
  );
  const topLevelValues = new Map<string, Located | null>();
  const findTopLevelValue = ({ relativePath, name }: FileName): Located | null => {
    const sourceFile = input.sourceFiles.get(relativePath);
    const expression = sourceFile && declaredValue(sourceFile, name);
    return expression ? { relativePath, expression } : null;
  };
  const topLevelValue = (name: FileName | null): Located | null => {
    if (!name) return null;
    const key = fileNameKey(name);
    const known = topLevelValues.get(key);
    if (known !== undefined) return known;
    const value = findTopLevelValue(name);
    topLevelValues.set(key, value);
    return value;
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
  const topLevelTool = (used: FileName): Tool | null => {
    const value = topLevelValue(input.declarationOf(used));
    return value && toolOf(value);
  };
  const namedTool = (relativePath: string, identifier: Identifier): Tool | null => {
    const local = localValue(identifier, identifier.text);
    if (local !== undefined) return local && toolOf({ relativePath, expression: local });
    const imported = importedName(relativePath, identifier);
    return imported === undefined ? topLevelTool({ relativePath, name: identifier.text }) : importedTool(imported);
  };
  const memberTool = (relativePath: string, { name, expression }: PropertyAccessExpression): Tool | null => {
    const role = ROUTE_TOOLS.get(name.text);
    const origin = role ? routeOf({ relativePath, expression }) : null;
    return role && origin ? { role, origin: memberOrigin(role, origin) } : null;
  };
  const madeTool = (relativePath: string, call: CallExpression): Tool | null => {
    const maker = toolOf({ relativePath, expression: call.expression });
    const role = maker && MADE_ROLES.get(maker.role);
    return role ? { role, origin: originOf(relativePath, argumentItems(call), maker) } : null;
  };
  /** The tool of `(props) => <CreatedLink {...props} />`. With two links the origin depends on the one that it renders. */
  const componentTool = (relativePath: string, component: Expression): Tool | null => {
    const links = elementsWithPassedProperties(component)
      .filter(({ laterItems }) => ![...DESTINATION_OPTIONS].some((name) => statedOption(relativePath, laterItems, name)))
      .map(({ element }) => ({ element, tool: toolOf({ relativePath, expression: element.tagName as Expression }) }))
      .filter(({ tool }) => tool?.role === "link")
      .map(({ element, tool }): Tool => ({ role: "link", origin: originOf(relativePath, jsxItems(element), tool!) }));
    return links.length > 1 ? { role: "link", origin: { kind: "unknown" } } : links[0] ?? null;
  };
  const readTool = readsOnce(({ relativePath, expression }): Tool | null => {
    if (isIdentifier(expression)) return namedTool(relativePath, expression);
    if (isPropertyAccessExpression(expression)) return memberTool(relativePath, expression);
    return isCallExpression(expression) ? madeTool(relativePath, expression) : componentTool(relativePath, expression);
  });
  function toolOf({ relativePath, expression }: Located): Tool | null {
    return readTool({ relativePath, expression: withoutTypes(expression) });
  }

  const hasRole = (relativePath: string, { expression }: CallExpression, role: ToolRole): boolean => toolOf({ relativePath, expression })?.role === role;
  /** The route of `getRouteApi("/posts")`. */
  const apiRoute = ({ relativePath, expression }: Located): NavigationOrigin | null => {
    const call = withoutTypes(expression);
    if (!isCallExpression(call) || !hasRole(relativePath, call, "route-api")) return null;
    const routeId = typedLiteral(call.arguments[0]);
    return routeId === null ? { kind: "unknown" } : { kind: "route-id", routeId };
  };
  const declaredRoute = (route: FileName | null): NavigationOrigin | null => (route && input.isRoute(route) ? { kind: "route", route } : null);
  const namedRoute = (relativePath: string, identifier: Identifier): NavigationOrigin | null => {
    const route = declaredRoute(topLevelName(relativePath, identifier));
    if (route) return route;
    const value = variableValue(relativePath, identifier);
    return value && apiRoute(value);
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
  const placeOf = ({ relativePath, expression }: NonNullable<StatedOption>): NavigationOrigin | null => {
    const path = typedLiteral(expression);
    if (path !== null) return { kind: "path", path };
    return expression && memberRoute({ relativePath, expression });
  };
  function statedOrigin(relativePath: string, items: readonly OptionItem[]): NavigationOrigin | null {
    // The router then starts from the URL in the browser.
    if (statedOption(relativePath, items, "unsafeRelative")) return { kind: "unknown" };
    const from = statedOption(relativePath, items, "from");
    return from && (placeOf(from) ?? { kind: "unknown" });
  }
  /** The options of a navigation replace the origin of its tool. */
  function originOf(relativePath: string, items: readonly OptionItem[], { origin }: Tool): NavigationOrigin | null {
    return statedOrigin(relativePath, items) ?? origin;
  }

  const writesByFile = new Map<string, PropertyWrite[]>();
  const writesIn = (relativePath: string): PropertyWrite[] => {
    const known = writesByFile.get(relativePath);
    if (known) return known;
    const writes = propertyWrites(input.sourceFiles.get(relativePath)!);
    writesByFile.set(relativePath, writes);
    return writes;
  };
  /** The options of a variable that the file that declares it sets later. Null stands for `options[key]`. */
  const writtenOptions = (relativePath: string, identifier: Identifier): Array<string | null> => {
    const scope = bindingScope(identifier, identifier.text);
    const declared = scope ? { relativePath, name: identifier.text } : topLevelName(relativePath, identifier);
    if (!declared) return [];
    return writesIn(declared.relativePath)
      .filter(({ variable }) => isVariable(variable, declared.name, scope))
      .map(({ property }) => property);
  };

  /** Whether the names of the options that a variable has are those of its declaration and of the code that sets one. */
  const isFixed = ({ expression }: Located, written: ReadonlyArray<string | null>): boolean => isConstant(expression) && !written.includes(null);

  /** An option whose value the source does not show. Nothing says that such an object has a mask. */
  const hiddenOption = (relativePath: string, name: string): StatedOption => (name === "mask" ? null : { relativePath, expression: null });
  /** Whether no item can state an option that the source does not show, as `...overrides` and `[key]: value` can. */
  const isReadable = (relativePath: string, items: readonly OptionItem[]): boolean => items.every((item) => (
    "spread" in item ? isReadableObject({ relativePath, expression: item.spread }) : item.name !== null
  ));
  const readObject = readsOnce(({ relativePath, expression }): boolean => {
    if (isObjectLiteralExpression(expression)) return isReadable(relativePath, objectItems(expression));
    if (isCallExpression(expression)) return isReadableCall(relativePath, expression);
    return isIdentifier(expression) ? isReadableVariable(relativePath, expression) : isReadableChoice(relativePath, expression);
  });
  /** Whether the source states every option of an object. */
  function isReadableObject({ relativePath, expression }: Located): boolean {
    const value = withoutTypes(expression);
    return addsNothing(value) || readObject({ relativePath, expression: value }) === true;
  }
  function isReadableCall(relativePath: string, call: CallExpression): boolean {
    return hasRole(relativePath, call, "options") && isReadable(relativePath, argumentItems(call));
  }
  function isReadableVariable(relativePath: string, identifier: Identifier): boolean {
    const value = variableValue(relativePath, identifier);
    return value !== null && isFixed(value, writtenOptions(relativePath, identifier)) && isReadableObject(value);
  }
  function isReadableChoice(relativePath: string, value: Expression): boolean {
    return choices(value)?.every((expression) => isReadableObject({ relativePath, expression })) ?? false;
  }
  const sharedOption = (relativePath: string, call: CallExpression, name: string): StatedOption => {
    if (!hasRole(relativePath, call, "options")) return null;
    const items = argumentItems(call);
    return statedOption(relativePath, items, name) ?? (isReadable(relativePath, items) ? null : hiddenOption(relativePath, name));
  };
  const declaredOption = (relativePath: string, identifier: Identifier, value: Located, name: string): StatedOption => {
    const written = writtenOptions(relativePath, identifier);
    const stated = objectOption(value, name);
    return written.includes(name) || (stated && !isFixed(value, written)) ? { relativePath, expression: null } : stated;
  };
  const variableOption = (relativePath: string, identifier: Identifier, name: string): StatedOption => {
    const value = variableValue(relativePath, identifier);
    return value && declaredOption(relativePath, identifier, value, name);
  };
  const optionReader = (name: string) => readsOnce(({ relativePath, expression }): StatedOption => {
    if (isObjectLiteralExpression(expression)) return literalOption(relativePath, objectItems(expression), name);
    if (isCallExpression(expression)) return sharedOption(relativePath, expression, name);
    return isIdentifier(expression) ? variableOption(relativePath, expression, name) : choiceOption(relativePath, expression, name);
  });
  const optionReaders = new Map([...DESTINATION_OPTIONS].map((name) => [name, optionReader(name)]));
  /** The option in an object that a call takes or that a spread adds. */
  function objectOption({ relativePath, expression }: Located, name: string): StatedOption {
    return optionReaders.get(name)!({ relativePath, expression: withoutTypes(expression) });
  }
  /** The option of `ok ? { to: "/posts" } : other` and of `ok && { to: "/posts" }`. The source does not say which one applies, and a member is not followed. */
  function choiceOption(relativePath: string, value: Expression, name: string): StatedOption {
    const isStated = choices(value)?.some((expression) => objectOption({ relativePath, expression }, name) !== null);
    if (isStated) return { relativePath, expression: null };
    return isSharedMember(relativePath, value) ? hiddenOption(relativePath, name) : null;
  }
  /** Whether a member is of a variable that holds `linkOptions`, as `links.home` can be. */
  function isSharedMember(relativePath: string, value: Expression): boolean {
    const root = memberRoot(value);
    const holder = root && variableValue(relativePath, root);
    return holder !== null && holdsCall(holder.expression, (call) => hasRole(holder.relativePath, call, "options"));
  }
  const itemOption = (relativePath: string, item: OptionItem, name: string): StatedOption => {
    if ("spread" in item) return objectOption({ relativePath, expression: item.spread }, name);
    return item.name === name && item.value ? { relativePath, expression: item.value } : null;
  };
  /** The last item that states an option wins. */
  const lastStated = (relativePath: string, items: readonly OptionItem[], name: string): { stated: StatedOption; later: readonly OptionItem[] } => {
    for (let index = items.length - 1; index >= 0; index -= 1) {
      const stated = itemOption(relativePath, items[index]!, name);
      if (stated) return { stated, later: items.slice(index + 1) };
    }
    return { stated: null, later: [] };
  };
  /** An option of a call or an element. The properties that a component adds to an element, as in `<Link to="/posts" {...props}>`, seldom state one. */
  function statedOption(relativePath: string, items: readonly OptionItem[], name: string): StatedOption {
    return lastStated(relativePath, items, name).stated;
  }
  /** The option of an object literal. An item behind it that is not known can replace it. */
  function literalOption(relativePath: string, items: readonly OptionItem[], name: string): StatedOption {
    const { stated, later } = lastStated(relativePath, items, name);
    return isReadable(relativePath, later) ? stated : { relativePath, expression: null };
  }
  /** The `to` of `mask={{ to: "/posts" }}`. A mask that cannot be read stands for itself. */
  const maskOption = (mask: Located): StatedOption => (
    objectOption(mask, "to") ?? (asObject(mask.expression) ? null : mask)
  );
  const maskTarget = (mask: StatedOption): StatedOption => (
    mask?.expression ? maskOption({ relativePath: mask.relativePath, expression: mask.expression }) : mask
  );
  const maskOrigin = (mask: StatedOption): NavigationOrigin | null => (
    mask?.expression ? statedOrigin(mask.relativePath, [{ spread: mask.expression }]) : null
  );
  const navigations = (relativePath: string, node: Node, items: readonly OptionItem[], tool: Tool, occurrences: readonly [string, string]): Navigation[] => {
    const origin = originOf(relativePath, items, tool);
    const navigation = (option: StatedOption, stated: Pick<Navigation, "kind" | "origin" | "occurrence">): Navigation[] => {
      if (option === null) return [];
      const target = option.expression;
      return [{ relativePath, node, place: target && isWithin(target, node) ? target : node, target, ...stated }];
    };
    const mask = statedOption(relativePath, items, "mask");
    return [
      ...navigation(statedOption(relativePath, items, "to"), { kind: "navigates_to", origin, occurrence: occurrences[0] }),
      ...navigation(maskTarget(mask), { kind: "masks_to", origin: maskOrigin(mask) ?? origin, occurrence: occurrences[1] }),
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
    const occurrences = tool && CALL_OCCURRENCES.get(tool.role);
    return occurrences ? navigations(relativePath, call, argumentItems(call), tool, occurrences) : [];
  };
  const jsxNavigations = (relativePath: string, opening: JsxOpening): Navigation[] => {
    if (isIntrinsic(opening)) return [];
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

/** Resolves a target as `resolvePath` of TanStack Router does. Null for a relative target without a known origin. */
export function resolveNavigationPath(origin: string | null, target: string): string | null {
  if (target.startsWith("/")) return target;
  if (!origin) return null;
  return `/${target.split("/").reduce(nextSegments, origin.split("/").filter(Boolean)).join("/")}`;
}
