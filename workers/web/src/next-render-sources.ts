import {
  isIdentifier,
  isJsxOpeningElement,
  isJsxSelfClosingElement,
  isPropertyAccessExpression,
  isVariableDeclaration,
  isVariableStatement,
  type JsxTagNameExpression,
  type Node,
  type SourceFile,
} from "typescript/unstable/ast";
import { visit } from "./tanstack-ast";
import { appendGroupedItem } from "./semantic-validation-utils";
import type { TypeScriptRawDependencyDelta } from "./typescript-dependencies";
import type { TypeScriptRawDefinitionDelta } from "./typescript-semantic";

type RawDefinition = TypeScriptRawDefinitionDelta["definitions"][number];
type RawSite = TypeScriptRawDependencyDelta["sites"][number];

/** A component of a file, and the tags and `dynamic()` calls that belong to it. */
export interface FileComponent {
  key: string;
  ownsTag: (tag: Node) => boolean;
  /** Whether the component has a call, or renders the variable that holds its result. */
  ownsCall: (call: Node) => boolean;
}

/** The name that leads to the component of a tag, such as `ui` for `<ui.Card>`. */
export function jsxTagRoot(node: JsxTagNameExpression): string | null {
  let current: Node = node;
  while (isPropertyAccessExpression(current)) current = current.expression;
  return isIdentifier(current) ? current.text : null;
}

/** The tags of a file that render a component, and no HTML element. */
export function componentTags(sourceFile: SourceFile): JsxTagNameExpression[] {
  const tags: JsxTagNameExpression[] = [];
  visit(sourceFile, (node) => {
    if (isJsxOpeningElement(node) || isJsxSelfClosingElement(node)) tags.push(node.tagName);
  });
  return tags.filter((tag) => !isIdentifier(tag) || !/^[a-z]/u.test(tag.text));
}

/** The name of the variable that holds the value of an expression, as in `const Menu = dynamic(...)`. */
function variableAround(node: Node | undefined): string | null {
  if (!node) return null;
  if (!isVariableDeclaration(node)) return variableAround(node.parent);
  return isIdentifier(node.name) ? node.name.text : null;
}

/** A name such as `Menu`. One without small letters, such as `MENU_ITEMS`, is a constant. */
const isComponentName = (name: string): boolean => /^\p{Lu}(?:$|.*\p{Ll})/u.test(name);

/** The definitions that can be a component. */
const COMPONENT_KINDS: ReadonlySet<string> = new Set(["anonymous_function", "function", "function_variable", "class"]);

/** The parts of a file that each declare something: its statements, and the single variables of `const a = 1, b = 2`. */
const declaringNodes = (sourceFile: SourceFile): Node[] => sourceFile.statements.flatMap((statement): Node[] => (
  isVariableStatement(statement) ? [...statement.declarationList.declarations] : [statement]
));

/** Splits the tags of a file between its components. The definitions are those at the outside of the file. */
export function fileComponents(sourceFile: SourceFile, definitions: readonly RawDefinition[], defaultKeys: readonly string[]): FileComponent[] {
  const tags = componentTags(sourceFile);
  const parts = declaringNodes(sourceFile);
  const partAt = (offset: number): Node | undefined => parts.find((part) => part.pos <= offset && offset < part.end);
  const components = definitions.filter(({ key, displayName, semanticKind }) => (
    COMPONENT_KINDS.has(semanticKind) && (isComponentName(displayName) || defaultKeys.includes(key))
  ));
  return components.map(({ key, endOffset }) => {
    const own = partAt(endOffset - 1);
    const ownsTag = (node: Node): boolean => {
      const part = partAt(node.getStart(sourceFile));
      return part === own || (components.length === 1 && !isOtherComponent(part));
    };
    const names = new Set(tags.filter(ownsTag).map(jsxTagRoot));
    return { key, ownsTag, ownsCall: (node: Node) => ownsTag(node) || names.has(variableAround(node)), rendersNothing: names.size === 0 };
  }).filter(({ rendersNothing }) => !rendersNothing);
}

/** Whether a part declares a component that has no definition, such as `const Brand = memo(...)`. A helper function works for the single component of the file. */
const isOtherComponent = (part: Node | undefined): boolean => part !== undefined && isVariableDeclaration(part) && isComponentName(variableAround(part) ?? "");

function fileOfTarget(target: RawSite["targets"][number], pathOfDefinition: LoadedFiles["pathOfDefinition"]): string | undefined {
  if (target.kind === "definition") return pathOfDefinition(target.key);
  return target.kind === "file" ? target.relativePath : undefined;
}

/** The files that each file imports, apart from those that give only types. */
function importedFiles({ sites, pathOfDefinition }: LoadedFiles): ReadonlyMap<string, readonly string[]> {
  const files = new Map<string, string[]>();
  const imports = sites.filter(({ moduleSpecifier, edgeKind }) => moduleSpecifier !== null && edgeKind !== "type_uses");
  for (const { evidence, targets } of imports) {
    const targetFiles = targets.map((target) => fileOfTarget(target, pathOfDefinition));
    for (const file of targetFiles) if (file !== undefined) appendGroupedItem(files, evidence.relativePath, file);
  }
  return files;
}

function reachedFiles(starts: readonly string[], next: (file: string) => readonly string[]): ReadonlySet<string> {
  const reached = new Set(starts);
  // A set gives the entries that are added during the loop too.
  for (const file of reached) for (const imported of next(file)) reached.add(imported);
  return reached;
}

export interface LoadedFiles {
  sites: readonly RawSite[];
  pathOfDefinition: (key: string) => string | undefined;
  /** The files that Next.js loads on the server. */
  serverEntries: readonly string[];
  clientFiles: ReadonlySet<string>;
}

/** The files without a directive that only client files load, so that they are on the client too. */
export function clientOnlyFiles(loaded: LoadedFiles): ReadonlySet<string> {
  const { serverEntries, clientFiles } = loaded;
  const files = importedFiles(loaded);
  const importsOf = (file: string): readonly string[] => files.get(file) ?? [];
  const onServer = reachedFiles(serverEntries, (file) => (clientFiles.has(file) ? [] : importsOf(file)));
  const onClient = reachedFiles([...clientFiles], importsOf);
  return new Set([...onClient].filter((file) => !onServer.has(file)));
}
