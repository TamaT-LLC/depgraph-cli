import {
  SyntaxKind,
  isBindingElement,
  isClassDeclaration,
  isEnumDeclaration,
  isExportAssignment,
  isExportDeclaration,
  isFunctionDeclaration,
  isIdentifier,
  isImportDeclaration,
  isNamedExports,
  isNamedImports,
  isStringLiteral,
  isVariableStatement,
  type BindingName,
  type ClassDeclaration,
  type EnumDeclaration,
  type ExportDeclaration,
  type Expression,
  type FunctionDeclaration,
  type ImportClause,
  type SourceFile,
  type Statement,
} from "typescript/unstable/ast";
import { hasModifier } from "./typescript-dependency-contract";

/** A top-level name of a file. */
export interface FileName {
  relativePath: string;
  name: string;
}

/** A name that another module exports. */
interface ModuleName {
  specifier: string;
  name: string;
}

interface FileNames {
  /** By local name. */
  imports: ReadonlyMap<string, ModuleName>;
  /** By exported name. A string is a local name. */
  exports: ReadonlyMap<string, string | ModuleName>;
  /** The modules of `export * from "./posts"`. */
  starExports: readonly string[];
}

/** The file of the repository that a module specifier in a file leads to. */
export type ModuleFile = (relativePath: string, specifier: string) => string | null;

export function fileNameKey({ relativePath, name }: FileName): string {
  return `${relativePath}\0${name}`;
}

function specifierOf(moduleSpecifier: Expression | undefined): string {
  return moduleSpecifier && isStringLiteral(moduleSpecifier) ? moduleSpecifier.text : "";
}

/** `[local name, imported name]` */
function clauseNames({ name, namedBindings }: ImportClause): Array<[string, string]> {
  const named = namedBindings && isNamedImports(namedBindings) ? [...namedBindings.elements] : [];
  return [
    ...(name ? [[name.text, "default"] as [string, string]] : []),
    ...named.map((element): [string, string] => [element.name.text, (element.propertyName ?? element.name).text]),
  ];
}

function importedNames(statement: Statement): Array<[string, ModuleName]> {
  if (!isImportDeclaration(statement) || !statement.importClause) return [];
  const specifier = specifierOf(statement.moduleSpecifier);
  return clauseNames(statement.importClause).map(([local, name]) => [local, { specifier, name }]);
}

/** The names of `export { list }`, without those that `type` makes no values. */
function listedNames({ exportClause, isTypeOnly, moduleSpecifier }: ExportDeclaration): Array<[string, string | ModuleName]> {
  const elements = exportClause && isNamedExports(exportClause) ? [...exportClause.elements] : [];
  return elements.filter((element) => !isTypeOnly && !element.isTypeOnly).map(({ name, propertyName }) => {
    const source = (propertyName ?? name).text;
    return [name.text, moduleSpecifier ? { specifier: specifierOf(moduleSpecifier), name: source } : source];
  });
}

export function boundNames(name: BindingName): string[] {
  if (isIdentifier(name)) return [name.text];
  return name.elements.flatMap((element) => (isBindingElement(element) && element.name ? boundNames(element.name) : []));
}

const isNamedDeclaration = (statement: Statement): statement is FunctionDeclaration | ClassDeclaration | EnumDeclaration => (
  isFunctionDeclaration(statement) || isClassDeclaration(statement) || isEnumDeclaration(statement)
);

/** The names that a declaration adds to its file. */
export function declaredNames(statement: Statement): string[] {
  if (isVariableStatement(statement)) return statement.declarationList.declarations.flatMap(({ name }) => boundNames(name));
  return isNamedDeclaration(statement) && statement.name ? [statement.name.text] : [];
}

interface StatementScope {
  readonly statements: readonly Statement[];
}

/** The statement of a file or a block that declares a name. */
export function declaringStatement({ statements }: StatementScope, name: string): Statement | undefined {
  return statements.find((statement) => declaredNames(statement).includes(name));
}

/** The value that a variable of a file or a block starts with. */
export function declaredValue(scope: StatementScope, name: string): Expression | undefined {
  const statement = declaringStatement(scope, name);
  const declarations = statement && isVariableStatement(statement) ? [...statement.declarationList.declarations] : [];
  return declarations.find((declaration) => isIdentifier(declaration.name) && declaration.name.text === name)?.initializer;
}

function exportedDeclarations(statement: Statement): Array<[string, string]> {
  if (!hasModifier(statement, SyntaxKind.ExportKeyword)) return [];
  // Other files cannot use the local name of a default export.
  const isDefault = hasModifier(statement, SyntaxKind.DefaultKeyword);
  return declaredNames(statement).map((name) => [isDefault ? "default" : name, name]);
}

/** Whether a statement is `export *` for values. */
export function isStarExport(statement: Statement): statement is ExportDeclaration {
  return isExportDeclaration(statement) && !statement.exportClause && !statement.isTypeOnly;
}

/** `[exported name, source]` of a statement. A string is a local name. */
export function exportedNames(statement: Statement): Array<[string, string | ModuleName]> {
  if (isExportDeclaration(statement)) return listedNames(statement);
  if (isExportAssignment(statement) && isIdentifier(statement.expression)) return [["default", statement.expression.text]];
  return exportedDeclarations(statement);
}

function fileNames({ statements }: SourceFile): FileNames {
  return {
    imports: new Map(statements.flatMap(importedNames)),
    exports: new Map(statements.flatMap(exportedNames)),
    starExports: statements.filter(isStarExport).map(({ moduleSpecifier }) => specifierOf(moduleSpecifier)),
  };
}

/**
 * Finds the file that declares a name through imports and re-exports. A name
 * that the file does not import is taken as one of its own.
 */
export function declarationFinder(
  sourceFiles: ReadonlyMap<string, SourceFile>,
  moduleFile: ModuleFile,
): (used: FileName) => FileName | null {
  const namesByPath = new Map<string, FileNames>();
  const namesOf = (relativePath: string): FileNames | null => {
    const sourceFile = sourceFiles.get(relativePath);
    if (!sourceFile) return null;
    const names = namesByPath.get(relativePath) ?? fileNames(sourceFile);
    namesByPath.set(relativePath, names);
    return names;
  };
  const inModule = (fromPath: string, { specifier, name }: ModuleName, visited: Set<string>): FileName[] => {
    const relativePath = moduleFile(fromPath, specifier);
    return relativePath === null ? [] : exported({ relativePath, name }, visited);
  };
  const starExported = ({ relativePath, name }: FileName, { starExports }: FileNames, visited: Set<string>): FileName[] => (
    // `export *` leaves out the default export.
    name === "default" ? [] : starExports.flatMap((specifier) => inModule(relativePath, { specifier, name }, visited))
  );
  const fromSource = (relativePath: string, source: string | ModuleName, visited: Set<string>): FileName[] => (
    typeof source === "string" ? local({ relativePath, name: source }, visited) : inModule(relativePath, source, visited)
  );
  /** The declarations to which an exported name leads. Files of `export *` can lead to several, and to one of them more than once. */
  const exported = (used: FileName, visited: Set<string>): FileName[] => {
    const { relativePath, name } = used;
    const names = namesOf(relativePath);
    // One search visits a name once: a second visit finds nothing that the first one missed.
    if (!names || visited.has(fileNameKey(used))) return [];
    visited.add(fileNameKey(used));
    const source = names.exports.get(name);
    if (source === undefined) return starExported(used, names, visited);
    return fromSource(relativePath, source, visited);
  };
  const local = (used: FileName, visited: Set<string>): FileName[] => {
    const imported = namesOf(used.relativePath)?.imports.get(used.name);
    return imported ? inModule(used.relativePath, imported, visited) : [used];
  };
  /** By module file and exported name. Inside a search the visited names can hide an answer, so only whole searches are kept. */
  const foundByExport = new Map<string, FileName | null>();
  const searched = (target: FileName): FileName | null => {
    const key = fileNameKey(target);
    const known = foundByExport.get(key);
    if (known !== undefined) return known;
    const [first, ...others] = new Map(exported(target, new Set()).map((found) => [fileNameKey(found), found])).values();
    // No module exports a name for which its files of `export *` have different declarations.
    const declaration = first && others.length === 0 ? first : null;
    foundByExport.set(key, declaration);
    return declaration;
  };
  return (used) => {
    const imported = namesOf(used.relativePath)?.imports.get(used.name);
    if (!imported) return used;
    const relativePath = moduleFile(used.relativePath, imported.specifier);
    return relativePath === null ? null : searched({ relativePath, name: imported.name });
  };
}
