import {
  SyntaxKind,
  isExportAssignment,
  isExportDeclaration,
  isIdentifier,
  isImportDeclaration,
  isNamedExports,
  isNamedImports,
  isStringLiteral,
  isVariableStatement,
  type ExportDeclaration,
  type Expression,
  type ImportClause,
  type SourceFile,
  type Statement,
} from "typescript/unstable/ast";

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

function listedNames({ exportClause, moduleSpecifier }: ExportDeclaration): Array<[string, string | ModuleName]> {
  const elements = exportClause && isNamedExports(exportClause) ? [...exportClause.elements] : [];
  return elements.map(({ name, propertyName }) => {
    const source = (propertyName ?? name).text;
    return [name.text, moduleSpecifier ? { specifier: specifierOf(moduleSpecifier), name: source } : source];
  });
}

function declaredNames(statement: Statement): Array<[string, string]> {
  if (!isVariableStatement(statement) || !statement.modifiers?.some(({ kind }) => kind === SyntaxKind.ExportKeyword)) return [];
  return statement.declarationList.declarations.flatMap(({ name }) => (isIdentifier(name) ? [[name.text, name.text]] : []));
}

/** `[exported name, source]` of a statement. A string is a local name. */
export function exportedNames(statement: Statement): Array<[string, string | ModuleName]> {
  if (isExportDeclaration(statement)) return listedNames(statement);
  if (isExportAssignment(statement) && isIdentifier(statement.expression)) return [["default", statement.expression.text]];
  return declaredNames(statement);
}

function fileNames({ statements }: SourceFile): FileNames {
  return {
    imports: new Map(statements.flatMap(importedNames)),
    exports: new Map(statements.flatMap(exportedNames)),
    starExports: statements
      .filter(isExportDeclaration)
      .filter(({ exportClause }) => !exportClause)
      .map(({ moduleSpecifier }) => specifierOf(moduleSpecifier)),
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
  const inModule = (fromPath: string, { specifier, name }: ModuleName, visited: ReadonlySet<string>): FileName | null => {
    const relativePath = moduleFile(fromPath, specifier);
    return relativePath === null ? null : exported({ relativePath, name }, visited);
  };
  const starExported = ({ relativePath, name }: FileName, { starExports }: FileNames, visited: ReadonlySet<string>): FileName | null => {
    // `export *` leaves out the default export.
    if (name === "default") return null;
    for (const specifier of starExports) {
      const found = inModule(relativePath, { specifier, name }, visited);
      if (found) return found;
    }
    return null;
  };
  const fromSource = (relativePath: string, source: string | ModuleName, visited: ReadonlySet<string>): FileName | null => (
    typeof source === "string" ? local({ relativePath, name: source }, visited) : inModule(relativePath, source, visited)
  );
  const exported = (used: FileName, visited: ReadonlySet<string>): FileName | null => {
    const { relativePath, name } = used;
    const names = namesOf(relativePath);
    if (!names || visited.has(fileNameKey(used))) return null;
    const within = new Set([...visited, fileNameKey(used)]);
    const source = names.exports.get(name);
    if (source === undefined) return starExported(used, names, within);
    return fromSource(relativePath, source, within);
  };
  const local = (used: FileName, visited: ReadonlySet<string>): FileName | null => {
    const imported = namesOf(used.relativePath)?.imports.get(used.name);
    return imported ? inModule(used.relativePath, imported, visited) : used;
  };
  return (used) => local(used, new Set());
}
