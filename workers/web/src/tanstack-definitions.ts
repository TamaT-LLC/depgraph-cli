import type { Node, SourceFile } from "typescript/unstable/ast";
import { declaringStatement } from "./tanstack-module-names";
import type { TypeScriptRawDefinition } from "./typescript-semantic";
import { compareUtf8 } from "./types";

export interface DefinitionLookup {
  /** The symbols of a file. */
  definitionsOf(relativePath: string): readonly TypeScriptRawDefinition[];
  /** The definition of a top-level name. A method or an inner function can have the same name. */
  definitionNamed(relativePath: string, name: string): TypeScriptRawDefinition | null;
  /** The top-level class with a name. A class is a type, so it is not among the symbols. */
  classNamed(relativePath: string, name: string): TypeScriptRawDefinition | null;
  /** The definitions around a node, from the inside out. */
  containingDefinitions(relativePath: string, node: Node): TypeScriptRawDefinition[];
}

const lengthOf = ({ startOffset, endOffset }: TypeScriptRawDefinition): number => endOffset - startOffset;

const fromInside = (left: TypeScriptRawDefinition, right: TypeScriptRawDefinition): number => (
  lengthOf(left) - lengthOf(right) || compareUtf8(left.key, right.key)
);

const fromOutside = (left: TypeScriptRawDefinition, right: TypeScriptRawDefinition): number => (
  lengthOf(right) - lengthOf(left) || compareUtf8(left.key, right.key)
);

export function definitionLookup(
  definitions: readonly TypeScriptRawDefinition[],
  sourceFiles: ReadonlyMap<string, SourceFile>,
): DefinitionLookup {
  const inFiles = (found: readonly TypeScriptRawDefinition[]): DefinitionLookup["definitionsOf"] => {
    const byPath = Map.groupBy(found, ({ relativePath }) => relativePath);
    return (relativePath) => byPath.get(relativePath) ?? [];
  };
  const definitionsOf = inFiles(definitions.filter(({ graphKind }) => graphKind === "symbol"));
  const classesOf = inFiles(definitions.filter(({ semanticKind }) => semanticKind === "class"));
  const named = (candidatesOf: DefinitionLookup["definitionsOf"]) => (relativePath: string, name: string): TypeScriptRawDefinition | null => {
    const sourceFile = sourceFiles.get(relativePath);
    const statement = sourceFile && declaringStatement(sourceFile, name);
    if (!statement) return null;
    return candidatesOf(relativePath)
      .filter(({ displayName, startOffset, endOffset }) => displayName === name && startOffset >= statement.pos && endOffset <= statement.end)
      .sort(fromOutside)[0] ?? null;
  };
  const containingDefinitions = (relativePath: string, node: Node): TypeScriptRawDefinition[] => {
    const sourceFile = sourceFiles.get(relativePath);
    if (!sourceFile) return [];
    const start = node.getStart(sourceFile);
    const end = node.getEnd();
    return definitionsOf(relativePath)
      .filter(({ startOffset, endOffset }) => startOffset <= start && endOffset >= end)
      .sort(fromInside);
  };
  return { definitionsOf, definitionNamed: named(definitionsOf), classNamed: named(classesOf), containingDefinitions };
}
