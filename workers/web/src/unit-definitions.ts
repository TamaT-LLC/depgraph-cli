import { appendGroupedItem } from "./semantic-validation-utils";
import type { TypeScriptRawDependencyDelta } from "./typescript-dependencies";
import type { TypeScriptRawCallSource, TypeScriptRawDependencyTarget } from "./typescript-dependency-contract";
import type {
  TypeScriptDefinitionRecords,
  TypeScriptRawDefinition,
  TypeScriptRawDefinitionEndpoint,
  TypeScriptRawDefinitionRelation,
} from "./typescript-semantic";

type Endpoint = TypeScriptRawDefinitionEndpoint | TypeScriptRawDependencyTarget | TypeScriptRawCallSource;

function endpointKeys(endpoints: readonly Endpoint[]): string[] {
  return endpoints.flatMap((endpoint) => (endpoint.kind === "definition" ? [endpoint.key] : []));
}

function dependencyEndpoints({ sites, calls }: TypeScriptRawDependencyDelta): Endpoint[] {
  return [...sites, ...calls].flatMap(({ source, targets }) => [source, ...targets]);
}

/** The relations without which a definition has no place in the graph. */
function isOwnerRelation(relation: TypeScriptRawDefinitionRelation): boolean {
  return relation.kind === "declares" || relation.kind === "instantiates";
}

function ownersByDefinition(relations: readonly TypeScriptRawDefinitionRelation[]): Map<string, string[]> {
  const owners = new Map<string, string[]>();
  for (const { source, target } of relations.filter(isOwnerRelation)) {
    if (source.kind === "definition") appendGroupedItem(owners, target, source.key);
  }
  return owners;
}

function withOwners(keys: Iterable<string>, owners: ReadonlyMap<string, readonly string[]>): Set<string> {
  // A set iterates over the keys that the loop itself adds.
  const reached = new Set(keys);
  for (const key of reached) {
    for (const owner of owners.get(key) ?? []) reached.add(owner);
  }
  return reached;
}

/**
 * The definitions and relations that an analysis unit can emit: those in its
 * own files, the definitions that its dependency sites name, and the owners of
 * both. The compiler context of a unit declares many times more than that, and
 * projecting the unit would drop the rest again.
 *
 * Input order is kept, and `isRequired` adds definitions that the caller must
 * see even if the unit cannot emit them.
 */
export function unitDefinitionRecords(
  { definitions, relations }: TypeScriptDefinitionRecords,
  dependencies: TypeScriptRawDependencyDelta,
  unitPaths: ReadonlySet<string>,
  isRequired: (definition: TypeScriptRawDefinition) => boolean,
): TypeScriptDefinitionRecords {
  const isOwned = (relation: TypeScriptRawDefinitionRelation): boolean => unitPaths.has(relation.evidence.relativePath);
  const owned = relations.filter(isOwned);
  const reached = withOwners([
    ...definitions.filter((definition) => unitPaths.has(definition.relativePath) || isRequired(definition)).map(({ key }) => key),
    ...owned.map(({ target }) => target),
    ...endpointKeys([...owned.map(({ source }) => source), ...dependencyEndpoints(dependencies)]),
  ], ownersByDefinition(relations));
  return {
    definitions: definitions.filter(({ key }) => reached.has(key)),
    relations: relations.filter((relation) => isOwned(relation) || (isOwnerRelation(relation) && reached.has(relation.target))),
  };
}
