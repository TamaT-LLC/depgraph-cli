/** What the hooks of Vite 6 to 8 leave to the observers of TanStack Router and TanStack Start. */

import { compareUtf8 } from "./types";

type UnknownRecord = Record<string, unknown>;

function chunksOf(bundle: UnknownRecord): UnknownRecord[] {
  return (Object.values(bundle) as Array<UnknownRecord | null>).filter((output) => output?.type === "chunk") as UnknownRecord[];
}

/** The files and the external modules that a chunk imports, as the bundler names them. */
export function chunkImports({ imports, dynamicImports }: UnknownRecord): unknown[] {
  return [imports, dynamicImports].flatMap((names) => (Array.isArray(names) ? names : []));
}

/** Whether an import of a chunk is a file of the bundle. The others, such as `react` in a server build, are external. */
function isBundleFile(bundle: UnknownRecord): (name: unknown) => boolean {
  const names = new Set((Object.values(bundle) as Array<UnknownRecord | null>).map((output) => output?.fileName));
  return (name) => names.has(name);
}

/** Observes each output of a bundle, and sorts the results by file name. */
export function observedOutputs<Output extends { file_name: string }>(
  bundle: UnknownRecord,
  observe: (output: unknown, isFile: (name: unknown) => boolean) => Output,
): Output[] {
  const isFile = isBundleFile(bundle);
  return Object.values(bundle)
    .map((output) => observe(output, isFile))
    .sort((left, right) => compareUtf8(left.file_name, right.file_name));
}

/** Rollup and Vite mark the ID of a module that has no file with `\0`. */
export const isVirtualModuleId = (id: string): boolean => id.startsWith("\0") || id.startsWith("virtual:");

/**
 * The modules of a build, and what the bundler tells about each. The bundle adds
 * those that `getModuleIds()` can leave out: the external modules that chunks
 * import, and the virtual modules that Rolldown makes while it writes chunks.
 */
export function buildModules(
  ids: readonly unknown[],
  moduleInfo: (id: unknown) => unknown,
  bundle: UnknownRecord,
): Array<[id: unknown, info: unknown]> {
  const isFile = isBundleFile(bundle);
  const added = chunksOf(bundle).flatMap((chunk) => [
    ...Object.keys((chunk.modules ?? {}) as UnknownRecord).filter(isVirtualModuleId),
    ...chunkImports(chunk).filter((name) => !isFile(name)),
  ]);
  return [...ids.map((id): [unknown, unknown] => [id, moduleInfo(id)]), ...added.map((id): [unknown, unknown] => [id, {}])];
}

/**
 * Whether every plugin that the project states comes before the observer. Vite
 * sorts the plugins by `enforce`, so the order among them can differ.
 */
export function areBeforeObserver(stated: readonly string[], names: readonly string[], observerIndex: number): boolean {
  const before = new Set(names.slice(0, observerIndex));
  return stated.every((name) => before.has(name));
}

type Hook = (this: unknown, ...values: unknown[]) => unknown;

/**
 * Makes each hook of a plugin fail with the first failure of all of them.
 * Rolldown still calls `closeBundle` after a hook failed and shows its error,
 * which would only say that the observation is incomplete.
 */
export function withFirstFailure<Plugin extends object>(plugin: Plugin): Plugin {
  const failures: unknown[] = [];
  const rethrow = (error: unknown): never => {
    failures.push(error);
    throw failures[0];
  };
  const guarded = (hook: Hook): Hook => function guardedHook(...values) {
    if (failures.length > 0) throw failures[0];
    try {
      const result = hook.apply(this, values);
      return result instanceof Promise ? result.catch(rethrow) : result;
    } catch (error) {
      return rethrow(error);
    }
  };
  return Object.fromEntries(Object.entries(plugin).map(([name, value]) => (
    [name, typeof value === "function" ? guarded(value as Hook) : value]
  ))) as Plugin;
}
