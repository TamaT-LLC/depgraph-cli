/** What the hooks of Vite 6 to 8 leave to the observers of TanStack Router and TanStack Start. */

import { createRequire } from "node:module";
import path from "node:path";
import { compareUtf8 } from "./types";

type UnknownRecord = Record<string, unknown>;

interface ViteHookContext {
  meta?: { viteVersion?: unknown };
  environment?: { config?: { root?: string } };
}

/** The version of the Vite that calls a hook. Vite 6 does not tell it, so it comes from the package that the project installed. */
export function viteVersionOf({ meta, environment }: ViteHookContext): unknown {
  return meta?.viteVersion ?? installedViteVersion(environment?.config?.root ?? process.cwd());
}

function installedViteVersion(root: string): unknown {
  try {
    return createRequire(path.join(root, "package.json"))("vite/package.json").version;
  } catch {
    return undefined;
  }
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
 * A virtual module ID without the place of the checkout, which changes with each
 * build. The CommonJS plugin of Rollup makes `\0/repo/node_modules/react/index.js?commonjs-module`.
 */
export function portableVirtualModuleId(id: string, repoRoot: string): string {
  // Vite writes `/` in an ID on Windows too.
  return id.replaceAll(repoRoot, "<repo>").replaceAll(repoRoot.replaceAll("\\", "/"), "<repo>");
}

/**
 * The modules of a build, and what the bundler tells about each. The bundle adds
 * the virtual modules that Rolldown makes while it writes chunks, which
 * `getModuleIds()` leaves out.
 */
export function buildModules(
  ids: readonly unknown[],
  moduleInfo: (id: unknown) => unknown,
  bundle: UnknownRecord,
): Array<[id: unknown, info: unknown]> {
  const added = Object.values(bundle)
    .flatMap((output) => Object.keys(((output as UnknownRecord | null)?.modules ?? {}) as UnknownRecord))
    .filter(isVirtualModuleId);
  return [...ids.map((id): [unknown, unknown] => [id, moduleInfo(id)]), ...added.map((id): [unknown, unknown] => [id, {}])];
}

/**
 * The plugins that a build keeps from a list written as in a Vite configuration.
 * Vite accepts nested lists and falsy values, and leaves out of a build the plugins
 * that `apply` limits to the development server. An `apply` function can do so too.
 */
function buildPlugins(plugins: readonly unknown[]): unknown[] {
  return plugins.flat(Number.POSITIVE_INFINITY).filter(Boolean).filter((plugin) => {
    const { apply } = plugin as UnknownRecord;
    return apply !== "serve" && typeof apply !== "function";
  });
}

/** The names of plugins, or `null` when one has no usable name. */
export function pluginNames(plugins: readonly unknown[]): string[] | null {
  const names = plugins.map((plugin) => (plugin as UnknownRecord | null)?.name);
  const isName = (name: unknown): name is string => typeof name === "string" && /^[^\0-\x1f\x7f]{1,4096}$/u.test(name);
  return names.every(isName) ? names : null;
}

/** The names of the plugins that the project states next to the observer, or `null` when the list is not valid. */
export function statedPluginNames(plugins: readonly unknown[], observer: string, limit: number): string[] | null {
  const names = pluginNames(buildPlugins(plugins));
  if (names === null || names.length > limit) return null;
  return new Set([...names, observer]).size === names.length + 1 ? names : null;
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
