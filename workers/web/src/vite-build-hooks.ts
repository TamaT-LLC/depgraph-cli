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
export function viteVersionOf(context: ViteHookContext): unknown {
  return context.meta?.viteVersion ?? installedViteVersion(context);
}

function installedViteVersion({ environment }: ViteHookContext): unknown {
  try {
    const root = environment?.config?.root ?? process.cwd();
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

const MAX_STRING = 4_096;

/** A string that is safe to record: not empty, not too long, and without control characters. */
function boundedString(value: unknown): string | null {
  if (typeof value !== "string" || value.length > MAX_STRING) return null;
  return /^[^\0-\x1f\x7f]+$/u.test(value) ? value : null;
}

/** The ID of a module, if it is safe. The leading `\0` of a virtual module is the only control character in it. */
export function boundedModuleId(value: unknown): string | null {
  return typeof value === "string" && boundedString(value.replace(/^\0/u, "")) !== null ? value : null;
}

/** Rollup and Vite mark the ID of a module that has no file with `\0`. */
export const isVirtualModuleId = (id: string): boolean => id.startsWith("\0") || id.startsWith("virtual:");

const NAME_CHARACTER = "[\\p{L}\\p{N}_.~+@-]";

/** Where a path of its own starts: not in the middle of another path, or after a prefix that Vite puts before one. */
const PATH_START = `(?:(?<!${NAME_CHARACTER}|[)\\]])|(?<=/@fs|/@id/__x00__))`;

/** The rest of a path. An ID can hold several paths, as in `/repo/a.js|/repo/b.js` and `/repo/a.css?from=/repo/a.js`. */
const restOfPath = (root: string): string => `((?:(?!${PATH_START}${root})[^\\0:?#&=,;|!"'\`])*)`;

/**
 * A virtual module ID without the place of the checkout, which changes with each
 * build. The CommonJS plugin of Rollup makes `\0/repo/node_modules/react/index.js?commonjs-module`.
 * The place is at the start of a path, so the second `/repo` stays in `/repo/node_modules/repo/index.js`.
 */
export function portableVirtualModuleId(id: string, repoRoot: string): string {
  // Vite writes `/` in an ID on Windows too.
  const root = repoRoot.split(/[\\/]/u).map((part) => part.replace(/[.*+?^${}()|[\]]/gu, "\\$&")).join("[\\\\/]");
  return id.replace(new RegExp(`${root}(?!${NAME_CHARACTER})${restOfPath(root)}`, "gu"), "<repo>$1");
}

/**
 * The modules of a build, and what the bundler tells about each. The bundle adds
 * the virtual modules that Rolldown makes while it writes chunks, which
 * `getModuleIds()` leaves out. The result is `null` when there are more modules than the limit.
 */
export function buildModules(
  ids: readonly unknown[],
  moduleInfo: (id: unknown) => unknown,
  bundle: UnknownRecord,
  limit: number,
): Array<[id: unknown, info: unknown]> | null {
  const known = new Set(ids);
  const added = (Object.values(bundle) as Array<UnknownRecord | null>).flatMap((output) => Object.keys(output?.modules ?? {}).filter(isVirtualModuleId));
  // Several chunks can have the same module.
  const all = [...new Set([...ids, ...added])];
  return all.length > limit ? null : all.map((id) => [id, known.has(id) ? moduleInfo(id) : {}]);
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
  const names = plugins.map((plugin) => boundedString((plugin as UnknownRecord | null)?.name));
  return names.every((name) => name !== null) ? names : null;
}

/** The names of the plugins that the project states next to the observer, or `null` when the list is not valid. */
export function statedPluginNames(plugins: readonly unknown[], observer: string, limit: number): string[] | null {
  const names = pluginNames(buildPlugins(plugins));
  if (names === null || names.length > limit) return null;
  return new Set([...names, observer]).size === names.length + 1 ? names : null;
}

/**
 * The place of the observer among the plugins of a build, or `null` when it is not
 * there once, after every plugin that the project states, or when one of those is
 * there twice. Vite sorts the plugins by `enforce`, so the order among the stated
 * ones can differ.
 */
export function observerIndexAfter(stated: readonly string[], names: readonly string[], observer: string): number | null {
  const index = names.indexOf(observer);
  const isOnce = (name: string): boolean => names.filter((other) => other === name).length === 1;
  return [observer, ...stated].every(isOnce) && stated.every((name) => names.indexOf(name) < index) ? index : null;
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
