import path from "node:path";
import { runInNewContext } from "node:vm";
import { isConfigOf, loadedConfigs, TSR_CONFIG_FILE } from "./config-files";
import { isWithinRoot, mapWithConcurrency, normalizeRelative, readJson, readUtf8 } from "./fs";
import { ASTRO_COMPILER_VERSION, fileBaseCandidates } from "./imports";
import { sourcePosition, sourceSpan } from "./source-positions";
import { readPlaceConfig, tanStackPlaces, withoutPlaces, type PlaceConfig, type StatedPlace, type TanStackPlaces } from "./tanstack-route-config";
import { ROUTER_PACKAGES, START_PACKAGES } from "./tanstack-packages";
import { mayMakeRouter, readPluginSettings, readRouterOptions, type PluginSettings, type RouterOptions } from "./tanstack-plugin-settings";
import {
  readExportedTanStackRoute,
  readVirtualRouteConfigs,
  scanCertainComments,
  type ExportedTanStackRoute,
  type VirtualRouteConfigReference,
} from "./tanstack-route-source";
import type { VirtualRouteSource } from "./tanstack-virtual-routes";
import { TYPESCRIPT_SOURCE_EXTENSIONS } from "./typescript-compiler";
import { compareUtf8, type Evidence } from "./types";
import { owningPackage, type PackageRecord, type Workspace } from "./workspace";

export interface NextRouterPlace {
  kind: "app" | "pages";
  /** Directories from the project root to the router, and from there to the file. */
  root: string;
  directories: readonly string[];
}

/** A file that a framework finds among its routes. */
export interface RouteFile {
  framework: "next" | "astro" | "tanstack-router" | "tanstack-start";
  relativeFile: string;
}

export interface RouteEntry extends RouteFile {
  pattern: string;
  routeId?: string;
  /**
   * Route ID under which a file takes part in the TanStack route tree. A record
   * of a generated tree has none.
   */
  treeRouteId?: string;
  /** The same ID with the brackets that escape a character in the path of the file. */
  escapedRouteId?: string;
  /** The variable that holds the route that a TanStack file exports. */
  routeVariable?: string;
  /** The URL of a TanStack file route without the base path. */
  url?: string;
  /** Whether nothing but its path says that the file is a route. */
  isGuess?: boolean;
  /** Route ID of the parent that a generated TanStack route tree registers for this route. */
  generatedParentId?: string;
  /** Where the file sits in a Next.js router. Files at the project root are in none. */
  nextRouter?: NextRouterPlace;
  absoluteFile: string;
  /** The path of a TanStack file route below the routes directory, without `routeFilePrefix`. */
  routePath?: string;
  entryKind: string;
  generated: boolean;
  evidence: Evidence;
}

const TANSTACK_ROOT_ROUTE_ID = "__root__";

export function isTanStackEntry(entry: RouteEntry): boolean {
  return entry.framework.startsWith("tanstack-");
}

/** Whether the entry is a file under a TanStack route directory. The records of a generated tree are not. */
export function isTanStackFileRoute(entry: RouteEntry): boolean {
  return isTanStackEntry(entry) && !entry.generated;
}

function routeTreeRootKey(entry: RouteEntry): string {
  return isTanStackEntry(entry) ? TANSTACK_ROOT_ROUTE_ID : "/";
}

/** The key of an entry in its route tree, or null when the entry takes no part in one. */
function routeTreeKey(entry: RouteEntry): string | null {
  return isTanStackEntry(entry) ? entry.treeRouteId ?? null : entry.pattern;
}

// Entry kinds whose file defines the route itself. Other files that share the
// route (Next layouts, loading/error boundaries, ...) only decorate it, and a
// generated route tree merely restates a route defined elsewhere.
const ROUTE_DEFINITION_ENTRY_KINDS = new Set(["page", "route", "api-route", "endpoint", "file-route"]);

function routeSourceRank(entry: RouteEntry): number {
  if (entry.generated) return 2;
  return ROUTE_DEFINITION_ENTRY_KINDS.has(entry.entryKind) ? 0 : 1;
}

/**
 * Orders the entries that describe one route node so the first is the file
 * recorded as its `source_path`: the defining file before decorating and
 * generated ones, then the repository-relative path. The order depends only on
 * the entries, so every analysis unit picks the same file.
 */
export function compareRouteSource(left: RouteEntry, right: RouteEntry): number {
  return routeSourceRank(left) - routeSourceRank(right) || compareUtf8(left.relativeFile, right.relativeFile);
}

function isTopLevelRouteKey(key: string, root: string): boolean {
  return key === root || key.startsWith(NEXT_SPECIAL_PATTERN_PREFIX);
}

function routeParentKeys(key: string, root: string): string[] {
  if (isTopLevelRouteKey(key, root)) return [];
  const segments = key.split("/").filter(Boolean);
  if (!key.endsWith("/")) segments.pop();
  const parents: string[] = [];
  while (segments.length > 0) {
    parents.push(`/${segments.join("/")}`);
    segments.pop();
  }
  parents.push(root);
  return parents;
}

// Files that only add an option to the route of another file. The generator
// registers them as a route of their own only when that other file is missing.
const TANSTACK_ROUTE_PIECE_SEGMENT = /[/.](?:lazy|component|errorComponent|notFoundComponent|pendingComponent|loader)$/u;

function isTanStackRoutePieceFile(relativeFile: string): boolean {
  const { dir, name } = path.posix.parse(relativeFile);
  return TANSTACK_ROUTE_PIECE_SEGMENT.test(`${dir}/${name}`);
}

const isLazyFile = (relativeFile: string): boolean => /(?:^|[/.])lazy$/u.test(relativeFile.replace(/\.[^.]+$/u, ""));

export function isTanStackRootFile(relativeFile: string): boolean {
  return path.posix.parse(relativeFile).name === "__root";
}

/** Whether the file defines the root of the file routes. A virtual route config can give it any name. */
export function isTanStackRootEntry(entry: RouteEntry): boolean {
  return isTanStackFileRoute(entry) && entry.treeRouteId === TANSTACK_ROOT_ROUTE_ID;
}

/** The path whose names tell the role of a file. */
const namePath = ({ routePath, relativeFile }: RouteEntry): string => routePath ?? relativeFile;

function isTanStackRoutePiece(entry: RouteEntry): boolean {
  return isTanStackEntry(entry) && isTanStackRoutePieceFile(namePath(entry));
}

/** Of the entries with one route ID, the root by name defines the route first, and then the file that creates it. */
function routeDefinitionRank(entry: RouteEntry): number {
  if (isTanStackRootFile(namePath(entry))) return 0;
  if (isTanStackRoutePiece(entry)) return 3;
  return entry.routeVariable === undefined ? 2 : 1;
}

function compareRouteDefinition(left: RouteEntry, right: RouteEntry): number {
  return routeDefinitionRank(left) - routeDefinitionRank(right) || compareRouteSource(left, right);
}

/**
 * The parent of an entry. `none` is the answer for a root and for an entry that
 * takes no part in a route tree. `missing_root` means that no file defines the
 * root that the route would hang from.
 */
export type RouteParent =
  | { status: "none" | "missing_root"; entry: null }
  | { status: "resolved"; entry: RouteEntry };

export interface RouteTree {
  parentOf(entry: RouteEntry): RouteParent;
}

type RouteDefinitions = Map<string, RouteEntry>;

function addRouteDefinition(definitions: RouteDefinitions, entry: RouteEntry): void {
  const key = routeTreeKey(entry);
  if (key === null) return;
  const current = definitions.get(key);
  if (current === undefined || compareRouteDefinition(entry, current) < 0) definitions.set(key, entry);
}

function routeParent(definitions: RouteDefinitions, entry: RouteEntry): RouteParent {
  const ownKey = routeTreeKey(entry);
  const parentKeys = ownKey === null ? [] : routeParentKeys(ownKey, routeTreeRootKey(entry));
  if (parentKeys.length === 0) return { status: "none", entry: null };
  const key = parentKeys.find((candidate) => definitions.has(candidate));
  return key === undefined ? { status: "missing_root", entry: null } : { status: "resolved", entry: definitions.get(key)! };
}

/**
 * Decides the parent of file routes by route ID, never by URL: `_auth`,
 * `(group)/` and the root all have the URL `/`. Pass the entries of the whole
 * repository, because a unit that saw only its own would pick a farther
 * ancestor. `treeOwner` separates the route trees of different packages.
 */
export function buildRouteTree(
  entries: readonly RouteEntry[],
  treeOwner: (entry: RouteEntry) => string,
): RouteTree {
  const definitionsByTree = new Map<string, RouteDefinitions>();
  const definitionsFor = (entry: RouteEntry): RouteDefinitions => {
    const tree = `${treeOwner(entry)}\0${entry.framework}`;
    const definitions = definitionsByTree.get(tree) ?? new Map<string, RouteEntry>();
    definitionsByTree.set(tree, definitions);
    return definitions;
  };
  for (const entry of entries) addRouteDefinition(definitionsFor(entry), entry);
  return {
    parentOf: (entry) => routeParent(definitionsFor(entry), entry),
  };
}

/** Whether a generated route tree registers `parent` as the parent of `child`. */
export function isGeneratedParent(child: RouteEntry, parent: RouteEntry): boolean {
  return child.generatedParentId === routeTreeKey(parent);
}

export interface RouteDrift {
  package: PackageRecord;
  missingFromGenerated: string[];
  onlyGenerated: string[];
  evidence: Evidence[];
}

export interface RouteDiscovery {
  entries: RouteEntry[];
  /** The files below a routes directory of TanStack that are no routes. */
  helpers: RouteFile[];
  drifts: RouteDrift[];
  frameworks: string[];
  configDiagnostics: RouteConfigDiagnostic[];
  virtualRouteSources: readonly VirtualRouteSource[];
  /** The base path of the TanStack routes, by package ID. Only of the packages that the unit reads. */
  tanStackBases: ReadonlyMap<string, string>;
}

export interface RouteConfigDiagnostic {
  severity: "info" | "warning" | "error";
  code: string;
  message: string;
  path: string;
}

interface VirtualRouteConfig {
  file: string;
  references: VirtualRouteConfigReference[];
}

interface StaticRouteConfig {
  nextBasePath: string;
  astroBasePath: string;
  tanstackBasePath: string;
  nextPageExtensions: readonly string[];
  astroPageRoots: string[];
  tanstackRouteRoots: string[];
  tanstackFileNames: RouteFileNames;
  tanstackGeneratedFiles: string[];
  diagnostics: RouteConfigDiagnostic[];
  virtualRouteConfigs: VirtualRouteConfig[];
}

interface RouteFileIndex {
  byDir: Map<string, string[]>;
  sortedDirs: string[];
  generatedRouteTrees: string[];
}

const ROUTE_TREE_GEN_PATTERN = /^routeTree\.gen\.(?:ts|tsx|js|jsx)$/u;

function compareCodeUnits(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function lowerBoundDirectory(sortedDirs: readonly string[], prefix: string): number {
  let low = 0;
  let high = sortedDirs.length;
  while (low < high) {
    const mid = (low + high) >>> 1;
    if (sortedDirs[mid]! < prefix) low = mid + 1;
    else high = mid;
  }
  return low;
}

function buildRouteFileIndex(allFiles: readonly string[]): RouteFileIndex {
  const byDir = new Map<string, string[]>();
  const generatedRouteTrees: string[] = [];
  for (const file of allFiles) {
    const dir = path.dirname(file);
    let bucket = byDir.get(dir);
    if (bucket === undefined) {
      bucket = [];
      byDir.set(dir, bucket);
    }
    bucket.push(file);
    if (ROUTE_TREE_GEN_PATTERN.test(path.basename(file))) generatedRouteTrees.push(file);
  }
  const sortedDirs = [...byDir.keys()].sort(compareCodeUnits);
  return { byDir, sortedDirs, generatedRouteTrees };
}

function collectSubtreeFiles(index: RouteFileIndex, prefix: string, output: string[]): void {
  for (let i = lowerBoundDirectory(index.sortedDirs, prefix); i < index.sortedDirs.length; i += 1) {
    const dir = index.sortedDirs[i]!;
    if (!dir.startsWith(prefix)) break;
    output.push(...index.byDir.get(dir)!);
  }
}

function filesUnderDirectory(index: RouteFileIndex, directory: string): string[] {
  const result: string[] = [];
  const direct = index.byDir.get(directory);
  if (direct !== undefined) result.push(...direct);
  const prefix = directory.endsWith(path.sep) ? directory : `${directory}${path.sep}`;
  collectSubtreeFiles(index, prefix, result);
  return result;
}

const NEXT_APP_FILES = new Set([
  "page",
  "layout",
  "template",
  "loading",
  "error",
  "global-error",
  "not-found",
  "forbidden",
  "unauthorized",
  "global-not-found",
  "default",
  "route",
  "sitemap",
  "robots",
  "manifest",
  "icon",
  "apple-icon",
  "opengraph-image",
  "twitter-image",
]);
// Next's built-in page extensions are JavaScript and TypeScript only. MD/MDX
// become routes only when the project explicitly opts into those suffixes.
const NEXT_PAGE_EXTENSIONS = new Set([".js", ".jsx", ".ts", ".tsx"]);
const DEFAULT_SORTED_NEXT_PAGE_EXTENSIONS = [".tsx", ".jsx", ".js", ".ts"] as const;
const NEXT_ROOT_SPECIAL_FILES = new Set(["proxy", "middleware", "instrumentation"]);
// Next imports these through a module alias, so `pageExtensions` does not apply.
const NEXT_ROOT_SPECIAL_MODULES = new Set(["instrumentation-client", "mdx-components"]);
const MODULE_EXTENSIONS = new Set([".js", ".mjs", ".jsx", ".ts", ".tsx"]);
const NEXT_PAGES_SPECIAL_FILES = new Set(["_app", "_document", "_error"]);
// Files that Next loads by name have no URL, so their pattern is synthetic.
const NEXT_SPECIAL_PATTERN_PREFIX = "/_next/special/";
const ASTRO_PAGE_EXTENSIONS = new Set([".astro", ".md", ".mdx", ".html", ".js", ".ts"]);
const TANSTACK_EXTENSIONS = new Set([".js", ".jsx", ".ts", ".tsx"]);

function literalProperty(source: string, key: string): string | null {
  const expression = new RegExp(`\\b${key}\\s*:\\s*(["'\\x60])([^"'\\x60\\\\]*)\\1`, "u");
  const match = source.match(expression);
  if (!match) return null;
  if (match[1] === "`" && match[2]?.includes("${")) return null;
  return match[2] ?? null;
}

function literalStringArrayProperty(source: string, key: string): string[] | null {
  const body = source.match(new RegExp(`\\b${key}\\s*:\\s*\\[([^\\]]*)\\]`, "u"))?.[1];
  if (body === undefined) return null;
  const matches = [...body.matchAll(/(["'`])([^"'`\\]*)\1/gu)];
  if (matches.some((match) => match[1] === "`" && match[2]?.includes("${"))) return null;
  const values = matches.map((match) => match[2]!).filter(Boolean);
  const remainder = body.replace(/(["'`])([^"'`\\]*)\1/gu, "").replace(/[\s,]/gu, "");
  return remainder === "" ? values : null;
}

function hasProperty(source: string, key: string): boolean {
  return new RegExp(`\\b${key}\\s*:`, "u").test(source);
}

/**
 * Remove comments without changing quoted content. Configuration extraction is
 * intentionally lexical: this keeps commented examples from becoming active
 * settings while avoiding any import or evaluation of project code.
 */
function withoutComments(source: string): string {
  let result = "";
  let quote: "\"" | "'" | "`" | null = null;
  let escaped = false;
  for (let index = 0; index < source.length; index += 1) {
    const current = source[index]!;
    const next = source[index + 1];
    if (quote !== null) {
      result += current;
      if (escaped) escaped = false;
      else if (current === "\\") escaped = true;
      else if (current === quote) quote = null;
      continue;
    }
    if (current === "\"" || current === "'" || current === "`") {
      quote = current;
      result += current;
      continue;
    }
    if (current === "/" && next === "/") {
      result += "  ";
      index += 2;
      while (index < source.length && source[index] !== "\n" && source[index] !== "\r") {
        result += " ";
        index += 1;
      }
      index -= 1;
      continue;
    }
    if (current === "/" && next === "*") {
      result += "  ";
      index += 2;
      while (index < source.length && !(source[index] === "*" && source[index + 1] === "/")) {
        result += source[index] === "\n" || source[index] === "\r" ? source[index] : " ";
        index += 1;
      }
      if (index < source.length) {
        result += "  ";
        index += 1;
      }
      continue;
    }
    result += current;
  }
  return result;
}

function canonicalBasePath(value: string, property: string, relativeFile: string, diagnostics: RouteConfigDiagnostic[]): string {
  if (value.includes("..") || value.includes("?") || value.includes("#")) {
    diagnostics.push({ severity: "warning", code: "web.static_config_unresolved", message: `${property} is not a safe literal URL path`, path: relativeFile });
    return "";
  }
  const base = `/${value}`.replace(/\/{2,}/gu, "/").replace(/\/$/u, "");
  return base === "/" ? "" : base;
}

function withBasePath(basePath: string, pattern: string): string {
  if (!basePath) return pattern;
  return `${basePath}${pattern === "/" ? "" : pattern}` || "/";
}

function safeConfiguredPath(
  workspaceRoot: string,
  packageRoot: string,
  value: string,
  property: string,
  relativeFile: string,
  diagnostics: RouteConfigDiagnostic[],
): string | null {
  const resolved = path.resolve(packageRoot, value);
  if (!isWithinRoot(workspaceRoot, resolved)) {
    diagnostics.push({ severity: "warning", code: "web.static_config_unresolved", message: `${property} escapes the repository and was ignored`, path: relativeFile });
    return null;
  }
  return resolved;
}

const CONFIG_TOOLS = ["next", "astro", "vite", "tanstack", "router"];
/** The tools whose config can set up the plugin of TanStack. */
const TANSTACK_CONFIG_TOOLS = ["vite", "tanstack", "router", "rsbuild", "rspack"];

/** Which files below the routes directory the generator reads. */
interface RouteFileNames {
  prefix: string;
  ignorePrefix: string;
  /** The names that `routeFileIgnorePattern` matches. */
  ignored: ReadonlySet<string>;
}

/** The names that a pattern of the project matches, or null when it is no regular expression or takes too long. */
function matchingNames(pattern: string, names: readonly string[]): ReadonlySet<string> | null {
  try {
    // Only a separate context can stop a pattern that backtracks without an end. It runs this fixed script, and no project code.
    return new Set(runInNewContext("const expression = new RegExp(pattern); names.filter((name) => expression.test(name))", { pattern, names }, { timeout: PATTERN_TIMEOUT_MS }));
  } catch {
    return null;
  }
}

function ignoredNames(settings: TanStackPlaces["literals"], names: readonly string[], diagnostics: RouteConfigDiagnostic[]): ReadonlySet<string> {
  const setting = settings.get("routeFileIgnorePattern");
  if (!setting?.value) return new Set();
  const matching = matchingNames(setting.value, names);
  if (matching) return matching;
  diagnostics.push({ severity: "warning", code: "web.static_config_unresolved", message: "TanStack routeFileIgnorePattern is no regular expression, or takes too long", path: setting.relativeFile });
  return new Set();
}

/** Whether the generator skips a file or a directory with this name because of its first characters. */
function hasIgnoredStart(name: string, ignorePrefix: string): boolean {
  return [".", ignorePrefix].some((start) => start !== "" && name.startsWith(start));
}

/** Whether the generator reads a file or a directory with this name. */
function isRouteFileName(name: string, { prefix, ignorePrefix, ignored }: RouteFileNames): boolean {
  return !hasIgnoredStart(name, ignorePrefix) && name.startsWith(prefix) && !ignored.has(name);
}

const DEFAULT_FILE_NAMES: RouteFileNames = { prefix: "", ignorePrefix: "-", ignored: new Set() };

function hasVirtualSubtree(paths: readonly string[][], fileNames: RouteFileNames): boolean {
  return paths.some((names) => isVirtualSubtreeFile(names.at(-1)!) && names.every((name) => isRouteFileName(name, fileNames)));
}

/** The settings that say which files are routes. They do not count for the files that a virtual tree names, so a package with one has the defaults. */
function routeFileNames(settings: TanStackPlaces["literals"], paths: readonly string[][], hasVirtualConfig: boolean, diagnostics: RouteConfigDiagnostic[]): RouteFileNames {
  if (hasVirtualConfig) return DEFAULT_FILE_NAMES;
  const settingOr = (name: "routeFilePrefix" | "routeFileIgnorePrefix", unset: string): string => (settings.get(name) ?? { value: unset }).value;
  const prefix = settingOr("routeFilePrefix", DEFAULT_FILE_NAMES.prefix);
  const ignorePrefix = settingOr("routeFileIgnorePrefix", DEFAULT_FILE_NAMES.ignorePrefix);
  const fileNames = { prefix, ignorePrefix, ignored: ignoredNames(settings, [...new Set(paths.flat())], diagnostics) };
  return hasVirtualSubtree(paths, fileNames) ? DEFAULT_FILE_NAMES : fileNames;
}

const PATTERN_TIMEOUT_MS = 1_000;

interface TsrConfig {
  places: PlaceConfig;
  virtualRoutes: VirtualRouteConfig;
}

/** The `tsr.config.json` of a package with TanStack. */
function tsrConfigFile(record: PackageRecord, fileIndex: RouteFileIndex): string | null {
  const file = path.join(record.absolutePath, TSR_CONFIG_FILE);
  return tanStackDependency(record) && fileIndex.byDir.get(record.absolutePath)?.includes(file) ? file : null;
}

function tsrVirtualRoutes(config: string | null | undefined): VirtualRouteConfigReference[] {
  if (config === undefined) return [];
  return [config === null ? { kind: "unreadable" } : { kind: "path", path: config }];
}

async function readTsrConfig(file: string, workspaceRoot: string, diagnostics: RouteConfigDiagnostic[]): Promise<TsrConfig | null> {
  const relativeFile = normalizeRelative(path.relative(workspaceRoot, file));
  const settings = await readJson(workspaceRoot, file);
  if (settings === null) {
    diagnostics.push({ severity: "error", code: "web.config_read_failed", message: `${TSR_CONFIG_FILE} is no readable JSON object; the default routes directory was assumed`, path: relativeFile });
    return null;
  }
  const settingOf = (name: string): string | null | undefined => {
    const value = settings[name];
    return value === undefined || typeof value === "string" ? value : null;
  };
  return { places: readPlaceConfig(relativeFile, { isCalled: false, isStart: false, has: () => false, stringOf: settingOf }), virtualRoutes: { file, references: tsrVirtualRoutes(settingOf("virtualRouteConfig")) } };
}

function unreadOptions({ hasUnread }: PluginSettings, relativeFile: string): RouteConfigDiagnostic[] {
  return hasUnread ? [{ severity: "warning", code: "web.static_config_unresolved", message: "Some options of the TanStack plugin could not be read from this file", path: relativeFile }] : [];
}

/** The places from all configs of a package. A module that calls the plugin has the last word, and one that does not the first. */
function configuredPlaces(tsr: PlaceConfig | undefined, modules: readonly PlaceConfig[], record: PackageRecord, workspaceRoot: string, diagnostics: RouteConfigDiagnostic[]): Record<"routes" | "generated", string | null> & { literals: TanStackPlaces["literals"] } {
  const starts = modules.filter(({ isStart }) => isStart);
  const settings = tsr ? [tsr] : [];
  const routers = [...modules.filter(({ isCalled }) => !isCalled), ...settings, ...modules.filter(({ isCalled }) => isCalled)];
  // Start has its own places, and reads only the other settings of `tsr.config.json`.
  const places = tanStackPlaces(starts.length > 0 ? [...settings.map(withoutPlaces), ...starts] : routers);
  for (const { name, relativeFile } of places.unread) {
    diagnostics.push({ severity: "warning", code: "web.static_config_unresolved", message: `TanStack ${name} is not a static string literal`, path: relativeFile });
  }
  const resolvePlace = (place: StatedPlace | null): string | null => {
    if (!place) return null;
    const { name, value, relativeFile, target } = place;
    const resolved = safeConfiguredPath(workspaceRoot, record.absolutePath, target, name, relativeFile, diagnostics);
    if (resolved) diagnostics.push({ severity: "info", code: "web.static_config_literal_applied", message: `Applied static TanStack ${name}=${value}`, path: relativeFile });
    return resolved;
  };
  return { routes: resolvePlace(places.routes), generated: resolvePlace(places.generatedTree), literals: places.literals };
}

/** With `disableTypes` the generator writes a `.js` file in place of the `.ts` file that the setting names. */
function generatedTreeFile(fileIndex: RouteFileIndex, stated: string): string {
  const script = stated.replace(/\.tsx?$/u, ".js");
  const files = fileIndex.byDir.get(path.dirname(stated)) ?? [];
  return !files.includes(stated) && files.includes(script) ? script : stated;
}

/** The files below the routes directories, as the names on their paths. */
function pathsBelow(routeRoots: readonly string[], fileIndex: RouteFileIndex): string[][] {
  return routeRoots.flatMap((routeRoot) => filesUnderDirectory(fileIndex, routeRoot).flatMap((file) => {
    const names = relativeUnder(routeRoot, file);
    return names ? [names] : [];
  }));
}

async function staticRouteConfig(record: PackageRecord, fileIndex: RouteFileIndex, workspaceRoot: string): Promise<StaticRouteConfig> {
  const diagnostics: RouteConfigDiagnostic[] = [];
  let nextBasePath = "";
  let astroBasePath = "";
  let tanstackBasePath = "";
  let nextPageExtensions: Set<string> | null = null;
  let astroPageRoots = [path.join(record.absolutePath, "src", "pages")];
  const virtualRouteConfigs: VirtualRouteConfig[] = [];
  const plugins: PluginSettings[] = [];
  const tools = tanStackDependency(record) ? [...CONFIG_TOOLS, ...TANSTACK_CONFIG_TOOLS] : CONFIG_TOOLS;
  const configs = (fileIndex.byDir.get(record.absolutePath) ?? []).filter((file) => isConfigOf(file, tools));
  const tsrFile = tsrConfigFile(record, fileIndex);
  const stated = tsrFile === null ? null : await readTsrConfig(tsrFile, workspaceRoot, diagnostics);
  const placeConfigs: PlaceConfig[] = [];
  for (const file of loadedConfigs(configs).sort()) {
    const rawSource = await readUtf8(workspaceRoot, file);
    const relativeFile = normalizeRelative(path.relative(workspaceRoot, file));
    if (rawSource === null) {
      diagnostics.push({
        severity: "error",
        code: "web.config_read_failed",
        message: "Framework configuration could not be read within the repository boundary; defaults were not assumed complete",
        path: relativeFile,
      });
      continue;
    }
    const source = withoutComments(rawSource);
    const name = path.basename(file);
    for (const runtimeProperty of ["webpack", "integrations", "plugins", "adapter"]) {
      if (hasProperty(source, runtimeProperty)) {
        diagnostics.push({
          severity: "warning",
          code: "web.static_config_runtime_ignored",
          message: `${runtimeProperty} requires project code evaluation and was not interpreted in safe mode`,
          path: relativeFile,
        });
      }
    }
    if (name.startsWith("next.config.")) {
      const configuredBase = literalProperty(source, "basePath");
      if (configuredBase !== null) {
        nextBasePath = canonicalBasePath(configuredBase, "basePath", relativeFile, diagnostics);
        diagnostics.push({ severity: "info", code: "web.static_config_literal_applied", message: `Applied static Next.js basePath=${nextBasePath || "/"}`, path: relativeFile });
      } else if (hasProperty(source, "basePath")) diagnostics.push({ severity: "warning", code: "web.static_config_unresolved", message: "Next.js basePath is not a static string literal", path: relativeFile });
      const extensions = literalStringArrayProperty(source, "pageExtensions");
      if (extensions !== null) {
        nextPageExtensions = new Set(extensions.map((extension) => extension.startsWith(".") ? extension : `.${extension}`));
        diagnostics.push({ severity: "info", code: "web.static_config_literal_applied", message: `Applied static Next.js pageExtensions=${[...nextPageExtensions].sort().join(",")}`, path: relativeFile });
      } else if (hasProperty(source, "pageExtensions")) diagnostics.push({ severity: "warning", code: "web.static_config_unresolved", message: "Next.js pageExtensions is not a static string array", path: relativeFile });
    }
    if (name.startsWith("astro.config.")) {
      const configuredBase = literalProperty(source, "base");
      if (configuredBase !== null) {
        astroBasePath = canonicalBasePath(configuredBase, "base", relativeFile, diagnostics);
        diagnostics.push({ severity: "info", code: "web.static_config_literal_applied", message: `Applied static Astro base=${astroBasePath || "/"}`, path: relativeFile });
      } else if (hasProperty(source, "base")) diagnostics.push({ severity: "warning", code: "web.static_config_unresolved", message: "Astro base is not a static string literal", path: relativeFile });
      const srcDir = literalProperty(source, "srcDir");
      if (srcDir !== null) {
        const configured = safeConfiguredPath(workspaceRoot, record.absolutePath, srcDir, "srcDir", relativeFile, diagnostics);
        if (configured) {
          astroPageRoots = [path.join(configured, "pages")];
          diagnostics.push({ severity: "info", code: "web.static_config_literal_applied", message: `Applied static Astro srcDir=${srcDir}`, path: relativeFile });
        }
      } else if (hasProperty(source, "srcDir")) diagnostics.push({ severity: "warning", code: "web.static_config_unresolved", message: "Astro srcDir is not a static string literal", path: relativeFile });
    }
    if (isConfigOf(name, TANSTACK_CONFIG_TOOLS)) {
      const plugin = readPluginSettings(rawSource);
      virtualRouteConfigs.push({ file, references: readVirtualRouteConfigs(rawSource) });
      plugins.push(plugin);
      const configuredBase = literalProperty(source, "basepath") ?? literalProperty(source, "basePath");
      if (configuredBase !== null) {
        tanstackBasePath = canonicalBasePath(configuredBase, "basepath", relativeFile, diagnostics);
        diagnostics.push({ severity: "info", code: "web.static_config_literal_applied", message: `Applied static TanStack basepath=${tanstackBasePath || "/"}`, path: relativeFile });
      } else if (hasProperty(source, "basepath") || hasProperty(source, "basePath")) diagnostics.push({ severity: "warning", code: "web.static_config_unresolved", message: "TanStack basepath is not a static string literal", path: relativeFile });
      placeConfigs.push(readPlaceConfig(relativeFile, plugin));
      diagnostics.push(...unreadOptions(plugin, relativeFile));
    }
  }
  // The virtual tree that the plugin itself gets replaces that of the file.
  const isTreeOfPlugin = plugins.some(({ has }) => has("virtualRouteConfig")) && virtualRouteConfigs.some(({ references }) => references.length > 0);
  const called = plugins.filter(({ isCalled }) => isCalled);
  const tsr = called.length > 0 && called.every(({ isFunction }) => isFunction) ? null : stated;
  const places = configuredPlaces(tsr?.places, placeConfigs, record, workspaceRoot, diagnostics);
  const tanstackRouteRoots = places.routes ? [places.routes] : [path.join(record.absolutePath, "src", "routes"), path.join(record.absolutePath, "app", "routes")];
  const tanstackGeneratedFiles = places.generated
    ? [generatedTreeFile(fileIndex, places.generated)]
    : fileIndex.generatedRouteTrees.filter((candidate) => isWithinRoot(record.absolutePath, candidate));
  const usedVirtualConfigs = tsr && !isTreeOfPlugin && tsr.virtualRoutes.references.length > 0 ? [tsr.virtualRoutes] : virtualRouteConfigs;
  const isVirtual = usedVirtualConfigs.some(({ references }) => references.length > 0);
  return {
    nextBasePath,
    astroBasePath,
    tanstackBasePath,
    nextPageExtensions: sortedNextPageExtensions(nextPageExtensions),
    astroPageRoots,
    tanstackRouteRoots,
    tanstackFileNames: routeFileNames(places.literals, pathsBelow(tanstackRouteRoots, fileIndex), isVirtual, diagnostics),
    tanstackGeneratedFiles,
    virtualRouteConfigs: usedVirtualConfigs,
    diagnostics,
  };
}

function evidence(relativeFile: string, extractor: string, generated = false, detail?: string): Evidence {
  return {
    kind: generated ? "build" : "source",
    extractor,
    extractor_version: "0.1.0",
    path: relativeFile,
    start_line: 1,
    start_column: 1,
    end_line: 1,
    end_column: 1,
    ...(detail ? { detail } : {}),
  };
}

function normalizePattern(segments: string[]): string {
  const converted: string[] = [];
  for (const raw of segments.filter((segment) => segment !== "" && segment !== ".").flatMap((segment) => segment.split("/"))) {
    if (/^\([^/]+\)$/u.test(raw) || raw.startsWith("@")) continue;
    let segment = raw;
    if (segment.startsWith("(...)")) {
      converted.length = 0;
      segment = segment.slice("(...)".length);
    } else {
      let parentMoves = 0;
      while (segment.startsWith("(..)")) {
        parentMoves += 1;
        segment = segment.slice("(..)".length);
      }
      if (segment.startsWith("(.)")) segment = segment.slice("(.)".length);
      if (parentMoves > 0) converted.splice(Math.max(0, converted.length - parentMoves));
    }
    if (!segment) continue;
    converted.push(segment
      .replace(/\[\[\.\.\.([^\]]+)\]\]/gu, (_match, name: string) => `$${name}*?`)
      .replace(/\[\.\.\.([^\]]+)\]/gu, (_match, name: string) => `$${name}*`)
      .replace(/\[([^\]]+)\]/gu, (_match, name: string) => `$${name}`));
  }
  return converted.length === 0 ? "/" : `/${converted.join("/")}`.replace(/\/{2,}/gu, "/");
}

function relativeUnder(base: string, file: string): string[] | null {
  const relative = path.relative(base, file);
  if (relative.startsWith("..") || path.isAbsolute(relative)) return null;
  return normalizeRelative(relative).split("/");
}

function hasDependency(record: PackageRecord, names: readonly string[]): boolean {
  return names.some((name) => record.dependencies.has(name));
}

function nextStaticMetadataRoute(filename: string): string | null {
  const lower = filename.toLowerCase();
  if (["favicon.ico", "robots.txt", "sitemap.xml", "manifest.json", "manifest.webmanifest"].includes(lower)) return lower;
  return /^(?:icon|apple-icon|opengraph-image|twitter-image)\d*\.(?:jpg|jpeg|png|svg|ico)$/u.test(lower) ? lower : null;
}

function nextCodeMetadataRoute(base: string): string {
  if (base === "robots") return "robots.txt";
  if (base === "sitemap") return "sitemap.xml";
  if (base === "manifest") return "manifest.webmanifest";
  return base;
}

function compareExtensionDescending(left: string, right: string): number {
  return right.length - left.length || compareUtf8(left, right);
}

function sortedNextPageExtensions(configured: Set<string> | null): readonly string[] {
  if (configured === null) return DEFAULT_SORTED_NEXT_PAGE_EXTENSIONS;
  // A compound suffix such as `.page.tsx` must win over `.tsx` when both are
  // configured, otherwise the route stem would incorrectly retain `.page`.
  return [...configured]
    .map((extension) => extension.startsWith(".") ? extension : `.${extension}`)
    .sort(compareExtensionDescending);
}

function nextPageExtension(filename: string, sortedExtensions: readonly string[]): string | null {
  return sortedExtensions.find((extension) => filename.length > extension.length && filename.endsWith(extension)) ?? null;
}

function nextRootSpecialFile(filename: string, sortedPageExtensions: readonly string[]): string | null {
  const extension = nextPageExtension(filename, sortedPageExtensions);
  if (extension === null) return null;
  const base = filename.slice(0, -extension.length);
  return NEXT_ROOT_SPECIAL_FILES.has(base) ? base : null;
}

function nextRootSpecialModule(filename: string): string | null {
  const { name, ext } = path.parse(filename);
  return NEXT_ROOT_SPECIAL_MODULES.has(name) && MODULE_EXTENSIONS.has(ext) ? name : null;
}

function pageRouteSegments(parts: readonly string[], base: string): string[] {
  const directories = parts.slice(0, -1);
  return base === "index" ? directories : [...directories, base];
}

function nextSpecialFileEntry(file: string, root: string, convention: string, nextRouter?: NextRouterPlace): RouteEntry {
  const relativeFile = normalizeRelative(path.relative(root, file));
  return {
    framework: "next",
    pattern: `${NEXT_SPECIAL_PATTERN_PREFIX}${convention}`,
    absoluteFile: file,
    relativeFile,
    entryKind: convention,
    ...(nextRouter === undefined ? {} : { nextRouter }),
    generated: false,
    evidence: evidence(relativeFile, "next-filesystem-routes", false, `convention=${convention};scope=${nextRouter?.kind ?? "root"}-special;url_route=false`),
  };
}

/** The directory that holds the routers. Next reads `src` only when the project root has neither `app` nor `pages`. */
function nextRouterParent(record: PackageRecord, fileIndex: RouteFileIndex): string | undefined {
  return [record.absolutePath, path.join(record.absolutePath, "src")].find((directory) => (
    ["app", "pages"].some((router) => filesUnderDirectory(fileIndex, path.join(directory, router)).length > 0)
  ));
}

function discoverNext(record: PackageRecord, fileIndex: RouteFileIndex, root: string, config: StaticRouteConfig): RouteEntry[] {
  const packageRootFiles = fileIndex.byDir.get(record.absolutePath) ?? [];
  if (!hasDependency(record, ["next"]) && !packageRootFiles.some((file) => /^next\.config\./u.test(path.basename(file)))) return [];
  const entries: RouteEntry[] = [];
  const routerParent = nextRouterParent(record, fileIndex);
  for (const directory of [record.absolutePath, path.join(record.absolutePath, "src")]) {
    const canHoldRootFiles = routerParent === undefined || routerParent === directory;
    for (const file of fileIndex.byDir.get(directory) ?? []) {
      const filename = path.basename(file);
      const convention = nextRootSpecialModule(filename)
        ?? (canHoldRootFiles ? nextRootSpecialFile(filename, config.nextPageExtensions) : null);
      if (convention !== null) entries.push(nextSpecialFileEntry(file, root, convention));
    }
  }
  for (const routerRoot of [path.join(record.absolutePath, "app"), path.join(record.absolutePath, "src", "app")]) {
    const appRoot = normalizeRelative(path.relative(root, routerRoot));
    for (const file of filesUnderDirectory(fileIndex, routerRoot)) {
      const parts = relativeUnder(routerRoot, file);
      if (!parts || parts.length === 0) continue;
      // Next App Router private folders opt the whole subtree out of routing;
      // dropping only the private segment would incorrectly expose its page.
      if (parts.slice(0, -1).some((segment) => segment.startsWith("_"))) continue;
      const filename = parts.at(-1)!;
      const staticMetadata = nextStaticMetadataRoute(filename);
      const extension = nextPageExtension(filename, config.nextPageExtensions);
      const base = extension === null ? filename : filename.slice(0, -extension.length);
      if (!staticMetadata && (extension === null || !NEXT_APP_FILES.has(base))) continue;
      const routeSegments = parts.slice(0, -1);
      if (staticMetadata) routeSegments.push(staticMetadata);
      else if (["sitemap", "robots", "manifest", "icon", "apple-icon", "opengraph-image", "twitter-image"].includes(base)) {
        routeSegments.push(nextCodeMetadataRoute(base));
      }
      const relativeFile = normalizeRelative(path.relative(root, file));
      entries.push({
        framework: "next",
        pattern: withBasePath(config.nextBasePath, normalizePattern(routeSegments)),
        absoluteFile: file,
        relativeFile,
        entryKind: staticMetadata ? "static-metadata" : base,
        nextRouter: { kind: "app", root: appRoot, directories: parts.slice(0, -1) },
        generated: false,
        evidence: evidence(relativeFile, "next-filesystem-routes", false, `convention=${staticMetadata ?? base};basePath=${config.nextBasePath || "/"}`),
      });
    }
  }
  for (const routerRoot of [path.join(record.absolutePath, "pages"), path.join(record.absolutePath, "src", "pages")]) {
    const pagesRoot = normalizeRelative(path.relative(root, routerRoot));
    for (const file of filesUnderDirectory(fileIndex, routerRoot)) {
      const parts = relativeUnder(routerRoot, file);
      if (!parts || parts.length === 0) continue;
      const filename = parts.at(-1)!;
      const extension = nextPageExtension(filename, config.nextPageExtensions);
      if (extension === null) continue;
      const base = filename.slice(0, -extension.length);
      const routeSegments = pageRouteSegments(parts, base);
      // `_app.tsx` and `_app/index.tsx` are the same special file.
      if (routeSegments.length === 1 && NEXT_PAGES_SPECIAL_FILES.has(routeSegments[0]!)) {
        entries.push(nextSpecialFileEntry(file, root, routeSegments[0]!, { kind: "pages", root: pagesRoot, directories: [] }));
        continue;
      }
      if (base.startsWith("_")) continue;
      const relativeFile = normalizeRelative(path.relative(root, file));
      entries.push({
        framework: "next",
        pattern: withBasePath(config.nextBasePath, normalizePattern(routeSegments)),
        absoluteFile: file,
        relativeFile,
        entryKind: routeSegments[0] === "api" ? "api-route" : "page",
        nextRouter: { kind: "pages", root: pagesRoot, directories: parts.slice(0, -1) },
        generated: false,
        evidence: evidence(relativeFile, "next-filesystem-routes", false, `router=pages;basePath=${config.nextBasePath || "/"}`),
      });
    }
  }
  return entries;
}

function discoverAstro(record: PackageRecord, fileIndex: RouteFileIndex, root: string, config: StaticRouteConfig): RouteEntry[] {
  const packageRootFiles = fileIndex.byDir.get(record.absolutePath) ?? [];
  if (!hasDependency(record, ["astro"]) && !packageRootFiles.some((file) => /^astro\.config\./u.test(path.basename(file)))) return [];
  const entries: RouteEntry[] = [];
  for (const pagesRoot of config.astroPageRoots) {
    for (const file of filesUnderDirectory(fileIndex, pagesRoot)) {
      const parts = relativeUnder(pagesRoot, file);
      if (!parts || parts.length === 0) continue;
      const extension = path.extname(parts.at(-1)!);
      if (!ASTRO_PAGE_EXTENSIONS.has(extension)) continue;
      const base = path.basename(parts.at(-1)!, extension);
      if (base.startsWith("_")) continue;
      const routeSegments = pageRouteSegments(parts, base);
      const relativeFile = normalizeRelative(path.relative(root, file));
      entries.push({
        framework: "astro",
        pattern: withBasePath(config.astroBasePath, normalizePattern(routeSegments)),
        absoluteFile: file,
        relativeFile,
        entryKind: extension === ".js" || extension === ".ts" ? "endpoint" : "page",
        generated: false,
        evidence: evidence(relativeFile, "astro-filesystem-routes", false, `${extension === ".astro" ? `frontmatter=astro-compiler-${ASTRO_COMPILER_VERSION};` : ""}base=${config.astroBasePath || "/"}`),
      });
    }
  }
  return entries;
}

/** `createRoute` names its own parent, and an API route has none. */
const UNNESTED_FACTORIES: ReadonlySet<string> = new Set(["createRoute", "createAPIFileRoute"]);

function exportedRouteId(route: ExportedTanStackRoute, pathRouteId: string): string | undefined {
  // A root can have any file name, because virtual routes choose it.
  if (UNNESTED_FACTORIES.has(route.factory)) return undefined;
  if (/rootRoute/iu.test(route.factory)) return TANSTACK_ROOT_ROUTE_ID;
  return route.literal?.value.startsWith("/") ? route.literal.value : pathRouteId;
}

/** A file that the generator fills when it is empty. The other split files stay as they are. */
const isScaffolded = (routePath: string): boolean => !isTanStackRoutePieceFile(routePath) || isLazyFile(routePath);

/** The scanner can misread a regular expression and miss this export. Only simple values can come before it in the declaration, and in a list it can be the old name of another export. The generator counts a type too. */
const ROUTE_EXPORT = /^export\s+(?:const|let|var)\s+(?:[^;(){}"'`/\n]*,\s*)?(?:Server|API)?Route\s*(?::[^=;]*)?=(?![=>])|^export\s*\{[^}]*\b(?:Server|API)?Route\b(?!\s+as\b)[^}]*\}(?!\s*from)/gmu;

function mentionsRouteExport(source: string, relativeFile: string): boolean {
  return outsideComments([...source.matchAll(ROUTE_EXPORT)].map(({ index }) => ({ startOffset: index })), source, relativeFile).length > 0;
}

/** Whether a file is no route, because it exports none. The generator leaves it out too, also `posts.component.tsx`. */
function isRouteless(routePath: string, source: string): boolean {
  if (isTanStackRootFile(routePath)) return false;
  return source === "" ? !isScaffolded(routePath) : !mentionsRouteExport(source, routePath);
}

/** The `treeRouteId` of a file under a route directory. `stated` is the first ID that its text seems to give. */
function tanstackTreeRouteId(
  pathRouteId: string,
  routePath: string,
  route: ExportedTanStackRoute | null | undefined,
  stated: string | undefined,
): string | undefined {
  if (isTanStackRootFile(routePath)) return TANSTACK_ROOT_ROUTE_ID;
  if (route) return exportedRouteId(route, pathRouteId);
  // The scanner can misread a regular expression and miss an export, so a literal is enough.
  return stated ?? pathRouteId;
}

/** The route ID that the TanStack generator derives from a file path with its default tokens, with the brackets that escape a character. */
function escapedRouteId(parts: string[]): string {
  const filename = parts.at(-1)!;
  const stem = path.basename(filename, path.extname(filename));
  // Brackets escape a dot or a token: `sitemap[.]xml` is one segment.
  const id = [...parts.slice(0, -1), stem]
    .map((part) => `/${part.split(/(?<!\[)\.(?!\])/u).join("/")}`)
    .join("")
    .replace(TANSTACK_ROUTE_PIECE_SEGMENT, "")
    .replace(/\/route$/u, "")
    .replace(/\/index$/u, "/");
  return id || "/";
}

function withoutBrackets(escapedId: string): string {
  return escapedId.replace(/\[([^\]]*)\]/gu, "$1");
}

/** `[_]under` and `[_under]`, whose underscore is a part of the URL. */
const LITERAL_START = /^\[_(?:\]|[^[\]]*\]$)/u;
/** `blog[_]` and `[blog_]`. */
const LITERAL_END = /(?:\[_\]|^\[[^[\]]*_\])$/u;

/** The pathless layouts that a route leaves: `_auth` for the ID `/_auth_/public`. An escaped underscore leaves none. */
export function brokenOutLayouts({ treeRouteId = "", escapedRouteId = treeRouteId }: RouteEntry): string[] {
  const escaped = escapedRouteId.split("/");
  return treeRouteId.split("/")
    .filter((segment, index) => index > 0 && /^_.+_$/u.test(segment) && !LITERAL_START.test(escaped[index]!) && !LITERAL_END.test(escaped[index]!))
    .map((segment) => segment.slice(0, -1));
}

function isPathlessSegment(segment: string, escaped: string): boolean {
  return /^(?:_.*|\(.*\))$/u.test(segment) && !LITERAL_START.test(escaped);
}

/** Whether a file route has the URL of its parent, as `/_layout` and `/(group)` do. */
export function isPathlessFileRoute({ treeRouteId = "", escapedRouteId = treeRouteId }: RouteEntry): boolean {
  const last = (routeId: string): string => routeId.split("/").at(-1)!;
  return isPathlessSegment(last(treeRouteId), last(escapedRouteId));
}

/** The part of the URL that a segment of a route ID stands for. A pathless layout and a group have none. */
function urlSegment(segment: string, escaped: string): string {
  if (isPathlessSegment(segment, escaped)) return "";
  return LITERAL_END.test(escaped) ? segment : segment.replace(/_$/u, "");
}

/** The URL of a file route. The escaped route ID, which comes from the file path, shows underscores without a meaning. */
export function tanStackRouteUrl(routeId: string, escapedId = routeId): string {
  const escaped = escapedId.split("/");
  const pattern = normalizePattern(routeId.split("/").map((segment, index) => urlSegment(segment, escaped[index]!)));
  return pattern !== "/" && routeId.endsWith("/") ? `${pattern}/` : pattern;
}

interface LiteralRoute {
  pattern: string;
  startOffset: number;
  evidence: Evidence;
}

function literalGeneratedRoutes(source: string, relativeFile: string): LiteralRoute[] {
  const result: LiteralRoute[] = [];
  function add(startOffset: number, endOffset: number, pattern: string, detail: string): void {
    if (!pattern.startsWith("/")) return;
    const span = sourceSpan(source, startOffset, endOffset);
    result.push({
      pattern: pattern === "" ? "/" : pattern,
      startOffset,
      evidence: {
        kind: "build",
        extractor: "tanstack-generated-route-tree",
        extractor_version: "0.1.0",
        path: relativeFile,
        ...span,
        detail,
      },
    });
  }
  const routeLiteral = /(?:createFileRoute|createLazyFileRoute)\s*\(\s*(["'`])([^"'`\\]*)\1/gu;
  for (const match of source.matchAll(routeLiteral)) {
    if (match.index === undefined || !match[2]) continue;
    const valueOffset = match[0].lastIndexOf(match[2]);
    add(match.index + valueOffset, match.index + valueOffset + match[2].length, match[2], "source_route_literal");
  }
  const fullPathLiteral = /\bfullPath\s*:\s*(["'`])([^"'`\\]*)\1/gu;
  for (const match of source.matchAll(fullPathLiteral)) {
    if (match.index === undefined || !match[2]) continue;
    const valueOffset = match[0].lastIndexOf(match[2]);
    add(match.index + valueOffset, match.index + valueOffset + match[2].length, match[2], "generated_full_path");
  }
  return result;
}

/** The places in a source that are in no comment. */
function outsideComments<Place extends { startOffset: number }>(places: Place[], source: string, relativeFile: string): Place[] {
  const comments = places.length === 0 ? [] : scanCertainComments(source, path.extname(relativeFile) !== ".ts");
  return places.filter(({ startOffset }) => !comments.some(({ start, end }) => start < startOffset && startOffset < end));
}

/**
 * The routes that a file under a route directory states by a literal. One that
 * exports a route is that route alone, although a helper in it can state other
 * IDs. In any other file, each literal outside the comments counts.
 */
function literalSourceRoutes(source: string, relativeFile: string, route: ExportedTanStackRoute | null | undefined): LiteralRoute[] {
  const stated = literalGeneratedRoutes(source, relativeFile).filter((item) => item.evidence.detail === "source_route_literal");
  if (route) return stated.filter(({ startOffset }) => startOffset === route.literal?.startOffset);
  return outsideComments(stated, source, relativeFile);
}

/**
 * Parent route IDs that a generated route tree registers, by child route ID.
 * A record names its parent by variable: `AuthRoute` is the route whose
 * `preLoaderRoute` is `AuthRouteImport`, and older generators used one name for
 * both.
 */
function generatedParentIds(source: string): Map<string, string> {
  const variables = { preLoaderRoute: [] as Array<[string, string]>, parentRoute: [] as Array<[string, string]> };
  let routeId = "";
  const recordParts = /(["'`])([^"'`\\]*)\1\s*:\s*\{|\b(preLoaderRoute|parentRoute)\s*:\s*typeof\s+([\p{ID_Continue}$]+)/gu;
  for (const [, , recordKey, field, variable] of source.matchAll(recordParts)) {
    if (recordKey !== undefined) routeId = recordKey;
    else variables[field as keyof typeof variables].push([routeId, variable!]);
  }
  const idByVariable = new Map([
    ["rootRoute", TANSTACK_ROOT_ROUTE_ID],
    ["rootRouteImport", TANSTACK_ROOT_ROUTE_ID],
    ["rootServerRouteImport", TANSTACK_ROOT_ROUTE_ID],
    ...variables.preLoaderRoute.map(([id, variable]) => [variable, id] as const),
  ]);
  // `ServerFileRoutesByPath` follows, and can restate a route for its server half under another parent,
  // because its tree has server routes only. The first record of a route wins.
  return new Map(variables.parentRoute.toReversed().flatMap(([childId, variable]) => {
    const parentId = idByVariable.get(variable) ?? idByVariable.get(`${variable}Import`);
    return parentId === undefined ? [] : [[childId, parentId] as const];
  }));
}

export type TanStackFramework = "tanstack-router" | "tanstack-start";

/** The TanStack framework that a package declares as a dependency. Start contains Router, so it wins. */
export function tanStackDependency(record: PackageRecord): TanStackFramework | null {
  if (hasDependency(record, START_PACKAGES)) return "tanstack-start";
  return hasDependency(record, ROUTER_PACKAGES) ? "tanstack-router" : null;
}

const VIRTUAL_SUBTREE_FILE = /__virtual\.[mc]?[jt]s$/u;

/** Whether the file only places the routes of its directory. Each of these files states its route ID. */
function isVirtualSubtreeFile(file: string): boolean {
  return VIRTUAL_SUBTREE_FILE.test(path.basename(file));
}

function repositoryModule(fileIndex: RouteFileIndex, target: string): string | null {
  // A declaration file states no value, and the compiler has no AST of a JSON file.
  const candidates = fileBaseCandidates(target, true, false).filter((file) => /(?<!\.d)\.[cm]?[jt]sx?$/u.test(file));
  return candidates.find((file) => fileIndex.byDir.get(path.dirname(file))?.includes(file)) ?? null;
}

const UNREADABLE_TREE = { file: null, tree: { exportNames: [] } };

/** The file that holds the tree of a config, with the place of the tree in it. */
function virtualRouteModule(
  reference: Exclude<VirtualRouteConfigReference, { kind: "unreadable" }>,
  config: string,
  record: PackageRecord,
  fileIndex: RouteFileIndex,
): { file: string | null; tree: VirtualRouteSource["tree"] } {
  if (reference.kind === "inline") return { file: config, tree: { valueStart: reference.valueStart } };
  if (reference.kind === "path") {
    // The generator prefers the export `routes`.
    return { file: repositoryModule(fileIndex, path.resolve(record.absolutePath, reference.path)), tree: { exportNames: ["routes", "default"] } };
  }
  const file = reference.specifier.startsWith(".")
    ? repositoryModule(fileIndex, path.resolve(path.dirname(config), reference.specifier))
    : null;
  return { file, tree: { exportNames: [reference.exportName] } };
}

interface VirtualRouteDiscovery {
  sources: VirtualRouteSource[];
  diagnostics: RouteConfigDiagnostic[];
}

/** Another package is another analysis unit, which does not rerun when a config of this one changes. */
function isPackageFile(file: string | null, record: PackageRecord, workspace: Workspace): file is string {
  return file !== null && owningPackage(workspace, file) === record;
}

function configuredVirtualRoutes(
  { file: configFile, references }: VirtualRouteConfig,
  record: PackageRecord,
  fileIndex: RouteFileIndex,
  workspace: Workspace,
  config: StaticRouteConfig,
): VirtualRouteDiscovery {
  const relative = (file: string): string => normalizeRelative(path.relative(workspace.root, file));
  const modules = references.map((reference) => (
    reference.kind === "unreadable" ? UNREADABLE_TREE : virtualRouteModule(reference, configFile, record, fileIndex)
  ));
  const routesDirectories = config.tanstackRouteRoots.map(relative);
  const sources = modules.flatMap(({ file, tree }) => (isPackageFile(file, record, workspace)
    ? [{ relativePath: relative(file), tree, routesDirectories }]
    : []));
  const diagnostics: RouteConfigDiagnostic[] = sources.length === modules.length ? [] : [{
    severity: "warning",
    code: "web.static_config_unresolved",
    message: "TanStack virtualRouteConfig does not name a file of this package",
    path: relative(configFile),
  }];
  return { sources, diagnostics };
}

/** Finds the files that hold virtual routes. Units of a Start package do not read its configs, so only Router has them. */
function discoverVirtualRoutes(
  record: PackageRecord,
  fileIndex: RouteFileIndex,
  workspace: Workspace,
  config: StaticRouteConfig,
): VirtualRouteDiscovery {
  const configs = tanStackDependency(record) === "tanstack-router" ? config.virtualRouteConfigs : [];
  const configured = configs.map((virtualConfig) => configuredVirtualRoutes(virtualConfig, record, fileIndex, workspace, config));
  return {
    sources: configured.flatMap(({ sources }) => sources),
    diagnostics: configured.flatMap(({ diagnostics }) => diagnostics),
  };
}

interface TanStackDiscovery {
  entries: RouteEntry[];
  helpers: RouteFile[];
  drift: RouteDrift | null;
}

async function discoverTanStack(record: PackageRecord, fileIndex: RouteFileIndex, workspace: Workspace, config: StaticRouteConfig): Promise<TanStackDiscovery> {
  const { root } = workspace;
  const framework = tanStackDependency(record);
  if (framework === null) return { entries: [], helpers: [], drift: null };
  const entries: RouteEntry[] = [];
  const helpers: RouteFile[] = [];
  const staticPatterns = new Set<string>();
  const generatedPatterns = new Set<string>();
  const staticEvidence = new Map<string, Evidence>();
  const generatedEvidence = new Map<string, Evidence>();
  const parentIds = new Map<string, string>();
  // A generated tree and a route corroborate each other only within one package. Another
  // package can repeat the IDs, and is another analysis unit, which does not rerun with this one.
  const isOwned = (file: string): boolean => owningPackage(workspace, file) === record;
  const routeRoots = config.tanstackRouteRoots;
  const candidateFiles = new Set<string>();
  for (const routeRoot of routeRoots) {
    for (const file of filesUnderDirectory(fileIndex, routeRoot)) if (!isVirtualSubtreeFile(file)) candidateFiles.add(file);
  }
  for (const file of candidateFiles) {
    if (!TANSTACK_EXTENSIONS.has(path.extname(file))) continue;
    if (path.basename(file) === "routeTree.gen.ts" || path.basename(file) === "routeTree.gen.tsx") continue;
    const rootMatch = routeRoots.map((routeRoot) => relativeUnder(routeRoot, file)).find((parts) => parts !== null);
    if (!rootMatch) continue;
    const relativeFile = normalizeRelative(path.relative(root, file));
    if (!rootMatch.every((name) => isRouteFileName(name, config.tanstackFileNames))) {
      helpers.push({ framework, relativeFile });
      continue;
    }
    const parts = rootMatch.map((name) => name.replaceAll(config.tanstackFileNames.prefix, ""));
    const routePath = parts.join("/");
    const escapedId = escapedRouteId(parts);
    const pathRouteId = withoutBrackets(escapedId);
    const source = await readUtf8(root, file);
    const exported = source === null ? undefined : readExportedTanStackRoute(source, path.extname(file) !== ".ts");
    const explicit = source === null ? [] : literalSourceRoutes(source, relativeFile, exported);
    if (source !== null && exported === null && explicit.length === 0 && isRouteless(routePath, source)) {
      helpers.push({ framework, relativeFile });
      continue;
    }
    const patterns = explicit.length > 0 ? explicit : [{ pattern: pathRouteId, evidence: evidence(relativeFile, "tanstack-filesystem-routes") }];
    const treeRouteId = tanstackTreeRouteId(pathRouteId, routePath, exported, explicit[0]?.pattern);
    for (const item of patterns) {
      const routeId = item.evidence.detail === "source_route_literal" ? item.pattern : undefined;
      const url = tanStackRouteUrl(item.pattern, item.pattern === pathRouteId ? escapedId : undefined);
      const routeEvidence = item.evidence.kind === "build"
        ? { ...item.evidence, kind: "source" as const, extractor: "tanstack-file-route-literal" }
        : item.evidence;
      entries.push({
        framework,
        pattern: withBasePath(config.tanstackBasePath, url),
        url,
        isGuess: !source,
        ...(routeId === undefined ? {} : { routeId }),
        ...(treeRouteId === undefined ? {} : { treeRouteId }),
        ...(treeRouteId === pathRouteId ? { escapedRouteId: escapedId } : {}),
        ...(exported ? { routeVariable: exported.variable } : {}),
        absoluteFile: file,
        relativeFile,
        routePath,
        entryKind: "file-route",
        generated: false,
        evidence: routeEvidence,
      });
    }
  }
  // The file name gives the URL of a root only when it is `__root`.
  const [rootEntry] = entries.filter((entry) => isTanStackRootEntry(entry) && isOwned(entry.absoluteFile)).sort(compareRouteDefinition);
  if (rootEntry) rootEntry.pattern = withBasePath(config.tanstackBasePath, "/");
  // A generated tree lists no URL for the root.
  for (const { pattern, evidence: routeEvidence } of entries.filter((entry) => !isTanStackRootEntry(entry))) {
    staticPatterns.add(pattern);
    staticEvidence.set(pattern, routeEvidence);
  }
  for (const file of config.tanstackGeneratedFiles) {
    const relativeFile = normalizeRelative(path.relative(root, file));
    const source = await readUtf8(root, file);
    if (source === null) continue;
    if (isOwned(file)) {
      for (const [routeId, parentId] of generatedParentIds(source)) parentIds.set(routeId, parentId);
    }
    for (const item of literalGeneratedRoutes(source, relativeFile).filter((value) => value.evidence.detail === "generated_full_path")) {
      const pattern = withBasePath(config.tanstackBasePath, item.pattern);
      generatedPatterns.add(pattern);
      generatedEvidence.set(pattern, item.evidence);
      entries.push({
        framework,
        pattern,
        absoluteFile: file,
        relativeFile,
        entryKind: "generated-route",
        generated: true,
        evidence: item.evidence,
      });
    }
  }
  for (const entry of entries.filter(({ absoluteFile }) => isOwned(absoluteFile))) {
    const key = routeTreeKey(entry);
    const generatedParentId = key === null ? undefined : parentIds.get(key);
    if (generatedParentId !== undefined) entry.generatedParentId = generatedParentId;
  }
  const missingFromGenerated = [...staticPatterns].filter((pattern) => !generatedPatterns.has(pattern)).sort();
  const onlyGenerated = [...generatedPatterns].filter((pattern) => !staticPatterns.has(pattern)).sort();
  const drift = generatedPatterns.size === 0 ? null : {
    package: record,
    missingFromGenerated,
    onlyGenerated,
    evidence: [
      ...missingFromGenerated.map((pattern) => staticEvidence.get(pattern)),
      ...onlyGenerated.map((pattern) => generatedEvidence.get(pattern)),
    ].filter((item): item is Evidence => item !== undefined),
  };
  return { entries, helpers, drift };
}

const FILE_ROUTE_FACTORIES: ReadonlySet<string> = new Set(["createFileRoute", "createLazyFileRoute"]);

async function isFileRoute(root: string, file: string): Promise<boolean> {
  const source = await readUtf8(root, file);
  if (!source?.includes("FileRoute")) return false;
  return FILE_ROUTE_FACTORIES.has(readExportedTanStackRoute(source, path.extname(file) !== ".ts")?.factory ?? "");
}

/** The files with routers that the app itself does not use, by their path in the package. */
const TRIAL_FILE = /(?:^|\/)(?:__tests__|__mocks__|tests?|e2e)\/|(?:^|\/)test-?utils?\.[^/]+$|\.(?:test|spec|stories)\.[^/]+$/iu;
const ROUTER_READ_CONCURRENCY = 64;

interface RouterSource extends RouterOptions {
  relativeFile: string;
}

async function routersIn(root: string, file: string): Promise<RouterSource[]> {
  const source = await readUtf8(root, file);
  if (!source || !mayMakeRouter(source)) return [];
  const relativeFile = normalizeRelative(path.relative(root, file));
  return readRouterOptions(source, path.extname(file) !== ".ts").map((options) => ({ ...options, relativeFile }));
}

/** The routers that a package makes in its own files. */
async function packageRouters(record: PackageRecord, fileIndex: RouteFileIndex, workspace: Workspace): Promise<RouterSource[]> {
  const files = packageScripts(record, fileIndex, workspace, TYPESCRIPT_SOURCE_EXTENSIONS)
    .filter((file) => !TRIAL_FILE.test(normalizeRelative(path.relative(record.absolutePath, file))));
  return (await mapWithConcurrency(files, ROUTER_READ_CONCURRENCY, (file) => routersIn(workspace.root, file))).flat();
}

const unreadRouterOption = ({ relativeFile }: RouterSource, problem: string): RouteConfigDiagnostic => (
  { severity: "warning", code: "web.static_config_unresolved", message: `TanStack router ${problem}`, path: relativeFile }
);

const appliedRouterBase = ({ relativeFile }: RouterSource, base: string): RouteConfigDiagnostic => (
  { severity: "info", code: "web.static_config_literal_applied", message: `Applied static TanStack basepath=${base || "/"}`, path: relativeFile }
);

/** What is wrong with the base paths of some routers, if anything. */
function routerBaseProblem(routers: readonly RouterSource[], bases: readonly string[]): RouteConfigDiagnostic | null {
  const unread = routers.find(({ basepath }) => basepath === null);
  if (unread) return unreadRouterOption(unread, "basepath is not a static string literal");
  const different = routers[bases.findIndex((base) => base !== bases[0])];
  return different ? unreadRouterOption(different, "basepath differs between the routers of the package") : null;
}

/** The base path that the routers of a package share, or that of its config when they state none. */
function sharedRouterBase(routers: readonly RouterSource[], configured: string, diagnostics: RouteConfigDiagnostic[]): string {
  if (routers.every(({ basepath }) => basepath === undefined)) return configured;
  const bases = routers.map(({ basepath, relativeFile }) => canonicalBasePath(basepath ?? "", "basepath", relativeFile, diagnostics));
  const base = bases[0]!;
  const problem = routerBaseProblem(routers, bases);
  diagnostics.push(problem ?? appliedRouterBase(routers[0]!, base));
  return problem ? "" : base;
}

const isPackageOfUnit = (record: PackageRecord, unitRoot: string | null): boolean => unitRoot === null || record.relativePath === unitRoot;

/** The config with the base path of the router, which is the one that the app uses. That of a config is a guess by its name. */
async function withRouterBase(record: PackageRecord, fileIndex: RouteFileIndex, workspace: Workspace, config: StaticRouteConfig): Promise<StaticRouteConfig> {
  const routers = await packageRouters(record, fileIndex, workspace);
  const diagnostics = [...config.diagnostics, ...routers.filter(({ hasRewrite }) => hasRewrite)
    .map((router) => unreadRouterOption(router, "rewrite changes the URLs in a way that only running it can tell"))];
  return { ...config, tanstackBasePath: sharedRouterBase(routers, config.tanstackBasePath, diagnostics), diagnostics };
}

/** What the configs and the router of a package state. Only the units of a package search it for the router, because that reads all of its files. */
async function routeConfig(record: PackageRecord, fileIndex: RouteFileIndex, workspace: Workspace, unitRoot: string | null): Promise<StaticRouteConfig> {
  const config = await staticRouteConfig(record, fileIndex, workspace.root);
  return tanStackDependency(record) && isPackageOfUnit(record, unitRoot) ? withRouterBase(record, fileIndex, workspace, config) : config;
}

/** The scripts of a package, without those of the packages inside of it. */
function packageScripts(record: PackageRecord, fileIndex: RouteFileIndex, workspace: Workspace, extensions: ReadonlySet<string> = TANSTACK_EXTENSIONS): string[] {
  return filesUnderDirectory(fileIndex, record.absolutePath)
    .filter((file) => extensions.has(path.extname(file)) && owningPackage(workspace, file) === record)
    .sort(compareUtf8);
}

/** Names a file route of a package whose routes directory has none. The directory is then likely another one. */
async function misplacedFileRoute(record: PackageRecord, fileIndex: RouteFileIndex, workspace: Workspace, config: StaticRouteConfig): Promise<RouteConfigDiagnostic[]> {
  if (!tanStackDependency(record)) return [];
  const files = packageScripts(record, fileIndex, workspace)
    // A file there is no route on purpose, such as one with the prefix `-`.
    .filter((file) => !config.tanstackRouteRoots.some((routeRoot) => isWithinRoot(routeRoot, file)));
  const relative = (file: string): string => normalizeRelative(path.relative(workspace.root, file));
  for (const file of files) if (await isFileRoute(workspace.root, file)) return [{
    severity: "warning",
    code: "web.tanstack_routes_outside_directory",
    message: `TanStack file routes were found outside the routes directory of the package (${config.tanstackRouteRoots.map(relative).join(", ")}), so they are no routes of it`,
    path: relative(file),
  }];
  return [];
}

/** A virtual tree can place the files of any directory. That of a Start package is not read. */
function hasVirtualRoutes(record: PackageRecord, { virtualRouteConfigs }: StaticRouteConfig): boolean {
  return tanStackDependency(record) === "tanstack-router" && virtualRouteConfigs.some(({ references }) => references.length > 0);
}

/** Whether a file among the routes is a route. An empty file there and a code route have an entry too. */
function isStatedFileRoute({ treeRouteId, isGuess }: RouteEntry): boolean {
  return treeRouteId !== undefined && !isGuess;
}

/** The search reads all files of a package, so only the units of that package do it. */
async function misplacedFileRoutes(packages: ReadonlyMap<PackageRecord, StaticRouteConfig>, fileIndex: RouteFileIndex, workspace: Workspace, unitRoot: string | null): Promise<RouteConfigDiagnostic[]> {
  const searched = [...packages].filter(([record, config]) => isPackageOfUnit(record, unitRoot) && !hasVirtualRoutes(record, config));
  const diagnostics = await Promise.all(searched.map(([record, config]) => misplacedFileRoute(record, fileIndex, workspace, config)));
  return diagnostics.flat();
}

/** Every unit discovers all routes. `unitRoot` names the package of the unit, or is null for a whole scan. */
export async function discoverRoutes(workspace: Workspace, allFiles: string[], unitRoot: string | null = null): Promise<RouteDiscovery> {
  const entries: RouteEntry[] = [];
  const helpers: RouteFile[] = [];
  const drifts: RouteDrift[] = [];
  const frameworks = new Set<string>();
  const configDiagnostics: RouteConfigDiagnostic[] = [];
  const fileIndex = buildRouteFileIndex(allFiles);
  const virtualRouteSources: VirtualRouteSource[] = [];
  const unplacedPackages = new Map<PackageRecord, StaticRouteConfig>();
  const tanStackBases = new Map<string, string>();
  for (const record of workspace.packages) {
    const config = await routeConfig(record, fileIndex, workspace, unitRoot);
    tanStackBases.set(record.id, withBasePath(config.tanstackBasePath, "/"));
    configDiagnostics.push(...config.diagnostics);
    const next = discoverNext(record, fileIndex, workspace.root, config);
    const astro = discoverAstro(record, fileIndex, workspace.root, config);
    const tanstack = await discoverTanStack(record, fileIndex, workspace, config);
    if (!tanstack.entries.some(isStatedFileRoute)) unplacedPackages.set(record, config);
    const virtual = discoverVirtualRoutes(record, fileIndex, workspace, config);
    configDiagnostics.push(...virtual.diagnostics);
    virtualRouteSources.push(...virtual.sources);
    if (next.length > 0) frameworks.add("next");
    if (astro.length > 0) frameworks.add("astro");
    for (const { framework } of [...tanstack.entries, ...tanstack.helpers]) frameworks.add(framework);
    helpers.push(...tanstack.helpers);
    entries.push(...next, ...astro, ...tanstack.entries);
    if (tanstack.drift && (tanstack.drift.missingFromGenerated.length > 0 || tanstack.drift.onlyGenerated.length > 0)) drifts.push(tanstack.drift);
  }
  configDiagnostics.push(...await misplacedFileRoutes(unplacedPackages, fileIndex, workspace, unitRoot));
  entries.sort((left, right) => compareUtf8(
    `${left.framework}\0${left.pattern}\0${left.relativeFile}`,
    `${right.framework}\0${right.pattern}\0${right.relativeFile}`,
  ));
  configDiagnostics.sort((left, right) => compareUtf8(
    `${left.path}\0${left.code}\0${left.message}`,
    `${right.path}\0${right.code}\0${right.message}`,
  ));
  return { entries, helpers, drifts, frameworks: [...frameworks].sort(), configDiagnostics, virtualRouteSources, tanStackBases };
}
