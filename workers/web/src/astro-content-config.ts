import path from "node:path";
import {
  isArrayLiteralExpression,
  isCallExpression,
  isIdentifier,
  isVariableStatement,
  NodeFlags,
  type CallExpression,
  type Expression,
  type ObjectLiteralExpression,
  type SourceFile,
} from "typescript/unstable/ast";
import { canExpand, matchesGlobWithCase } from "./glob-imports";
import { isWithinRoot } from "./fs";
import { memoize } from "./memoize";
import type { RouteEntry } from "./routes";
import { declaredValue, declaringStatement, exportedNames } from "./tanstack-module-names";
import { effectiveExpression, effectiveItem, literal, namedImports, withoutTypes } from "./tanstack-ast";
import { asObject } from "./tanstack-start-syntax";
import { lastMajor, type PackageVersions } from "./tanstack-start-version";
import type { PackageRecord } from "./workspace";

/** The files from which an entry of a collection can come, and how the ID of an entry leads to one of them. */
export interface ContentFiles {
  paths: readonly string[];
  /** Null where only running the code tells the ID. */
  hasEntry: ((file: string, id: string) => boolean) | null;
}

/** The files of a collection, or the reason why they are unknown. */
export type CollectionFiles = (collection: string) => ContentFiles | string;

/** In the order in which Astro looks for them. Those in `content` are from before v5. */
const CONFIG_NAMES = ["content.config", "content/config"].flatMap((name) => ["mjs", "js", "mts", "ts"].map((extension) => `${name}.${extension}`));

/** The files that the loaders read, of those in the inventory. */
const CONTENT_EXTENSIONS: ReadonlySet<string> = new Set([".json", ".md", ".mdx", ".yaml", ".yml"]);

/** Whether a path or a pattern names files of other types, such as the `mdoc` of `*.{md,mdoc}`. */
function namesOtherTypes(file: string): boolean {
  const extensions = /\.([^./]*)$/u.exec(file)?.[1]?.split(/[{},]/u) ?? [];
  return extensions.some((extension) => /^\w+$/u.test(extension) && !CONTENT_EXTENSIONS.has(`.${extension.toLowerCase()}`));
}

const isContentFile = (file: string): boolean => CONTENT_EXTENSIONS.has(path.posix.extname(file).toLowerCase());

/** The directory with the `pages` of a route, as `srcDir` can change it. */
const sourceDirectoryOf = (route: string): string => /^(?:(.*?)\/)?pages\//u.exec(route)?.[1] ?? "";

/** The closest package around a package, or itself, that declares Astro. */
function declaringPackage(owner: PackageRecord, packages: readonly PackageRecord[]): PackageRecord | undefined {
  return packages
    .filter(({ absolutePath, dependencies }) => dependencies.has("astro") && isWithinRoot(absolutePath, owner.absolutePath))
    .sort((left, right) => right.absolutePath.length - left.absolutePath.length)[0];
}

/** Whether the version of Astro can take a directory of `src/content` as a collection. v6 dropped it. */
function hasFolderCollections(owner: PackageRecord, { packages, packageVersions }: ContentProjectInput): boolean {
  const declaring = declaringPackage(owner, packages);
  if (declaring === undefined) return false;
  const versions = packageVersions(declaring, "astro").filter((version) => /^v?\d/u.test(version));
  return [...versions, declaring.dependencies.get("astro")!.installRange].some((version) => lastMajor(version) < 6);
}

export interface ContentProject {
  /** The directory of the package, or "" for the root of the repository. */
  root: string;
  sourceDirectory: string;
  configPath: string | null;
  files: readonly string[];
  /** Before v6, `src/content/blog` is the collection `blog` without a loader. */
  hasFolderCollections: boolean;
}

interface ContentProjectInput {
  /** The routes of Astro in the whole repository. */
  entries: readonly RouteEntry[];
  files: readonly string[];
  packages: readonly PackageRecord[];
  owner(entry: RouteEntry): PackageRecord;
  packageVersions: PackageVersions;
}

/** Finds where the package of a page keeps its content collections. */
export function contentProjects(input: ContentProjectInput): (owner: PackageRecord) => ContentProject {
  const { entries, files, owner: ownerOf } = input;
  const fileSet = new Set(files);
  const projects = new Map<PackageRecord, ContentProject>();
  return (owner) => memoize(projects, owner, () => {
    const root = owner.relativePath === "." ? "" : owner.relativePath;
    const route = entries.find((entry) => ownerOf(entry) === owner);
    const sourceDirectory = path.posix.join(root, route ? sourceDirectoryOf(path.posix.relative(root, route.relativeFile)) : "src");
    const configPath = CONFIG_NAMES.map((name) => path.posix.join(sourceDirectory, name)).find((file) => fileSet.has(file)) ?? null;
    return { root, sourceDirectory, configPath, files, hasFolderCollections: hasFolderCollections(owner, input) };
  });
}

/** The value of a `const` of the file. */
function constantValue(name: string, sourceFile: SourceFile): Expression | undefined {
  const statement = declaringStatement(sourceFile, name);
  const isConstant = statement && isVariableStatement(statement) && (statement.declarationList.flags & NodeFlags.Const) !== 0;
  return isConstant ? declaredValue(sourceFile, name) : undefined;
}

/** The value of an expression, also where a `const` of the file holds it. */
function statedValue(expression: Expression | null | undefined, sourceFile: SourceFile): Expression | null {
  if (!expression) return null;
  const value = withoutTypes(expression);
  const stated = isIdentifier(value) ? constantValue(value.text, sourceFile) : value;
  return stated ? withoutTypes(stated) : null;
}

const statedLiteral = (expression: Expression | null | undefined, sourceFile: SourceFile): string | null => literal(statedValue(expression, sourceFile));

const calledName = ({ expression }: CallExpression): string => (isIdentifier(expression) ? expression.text : "");

/** A call of one of the functions that a module exports. */
function importedCall(value: Expression | null, sourceFile: SourceFile, modules: ReadonlySet<string>): { name: string; call: CallExpression } | null {
  if (value === null || !isCallExpression(value)) return null;
  const name = namedImports(sourceFile, modules).get(calledName(value));
  return name === undefined ? null : { name, call: value };
}

const CONFIG_MODULES: ReadonlySet<string> = new Set(["astro:content", "astro/content/config"]);
const LOADER_MODULES: ReadonlySet<string> = new Set(["astro/loaders"]);

const NOT_STATIC_CONFIG = "astro_content_config_not_static";
/** The inventory has no files of the type, so it cannot tell which ones exist. */
const NOT_READ_TYPE = "astro_content_file_type_not_read";
const NOT_STATIC_LOADER = "astro_content_loader_not_static";

function stringsOf(value: Expression | null): string[] | null {
  if (value === null) return null;
  const items = isArrayLiteralExpression(value) ? [...value.elements] : [value];
  const strings = items.map((item) => literal(withoutTypes(item)));
  return strings.every((item) => item !== null) ? strings : null;
}

/** `[^_]` and `[a-z]` are read, but no other brackets, parentheses or escapes. Astro rejects a pattern that leaves the base. */
const isReadablePattern = (pattern: string): boolean => /^(?!!?(?:\.\.)?\/)(?:\[[!^]?[\w.-]+\]|[^\\[(])*$/u.test(pattern) && canExpand(pattern);

const withoutDot = (pattern: string): string => path.posix.normalize(pattern);

/** An exclusion of a directory also excludes what is in it. */
function isExcluded(file: string, exclusions: readonly string[]): boolean {
  return exclusions.some((pattern) => matchesGlobWithCase(file, pattern) || matchesGlobWithCase(file, `${pattern}/**`));
}

/** The name that `github-slugger` gives a part of a path. */
const slugOf = (name: string): string => name.toLowerCase().replace(/[^\p{L}\p{M}\p{N}\p{Pc}\- ]/gu, "").replaceAll(" ", "-");

const withoutExtension = (file: string): string => file.slice(0, file.length - path.posix.extname(file).length);

/** The ID that the `glob` loader gives a file whose data has no `slug`. */
const entryIdOf = (file: string): string => withoutExtension(file).split("/").map(slugOf).join("/").replace(/\/index$/u, "");

/** A path that a config states, from the root of the repository. Null for an absolute path. */
const projectPath = ({ root }: ContentProject, stated: string): string | null => (
  stated.startsWith("/") ? null : path.posix.join(root, stated).replace(/(?<=.)\/$/u, "")
);

function filesBelow(directory: string, files: readonly string[]): string[] {
  const prefix = directory === "." ? "" : `${directory}/`;
  return files.filter((file) => file.startsWith(prefix) && isContentFile(file)).map((file) => file.slice(prefix.length));
}

function globFiles(patterns: readonly string[], base: string, hasOwnIds: boolean, files: readonly string[]): ContentFiles | string {
  if (!patterns.every(isReadablePattern)) return "glob_pattern_unsupported";
  const inclusions = patterns.filter((pattern) => !pattern.startsWith("!")).map(withoutDot);
  if (inclusions.some(namesOtherTypes)) return NOT_READ_TYPE;
  const exclusions = patterns.filter((pattern) => pattern.startsWith("!")).map((pattern) => withoutDot(pattern.slice(1)));
  const matched = filesBelow(base, files)
    .filter((file) => inclusions.some((pattern) => matchesGlobWithCase(file, pattern)) && !isExcluded(file, exclusions));
  return {
    paths: matched.map((file) => path.posix.join(base, file)),
    hasEntry: hasOwnIds ? null : (file, id) => entryIdOf(path.posix.relative(base, file)) === id,
  };
}

/** The `base` of the options, from the root of the repository. */
function globBase(options: ObjectLiteralExpression, sourceFile: SourceFile, project: ContentProject): string | null {
  const isStated = effectiveItem(options, "base") !== undefined;
  const stated = isStated ? statedLiteral(effectiveExpression(options, "base"), sourceFile) : ".";
  return stated === null ? null : projectPath(project, stated);
}

/** `glob({ pattern: "*.md", base: "./src/data/blog" })` */
function globLoaderFiles({ arguments: [argument] }: CallExpression, sourceFile: SourceFile, project: ContentProject): ContentFiles | string {
  const options = asObject(statedValue(argument, sourceFile));
  if (options === null) return NOT_STATIC_LOADER;
  const patterns = stringsOf(statedValue(effectiveExpression(options, "pattern"), sourceFile));
  const base = globBase(options, sourceFile, project);
  if (patterns === null || base === null) return NOT_STATIC_LOADER;
  return globFiles(patterns, base, effectiveItem(options, "generateId") !== undefined, project.files);
}

/** `file("src/data/authors.json")`, where every entry comes from the one file. */
function fileLoaderFiles({ arguments: [argument] }: CallExpression, sourceFile: SourceFile, project: ContentProject): ContentFiles | string {
  const stated = statedLiteral(argument, sourceFile);
  const file = stated === null ? null : projectPath(project, stated);
  if (file === null) return NOT_STATIC_LOADER;
  if (namesOtherTypes(file)) return NOT_READ_TYPE;
  return { paths: project.files.filter((candidate) => candidate === file), hasEntry: () => true };
}

const LOADERS = new Map([["glob", globLoaderFiles], ["file", fileLoaderFiles]]);

function loaderFiles(loader: Expression | null, sourceFile: SourceFile, project: ContentProject): ContentFiles | string {
  const called = importedCall(statedValue(loader, sourceFile), sourceFile, LOADER_MODULES);
  const read = called && LOADERS.get(called.name);
  return read ? read(called.call, sourceFile, project) : NOT_STATIC_LOADER;
}

/** The collection `blog` as all files of `src/content/blog`. */
function folderFiles({ sourceDirectory, files }: ContentProject, collection: string): ContentFiles {
  const directory = path.posix.join(sourceDirectory, "content", collection);
  return {
    paths: filesBelow(directory, files).map((file) => path.posix.join(directory, file)),
    hasEntry: (file, id) => withoutExtension(path.posix.relative(directory, file)) === id,
  };
}

/** The options of a call of `defineCollection`. */
function definitionOptions(definition: Expression | null, sourceFile: SourceFile): ObjectLiteralExpression | null {
  const called = importedCall(statedValue(definition, sourceFile), sourceFile, CONFIG_MODULES);
  return called?.name === "defineCollection" ? asObject(statedValue(called.call.arguments[0], sourceFile)) : null;
}

function definedFiles(definition: Expression | null, sourceFile: SourceFile, project: ContentProject, collection: string): ContentFiles | string {
  const options = definitionOptions(definition, sourceFile);
  if (options === null) return NOT_STATIC_CONFIG;
  if (effectiveItem(options, "loader") !== undefined) return loaderFiles(effectiveExpression(options, "loader"), sourceFile, project);
  return project.hasFolderCollections ? folderFiles(project, collection) : "astro_content_loader_missing";
}

/** What `export const collections` states. */
function exportedCollections(sourceFile: SourceFile): Expression | null {
  const exported = new Map(sourceFile.statements.flatMap(exportedNames)).get("collections");
  return typeof exported === "string" ? declaredValue(sourceFile, exported) ?? null : null;
}

/** Finds the files of a collection from the content config. */
export function collectionFiles(project: ContentProject, sourceFiles: ReadonlyMap<string, SourceFile>): CollectionFiles {
  const undefinedFiles = (collection: string, reason: string): ContentFiles | string => (
    project.hasFolderCollections ? folderFiles(project, collection) : reason
  );
  if (project.configPath === null) return (collection) => undefinedFiles(collection, "astro_content_config_not_found");
  const sourceFile = sourceFiles.get(project.configPath);
  if (sourceFile === undefined) return () => "astro_content_config_unavailable";
  const collections = asObject(statedValue(exportedCollections(sourceFile), sourceFile));
  return (collection) => {
    const item = collections && effectiveItem(collections, collection);
    if (item === null) return NOT_STATIC_CONFIG;
    if (item === undefined) return undefinedFiles(collection, "astro_content_collection_not_defined");
    return definedFiles(effectiveExpression(collections, collection), sourceFile, project, collection);
  };
}
