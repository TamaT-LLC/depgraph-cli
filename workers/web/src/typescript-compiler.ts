import type { ExternalDeclarationFile } from "./external-declarations";
import type { ChildProcess } from "node:child_process";
import { constants as fsConstants } from "node:fs";
import { access, readFile, readdir, realpath, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { API, type Diagnostic as CompilerDiagnostic, type Program, type Snapshot } from "typescript/unstable/async";
import {
  isJSDocImportTag,
  isStringLiteral,
  ScriptKind,
  SyntaxKind,
  type ExportDeclaration,
  type ImportDeclaration,
  type ImportEqualsDeclaration,
  type Node,
  type SourceFile,
} from "typescript/unstable/ast";
import type { FileSystem, FileSystemEntries } from "typescript/unstable/fs";
import { perSourceFile } from "./memoize";
import { compareUtf8, type TypeScriptProjectSummary } from "./types";
import { NOOP_PROGRESS, type ProgressReporter } from "./progress";
import { NO_SCAN_CACHE, type ScanCache } from "./scan-cache";
import {
  extractTypeScriptRawDefinitionDelta,
  TYPESCRIPT_SEMANTIC_MAX_SOURCE_FILES,
  type TypeScriptRawDefinitionDelta,
} from "./typescript-semantic";
import {
  extractTypeScriptRawDependencyDelta,
  type TypeScriptCallValidationSpan,
  type TypeScriptModuleCallValidationSpan,
  type TypeScriptNonLiteralModuleValidationSpan,
  type TypeScriptRawDependencyDelta,
  type TypeScriptTypeUseValidationSpan,
} from "./typescript-dependencies";

export const TYPESCRIPT_COMPILER_VERSION = ts.version;
const TYPESCRIPT_RELEASE_GATE_VERIFIED = "release-gate-verified";
const TYPESCRIPT_RELEASE_GATE_PENDING = "release-gate-pending";
export const TYPESCRIPT_RELEASE_GATE = process.env.DEPGRAPH_TYPESCRIPT_RELEASE_GATE === TYPESCRIPT_RELEASE_GATE_VERIFIED
  ? TYPESCRIPT_RELEASE_GATE_VERIFIED
  : TYPESCRIPT_RELEASE_GATE_PENDING;
export const TYPESCRIPT_COMPILER_PROFILE_PROPERTIES = Object.freeze({
  bundled_typescript: "true",
  typescript_syntax_compiler: `native-${TYPESCRIPT_COMPILER_VERSION}`,
  typescript_compiler_source: "bundled",
  typescript_compiler_version: TYPESCRIPT_COMPILER_VERSION,
  typescript_compiler_selection: "bundled-only",
  typescript_compiler_fallback: "fail-closed",
  typescript_analysis_mode: "semantic-import-type-call-graph",
  typescript_project_local_policy: "metadata-only",
  typescript_project_local_loaded: "false",
  typescript_typechecker_status: "definition-import-type-call-graph-emitted",
  typescript_project_model_status: "ready",
  typescript_project_config: "worker-neutral-allowlist",
  typescript_module_resolution: "inventory-and-confined-declarations",
  typescript_standard_library_source: "bundled",
  typescript_standard_library_integrity: TYPESCRIPT_RELEASE_GATE === TYPESCRIPT_RELEASE_GATE_VERIFIED
    ? "core-attested-whole-tree"
    : "build-produced-pending-core-attestation",
  typescript_release_gate: TYPESCRIPT_RELEASE_GATE,
  typescript_semantic_graph_emission: "definition-import-type-call-graph-v2",
  typescript_compiler_processes: "1",
  typescript_project_filesystem: "isolated-virtual",
} as const);
const COMPILER_TIMEOUT_MS = 30_000;
const MAX_SEMANTIC_DIAGNOSTICS = 256;
const MAX_DIAGNOSTIC_MESSAGE_CHARS = 2_048;
const MAX_STANDARD_LIBRARY_BYTES = 64 * 1024 * 1024;
const COMPILER_BASENAME = process.platform === "win32" ? "tsc.exe" : "tsc";
declare const __DEPGRAPH_PACKAGED_WORKER__: boolean;
const PACKAGED_WORKER = typeof __DEPGRAPH_PACKAGED_WORKER__ !== "undefined" && __DEPGRAPH_PACKAGED_WORKER__;
const VIRTUAL_ROOT = path.join(path.parse(process.execPath).root, "__depgraph_typescript_project__");
const VIRTUAL_CONFIG = path.join(VIRTUAL_ROOT, "tsconfig.json");
const NEUTRAL_CWD = path.parse(process.execPath).root;

export const TYPESCRIPT_SOURCE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);

export interface TypeScriptSyntaxDiagnostic {
  relativePath: string;
  code: number;
  message: string;
  startOffset: number;
  endOffset: number;
}

export interface TypeScriptSemanticDiagnostic {
  relativePath: string | null;
  code: number;
  message: string;
  startOffset: number;
  endOffset: number;
}

export interface TypeScriptStaticConfig {
  configFiles: number;
  paths: Readonly<Record<string, readonly string[]>>;
  /** User-declared safe path patterns; worker-internal package mappings excluded. */
  pathMappings?: number;
  /** Relative to the repository. */
  rootDirs?: readonly string[];
}

export interface TypeScriptAnalysisOptions {
  /** Confined declaration bytes; context only, never repository definitions or roots. */
  externalDeclarations?: ReadonlyMap<string, ExternalDeclarationFile>;
  /** Contents of imported JSON files by path; they give types, and are never sources or roots. */
  jsonModules?: ReadonlyMap<string, string>;
  /** Files that framework collectors read beside the owned sources: assigned static configs and parent routes. */
  frameworkContextPaths?: ReadonlySet<string>;
  /** Bounded export names needed by framework entrypoints without import sites. */
  moduleExportPaths?: readonly (readonly string[])[];
  /** Source files whose AST/semantic DTOs may be returned to the scanner. */
  sourcePaths?: ReadonlySet<string>;
  /**
   * Source files whose ASTs may be transferred from the native Program.
   * `sourcePaths` remains the ownership boundary for emitted DTOs; this set
   * may also contain context-only declaration targets needed to resolve those
   * DTOs against the same TypeChecker.
   */
  astPaths?: ReadonlySet<string>;
  /** ASTs needed for declarations; other retained ASTs only attest file targets. */
  definitionPaths?: ReadonlySet<string>;
  /** A bounded AST selection could not include every required context target. */
  astSelectionTruncated?: boolean;
  /** Syntax units defer semantic graph extraction to their semantic stage. */
  stage?: "syntax" | "semantic";
  /** Shares project-wide diagnostics between units with the same compiler context. */
  scanCache?: ScanCache;
  /** Leaves the compiler open for the next analysis. Without it the compiler ends with this one. */
  keptCompiler?: KeptCompiler | undefined;
  /** Caller validates the refined dependency delta once after module refinement. */
  deferDependencyValidation?: boolean;
}

/** A compiler process and everything that it can read. */
interface OpenCompiler {
  readonly api: API;
  /** Whether it stays open for the next analysis. */
  readonly stays: boolean;
  files: ReadonlyMap<string, string>;
  index: FileIndex;
  /** The project that is open, built from exactly the current files. */
  snapshot: Snapshot | null;
}

/** Holds the compiler that one analysis left open for the next one. */
export interface KeptCompiler {
  open: OpenCompiler | null;
  /** Read once: it is a part of the worker, not of the repository. */
  standardLibrary?: BundledStandardLibrary;
}

/**
 * A compiler that stays keeps the garbage of earlier projects until its heap
 * has doubled. It collects sooner, because it holds the memory for longer.
 */
const STAYING_COMPILER_ENVIRONMENT = { GOGC: "40" };

/**
 * A parser-confirmed source range whose dependency is erased from runtime
 * JavaScript. `import_type` also covers ImportType nodes attached to JSDoc,
 * which the trivia-skipping dependency tokenizer cannot otherwise observe.
 */
export interface TypeOnlyDependencyRange {
  startOffset: number;
  endOffset: number;
  syntax: "declaration" | "import_type";
}

/** A type-only dependency that is written in a comment: `@import` in JSDoc, or `/// <reference path>`. */
export interface CommentDependency {
  startOffset: number;
  endOffset: number;
  specifier: string;
  syntax: "jsdoc_import" | "reference_path";
}

/**
 * TypeScript codes that report a module or type-declaration file the isolated
 * program could not find. They are counted separately because a missing
 * declaration is an input gap, not a defect in the analysed source.
 */
const MISSING_MODULE_DIAGNOSTIC_CODES: ReadonlySet<number> = new Set([2307, 2688, 2792, 7016]);
/** The module named by a missing-module diagnostic, from its first quoted operand. */
export function missingModuleSpecifier(code: number, message: string): string | null {
  if (!MISSING_MODULE_DIAGNOSTIC_CODES.has(code)) return null;
  return /'([^'\r\n]{1,512})'/u.exec(message)?.[1] ?? null;
}

export class TypeScriptProjectAnalysis extends Map<string, TypeScriptSyntaxDiagnostic[]> {
  readonly semanticSourceFiles = new Map<string, SourceFile>();
  readonly frameworkContextSourceFiles = new Map<string, SourceFile>();
  readonly typeOnlyDependencyRanges = new Map<string, TypeOnlyDependencyRange[]>();
  readonly commentDependencies = new Map<string, CommentDependency[]>();
  readonly importTypeModuleSpans = new Map<string, Array<{ startOffset: number; endOffset: number }>>();
  readonly moduleCallSpans = new Map<string, TypeScriptModuleCallValidationSpan[]>();
  readonly nonLiteralModuleSpans = new Map<string, TypeScriptNonLiteralModuleValidationSpan[]>();
  readonly typeUseSpans = new Map<string, TypeScriptTypeUseValidationSpan[]>();
  readonly callSpans = new Map<string, TypeScriptCallValidationSpan[]>();
  readonly semanticDiagnostics: TypeScriptSemanticDiagnostic[] = [];
  /** True when the scanner's bounded context-target closure was truncated. */
  astSelectionTruncated = false;
  /** Number of ASTs actually requested from the native Program. */
  astRetainedSourceFiles = 0;
  /** UTF-8 source bytes corresponding to the retained AST selection. */
  astRetainedSourceBytes = 0;
  definitionGraph: TypeScriptRawDefinitionDelta = {
    definitions: [],
    relations: [],
    issues: [],
    typeCheckerQueries: 0,
  };
  dependencyGraph: TypeScriptRawDependencyDelta = {
    sites: [],
    calls: [],
    moduleExports: [],
    issues: [],
    typeCheckerQueries: 0,
  };
  project: TypeScriptProjectSummary = {
    status: "ready",
    rootFiles: 0,
    programFiles: 0,
    staticConfigFiles: 0,
    pathMappings: 0,
    standardLibraryFiles: 0,
    typeCheckerQueries: 0,
    semanticDiagnostics: 0,
    emittedSemanticDiagnostics: 0,
    definitionGraphStatus: "ready",
    semanticNodes: 0,
    semanticRelations: 0,
    semanticSites: 0,
    semanticCallSites: 0,
    semanticIssues: 0,
  };
}

interface CompilerConnection {
  onError(listener: (error: Error) => void): { dispose(): void };
  onClose(listener: () => void): { dispose(): void };
  dispose(): void;
}

interface CompilerClientInternals {
  client?: {
    process?: ChildProcess;
    connection?: CompilerConnection;
    close?(): Promise<void>;
  };
}

class CompilerTimeoutError extends Error {}
class CompilerProtocolError extends Error {}

export type TypeScriptProjectFailureReason =
  | "compiler_unavailable"
  | "stdlib_unavailable"
  | "project_count_mismatch"
  | "root_file_mismatch"
  | "unexpected_program_input"
  | "typechecker_smoke_failed"
  | "compiler_timeout"
  | "compiler_protocol_failure";

export class TypeScriptProjectError extends Error {
  readonly reason: TypeScriptProjectFailureReason;
  readonly exitCode: number;

  constructor(reason: TypeScriptProjectFailureReason, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "TypeScriptProjectError";
    this.reason = reason;
    // The supervisor reserves 124 for an adapter's internal time budget.
    this.exitCode = reason === "compiler_timeout" ? 124 : 3;
  }
}

function pathKey(value: string): string {
  const normalized = path.normalize(path.resolve(value));
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

export function isConfinedTypeScriptInputPath(value: string): boolean {
  const portable = value.replaceAll("\\", "/");
  return portable.length > 0
    && !path.posix.isAbsolute(portable)
    && !/^[A-Za-z]:/u.test(portable)
    && !portable.includes("\0")
    && !portable.split("/").some((part) => part === "" || part === "." || part === "..");
}

async function usableCompiler(candidate: string): Promise<string | null> {
  try {
    const resolved = await realpath(candidate);
    if (!(await stat(resolved)).isFile()) return null;
    if (process.platform !== "win32") await access(resolved, fsConstants.X_OK);
    return resolved;
  } catch {
    return null;
  }
}

/** Resolve only build-produced artifacts at fixed paths relative to this file. */
export async function resolveTypeScriptCompiler(): Promise<string> {
  const adjacent = fileURLToPath(new URL(`./typescript/lib/${COMPILER_BASENAME}`, import.meta.url));
  const bundled = await usableCompiler(adjacent);
  if (bundled !== null) return bundled;

  // The release bundle receives this compile-time marker from build.mjs. A
  // relocated or incomplete release must fail here: package resolution could
  // otherwise select node_modules owned by the repository being scanned.
  if (PACKAGED_WORKER) {
    throw new Error(`bundled TypeScript ${TYPESCRIPT_COMPILER_VERSION} compiler is missing next to packaged worker: ${adjacent}`);
  }

  // Source-mode tests and development run only after `pnpm build`; point them
  // explicitly at that verified build artifact. This path is independent of
  // cwd and the scan root and never walks ancestor node_modules directories.
  const developmentArtifact = fileURLToPath(new URL(`../dist/typescript/lib/${COMPILER_BASENAME}`, import.meta.url));
  const developmentCompiler = await usableCompiler(developmentArtifact);
  if (developmentCompiler !== null) return developmentCompiler;
  throw new Error(`bundled TypeScript ${TYPESCRIPT_COMPILER_VERSION} development compiler is unavailable; run pnpm build: ${developmentArtifact}`);
}

interface BundledStandardLibrary {
  files: Map<string, string>;
  root: string;
}

export interface TypeScriptAnalysisTestRuntime {
  compiler?: string;
  standardLibraryRoot?: string;
  timeoutMs?: number;
  /** Lower the source cap to exercise the real compiler boundary with small fixtures. */
  maxDefinitionSourceFiles?: number;
}

export type TypeScriptLifecycleTestMode = "crash" | "protocol-error" | "timeout" | "strict-close";

export interface TypeScriptLifecycleTestResult {
  reason: TypeScriptProjectFailureReason;
  reaped: boolean;
  listenersDisposed: boolean;
}

/**
 * Load only the declaration files shipped beside the already selected native
 * compiler. Release scans reach this point after the core has verified the
 * component's whole-tree digest; source scans use the build-produced copy.
 */
async function loadStandardLibraryEntry(
  root: string,
  rootKey: string,
  name: string,
): Promise<{ resolved: string; size: number; text: string }> {
  const candidate = path.join(root, name);
  const resolved = await realpath(candidate);
  if (pathKey(path.dirname(resolved)) !== rootKey) {
    throw new Error(`bundled TypeScript standard library escaped its component root: ${candidate}`);
  }
  const metadata = await stat(resolved);
  if (!metadata.isFile()) throw new Error(`bundled TypeScript standard library entry is not a file: ${candidate}`);
  const text = await readFile(resolved, "utf8");
  return { resolved, size: metadata.size, text };
}

async function loadBundledStandardLibrary(
  compiler: string,
  standardLibraryRoot = path.dirname(compiler),
): Promise<BundledStandardLibrary> {
  const root = await realpath(standardLibraryRoot);
  const rootKey = pathKey(root);
  const entries = (await readdir(root, { withFileTypes: true }))
    .filter((entry) => /^lib(?:\.[a-z0-9_-]+)*\.d\.ts$/iu.test(entry.name))
    .sort((left, right) => compareUtf8(left.name, right.name));
  if (entries.length === 0) {
    throw new Error(`bundled TypeScript ${TYPESCRIPT_COMPILER_VERSION} standard library is missing beside ${compiler}`);
  }
  for (const entry of entries) {
    if (!entry.isFile() || entry.isSymbolicLink()) {
      throw new Error(`bundled TypeScript standard library entry is not a regular file: ${path.join(root, entry.name)}`);
    }
  }
  const files = new Map<string, string>();
  let totalBytes = 0;
  const batchSize = 32;
  for (let offset = 0; offset < entries.length; offset += batchSize) {
    const batch = entries.slice(offset, offset + batchSize);
    const loaded = await Promise.all(batch.map((entry) => loadStandardLibraryEntry(root, rootKey, entry.name)));
    for (const item of loaded) {
      totalBytes += item.size;
      if (totalBytes > MAX_STANDARD_LIBRARY_BYTES) {
        throw new Error(`bundled TypeScript standard library exceeds ${MAX_STANDARD_LIBRARY_BYTES} bytes`);
      }
      files.set(item.resolved, item.text);
    }
  }
  for (const required of ["lib.esnext.full.d.ts", "lib.es5.d.ts"]) {
    if (![...files.keys()].some((file) => path.basename(file) === required)) {
      throw new Error(`bundled TypeScript standard library is incomplete: ${required} is missing`);
    }
  }
  return { files, root };
}

function addDirectory(
  directories: Map<string, { path: string; files: Set<string>; directories: Set<string> }>,
  directory: string,
): void {
  let current = path.resolve(directory);
  for (;;) {
    const key = pathKey(current);
    if (!directories.has(key)) directories.set(key, { path: current, files: new Set(), directories: new Set() });
    const parent = path.dirname(current);
    if (parent === current) break;
    const parentKey = pathKey(parent);
    if (!directories.has(parentKey)) directories.set(parentKey, { path: parent, files: new Set(), directories: new Set() });
    directories.get(parentKey)!.directories.add(path.basename(current));
    current = parent;
  }
}

async function standardLibraryFor(
  kept: KeptCompiler | undefined,
  load: () => Promise<BundledStandardLibrary>,
): Promise<BundledStandardLibrary> {
  const library = kept?.standardLibrary ?? await load();
  if (kept !== undefined) kept.standardLibrary = library;
  return library;
}

/** The files that the compiler can read, by path key. */
interface FileIndex {
  readonly content: ReadonlyMap<string, string>;
  readonly directories: ReadonlyMap<string, FileSystemEntries>;
}

function indexFiles(files: ReadonlyMap<string, string>): FileIndex {
  const content = new Map<string, string>();
  const directories = new Map<string, { path: string; files: Set<string>; directories: Set<string> }>();
  for (const [file, source] of files) {
    const absolute = path.resolve(file);
    content.set(pathKey(absolute), source);
    const directory = path.dirname(absolute);
    addDirectory(directories, directory);
    directories.get(pathKey(directory))!.files.add(path.basename(absolute));
  }
  const sortedEntries = new Map<string, FileSystemEntries>();
  for (const [key, entry] of directories) {
    sortedEntries.set(key, {
      files: [...entry.files].sort(),
      directories: [...entry.directories].sort(),
    });
  }
  return { content, directories: sortedEntries };
}

/** The client takes each function once, so they look up the current files. */
function virtualFileSystem(current: () => FileIndex): FileSystem {
  const emptyEntries: FileSystemEntries = { files: [], directories: [] };
  return {
    readFile: (fileName): string | null => current().content.get(pathKey(fileName)) ?? null,
    fileExists: (fileName): boolean => current().content.has(pathKey(fileName)),
    directoryExists: (directoryName): boolean => current().directories.has(pathKey(directoryName)),
    getAccessibleEntries: (directoryName): FileSystemEntries => current().directories.get(pathKey(directoryName)) ?? emptyEntries,
    // Returning a value for every request prevents fallback to the native
    // filesystem while retaining the compiler's normal lexical path rules.
    realpath: (fileName): string => path.normalize(path.resolve(fileName)),
  };
}

function neutralEnvironment(original: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const find = (name: string): string | undefined => Object.entries(original)
    .find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1];
  const systemRoot = find("SystemRoot") ?? find("WINDIR");
  const temp = process.platform === "win32" && systemRoot ? path.join(systemRoot, "Temp") : "/tmp";
  const result: NodeJS.ProcessEnv = {
    HOME: temp,
    USERPROFILE: temp,
    TMPDIR: temp,
    TEMP: temp,
    TMP: temp,
    PATH: "",
    LANG: "C",
    LC_ALL: "C",
    NO_COLOR: "1",
  };
  for (const key of ["SystemRoot", "WINDIR", "ComSpec"] as const) {
    const value = find(key);
    if (value !== undefined) result[key] = value;
  }
  return result;
}

function replaceProcessEnvironment(environment: NodeJS.ProcessEnv): void {
  for (const key of Object.keys(process.env)) delete process.env[key];
  for (const [key, value] of Object.entries(environment)) {
    if (value !== undefined) process.env[key] = value;
  }
}

async function withNeutralEnvironment<T>(
  additions: Readonly<Record<string, string>>,
  operation: () => Promise<T>,
): Promise<T> {
  const original = { ...process.env };
  replaceProcessEnvironment({ ...neutralEnvironment(original), ...additions });
  try {
    return await operation();
  } finally {
    replaceProcessEnvironment(original);
  }
}

function flattenDiagnosticMessage(diagnostic: CompilerDiagnostic): string {
  const nested = diagnostic.messageChain?.map(flattenDiagnosticMessage).filter(Boolean) ?? [];
  return [diagnostic.text, ...nested].filter(Boolean).join(" ");
}

function boundedDiagnosticMessage(diagnostic: CompilerDiagnostic, redactions: readonly string[]): string {
  let message = flattenDiagnosticMessage(diagnostic).replace(/[\r\n\t]+/gu, " ");
  for (const value of redactions.filter(Boolean).sort((left, right) => right.length - left.length)) {
    message = message.replaceAll(value, "<trusted-typescript>");
    message = message.replaceAll(value.replaceAll("\\", "/"), "<trusted-typescript>");
  }
  if (message.length <= MAX_DIAGNOSTIC_MESSAGE_CHARS) return message;
  return `${message.slice(0, MAX_DIAGNOSTIC_MESSAGE_CHARS - 1)}…`;
}

function isEntirelyTypeOnlyImport(node: ImportDeclaration): boolean {
  const clause = node.importClause;
  if (clause === undefined) return false;
  if (clause.phaseModifier === SyntaxKind.TypeKeyword) return true;
  if (clause.name !== undefined || clause.namedBindings?.kind !== SyntaxKind.NamedImports) return false;
  return clause.namedBindings.elements.length > 0
    && clause.namedBindings.elements.every((element) => element.isTypeOnly);
}

function isEntirelyTypeOnlyExport(node: ExportDeclaration): boolean {
  if (node.isTypeOnly) return true;
  if (node.exportClause?.kind !== SyntaxKind.NamedExports) return false;
  return node.exportClause.elements.length > 0
    && node.exportClause.elements.every((element) => element.isTypeOnly);
}

function jsDocImportDependency(node: Node): CommentDependency[] {
  if (!isJSDocImportTag(node) || !isStringLiteral(node.moduleSpecifier)) return [];
  const { end, text } = node.moduleSpecifier;
  return [{ startOffset: node.pos, endOffset: end, specifier: text, syntax: "jsdoc_import" }];
}

/** In TypeScript files the tag is only prose. A comment that declares a type can appear in the tree twice. */
function effectiveJSDocImports({ scriptKind }: SourceFile, found: readonly CommentDependency[]): CommentDependency[] {
  if (scriptKind !== ScriptKind.JS && scriptKind !== ScriptKind.JSX) return [];
  return [...new Map(found.map((dependency) => [dependency.startOffset, dependency])).values()];
}

interface SyntaxTypeDependencies {
  ranges: TypeOnlyDependencyRange[];
  jsDocImports: CommentDependency[];
}

function findTypeDependencies(sourceFile: SourceFile): SyntaxTypeDependencies {
  const ranges: TypeOnlyDependencyRange[] = [];
  const jsDocImports: CommentDependency[] = [];
  const visited = new WeakSet<object>();
  const add = (node: Node, syntax: TypeOnlyDependencyRange["syntax"]): void => {
    ranges.push({
      startOffset: Math.max(0, node.pos),
      endOffset: Math.min(sourceFile.text.length, node.end),
      syntax,
    });
  };
  const visit = (node: Node): void => {
    if (visited.has(node)) return;
    visited.add(node);
    jsDocImports.push(...jsDocImportDependency(node));
    if (node.kind === SyntaxKind.ImportType) {
      add(node, "import_type");
    } else if (node.kind === SyntaxKind.ImportDeclaration && isEntirelyTypeOnlyImport(node as ImportDeclaration)) {
      add(node, "declaration");
    } else if (node.kind === SyntaxKind.ImportEqualsDeclaration && (node as ImportEqualsDeclaration).isTypeOnly) {
      add(node, "declaration");
    } else if (node.kind === SyntaxKind.ExportDeclaration && isEntirelyTypeOnlyExport(node as ExportDeclaration)) {
      add(node, "declaration");
    }
    // JSDoc is stored outside the normal child array on several declaration
    // nodes. Visit it explicitly; WeakSet de-duplicates compiler versions that
    // also expose the same nodes through forEachChild.
    for (const jsDoc of node.jsDoc ?? []) visit(jsDoc);
    node.forEachChild((child) => {
      visit(child);
      return undefined;
    });
  };
  visit(sourceFile);
  return { ranges: deduplicateTypeOnlyRanges(ranges), jsDocImports: effectiveJSDocImports(sourceFile, jsDocImports) };
}

const collectTypeDependencies = perSourceFile(findTypeDependencies);

/** A referenced path is relative to its file also when it does not start with a dot. */
function referencedPathSpecifier(fileName: string): string {
  const portable = fileName.replaceAll("\\", "/");
  return /^[./]/u.test(portable) ? portable : `./${portable}`;
}

function referencedPathDependencies(sourceFile: SourceFile): CommentDependency[] {
  return sourceFile.referencedFiles.filter(({ fileName }) => fileName !== "").map(({ pos, end, fileName }) => ({
    startOffset: pos,
    endOffset: end,
    specifier: referencedPathSpecifier(fileName),
    syntax: "reference_path",
  }));
}

function compareTypeOnlyRanges(left: TypeOnlyDependencyRange, right: TypeOnlyDependencyRange): number {
  return left.startOffset - right.startOffset || left.endOffset - right.endOffset || compareUtf8(left.syntax, right.syntax);
}

function deduplicateTypeOnlyRanges(ranges: readonly TypeOnlyDependencyRange[]): TypeOnlyDependencyRange[] {
  const seen = new Set<string>();
  const unique: TypeOnlyDependencyRange[] = [];
  for (const range of ranges) {
    if (range.endOffset <= range.startOffset) continue;
    const key = `${range.startOffset}:${range.endOffset}:${range.syntax}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(range);
  }
  return unique.sort(compareTypeOnlyRanges);
}

function compilerProcess(api: API): ChildProcess | undefined {
  return (api as unknown as CompilerClientInternals).client?.process;
}

async function waitForExit(child: ChildProcess, timeoutMs: number): Promise<boolean> {
  if (child.exitCode !== null || child.signalCode !== null) return true;
  return await new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => {
      child.off("exit", exited);
      resolve(false);
    }, timeoutMs);
    timer.unref();
    const exited = (): void => {
      clearTimeout(timer);
      resolve(true);
    };
    child.once("exit", exited);
  });
}

async function closeCompiler(
  api: API,
  force: boolean,
  retainedChild: ChildProcess | undefined = compilerProcess(api),
): Promise<void> {
  const child = retainedChild;
  if (force) {
    // Reject pending requests and discard queued VFS callbacks while the
    // transport is still alive. Killing first leaves JSON-RPC replies racing
    // writes to a destroyed pipe, which can replace the timeout exit code.
    const client = (api as unknown as CompilerClientInternals).client;
    client?.connection?.dispose();
    // Let rejected operations unwind their snapshot finalizers before close
    // resets the client's connected state; otherwise cleanup can reconnect.
    await new Promise<void>((resolve) => setImmediate(resolve));
    let closeTimer: NodeJS.Timeout | undefined;
    await Promise.race([
      api.close().catch(() => undefined),
      new Promise<void>((resolve) => {
        closeTimer = setTimeout(resolve, 1_000);
      }),
    ]);
    if (closeTimer) clearTimeout(closeTimer);
    await client?.close?.().catch(() => undefined);
    if (child && !(await waitForExit(child, 1_000))) {
      child.kill("SIGKILL");
      if (!(await waitForExit(child, 1_000))) {
        throw new CompilerProtocolError("TypeScript native compiler could not be reaped after forced close");
      }
    }
    // The disposed reader no longer drains stdout. Release any unread pipe
    // data after reaping so failed analysis cannot keep the worker alive.
    child?.stdin?.destroy();
    child?.stdout?.destroy();
    child?.stderr?.destroy();
    return;
  }

  let closeTimer: NodeJS.Timeout | undefined;
  const closeResult = await Promise.race([
    api.close().then(
      () => ({ status: "closed" as const }),
      () => ({ status: "failed" as const }),
    ),
    new Promise<{ status: "timeout" }>((resolve) => {
      closeTimer = setTimeout(() => resolve({ status: "timeout" }), 1_000);
    }),
  ]);
  if (closeTimer) clearTimeout(closeTimer);
  if (closeResult.status !== "closed") {
    child?.kill("SIGKILL");
    if (child) await waitForExit(child, 1_000);
    throw new CompilerProtocolError(`TypeScript native compiler close ${closeResult.status}`);
  }
  if (child && !(await waitForExit(child, 1_000))) {
    child.kill("SIGKILL");
    if (!(await waitForExit(child, 1_000))) {
      child.kill("SIGKILL");
      if (!(await waitForExit(child, 1_000))) {
        throw new CompilerProtocolError("TypeScript native compiler could not be reaped after strict close");
      }
    }
    throw new CompilerProtocolError("TypeScript native compiler did not exit after close");
  }
  if (child && (child.signalCode !== null || child.exitCode !== 0)) {
    throw new CompilerProtocolError("TypeScript native compiler exited unsuccessfully during close");
  }
}

function monitorCompilerLifecycle(api: API): { failure: Promise<never>; stop(): void } {
  const client = (api as unknown as CompilerClientInternals).client;
  let child: ChildProcess | undefined;
  let connection: CompilerConnection | undefined;
  let stopped = false;
  let rejectFailure: (error: CompilerProtocolError) => void = () => undefined;
  const disposables: Array<{ dispose(): void }> = [];
  const failure = new Promise<never>((_resolve, reject) => {
    rejectFailure = reject;
  });
  const childExited = (code: number | null, signal: NodeJS.Signals | null): void => {
    fail(`TypeScript native compiler exited during analysis (code=${code ?? "none"}, signal=${signal ?? "none"})`);
  };
  const childErrored = (): void => {
    fail("TypeScript native compiler process failed during analysis");
  };
  const cleanup = (): void => {
    clearInterval(poll);
    child?.off("exit", childExited);
    child?.off("error", childErrored);
    for (const disposable of disposables.splice(0)) disposable.dispose();
  };
  const fail = (message: string): void => {
    if (stopped) return;
    stopped = true;
    cleanup();
    rejectFailure(new CompilerProtocolError(message));
  };
  const attach = (): void => {
    if (stopped) return;
    if (!child && client?.process) {
      child = client.process;
      if (child.exitCode !== null || child.signalCode !== null) {
        childExited(child.exitCode, child.signalCode);
        return;
      }
      child.once("exit", childExited);
      child.once("error", childErrored);
    }
    if (!connection && client?.connection) {
      connection = client.connection;
      disposables.push(connection.onError(() => fail("TypeScript native compiler protocol failed during analysis")));
      disposables.push(connection.onClose(() => fail("TypeScript native compiler protocol closed during analysis")));
    }
    if (child && connection) clearInterval(poll);
  };
  const poll = setInterval(attach, 2);
  attach();
  return {
    failure,
    stop: () => {
      if (stopped) return;
      stopped = true;
      cleanup();
    },
  };
}

function withTimeout<T>(operation: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new CompilerTimeoutError(`TypeScript native project analysis timed out after ${timeoutMs}ms`)), timeoutMs);
    operation.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

async function runCompilerOperation<T>(
  api: API,
  operation: Promise<T>,
  timeoutMs: number,
  keepOpen = false,
): Promise<T> {
  const lifecycle = monitorCompilerLifecycle(api);
  let retainedChild: ChildProcess | undefined;
  try {
    const result = await withTimeout(Promise.race([operation, lifecycle.failure]), timeoutMs);
    lifecycle.stop();
    if (keepOpen) return result;
    retainedChild = compilerProcess(api);
    await closeCompiler(api, false, retainedChild);
    return result;
  } catch (error) {
    lifecycle.stop();
    void operation.catch(() => undefined);
    retainedChild ??= compilerProcess(api);
    await closeCompiler(api, true, retainedChild);
    throw error;
  }
}

function semanticDiagnostic(
  diagnostic: CompilerDiagnostic,
  sources: ReadonlyMap<string, string>,
  virtualToRelative: ReadonlyMap<string, string>,
  allowedCompilerFiles: ReadonlySet<string>,
  trustedRoot: string,
): TypeScriptSemanticDiagnostic {
  if (!diagnostic.fileName) {
    return {
      relativePath: null,
      code: diagnostic.code,
      message: boundedDiagnosticMessage(diagnostic, [VIRTUAL_ROOT, trustedRoot]),
      startOffset: 0,
      endOffset: 0,
    };
  }
  const fileKey = pathKey(diagnostic.fileName);
  const relativePath = virtualToRelative.get(fileKey) ?? null;
  if (relativePath === null && !allowedCompilerFiles.has(fileKey)) {
    throw new Error(`TypeScript native semantic diagnostic escaped the isolated project: ${diagnostic.fileName}`);
  }
  const source = relativePath === null ? "" : sources.get(relativePath);
  if (source === undefined) throw new Error(`TypeScript semantic input disappeared for ${relativePath}`);
  const startOffset = Math.max(0, Math.min(source.length, diagnostic.pos));
  const endOffset = Math.max(startOffset, Math.min(source.length, diagnostic.end));
  return {
    relativePath,
    code: diagnostic.code,
    message: boundedDiagnosticMessage(diagnostic, [VIRTUAL_ROOT, trustedRoot]),
    startOffset,
    endOffset,
  };
}

function externalDeclarationVirtualPath(relative: string): string {
  // Installed files must never become implicit node_modules lookup candidates.
  // Only owner-correlated, mode-compatible explicit paths can expose them.
  return `__depgraph_declarations__/${relative.split("/").map((part) => part === "node_modules" ? "__packages__" : part).join("/")}`;
}

function compilerPathReplacement(replacement: string, declarations: ReadonlyMap<string, ExternalDeclarationFile> | undefined): string {
  if (declarations?.has(replacement)) return `./${externalDeclarationVirtualPath(replacement)}`;
  return replacement.startsWith(".") ? replacement : `./${replacement}`;
}

function isExternalDeclarationPath(relative: string, sources: ReadonlyMap<string, string>): boolean {
  return isConfinedTypeScriptInputPath(relative) && /\.d\.[cm]?ts$/u.test(relative) && !sources.has(relative);
}

/** The fields of a `package.json` that change how the compiler resolves other imports. */
const MANIFEST_RESOLUTION_FIELDS = ["exports", "imports", "main", "module", "type", "types", "typesVersions", "typings"];

/** An imported `package.json` gives types only, as the compiler does not see the ones that no source imports. */
function jsonModuleText(relative: string, text: string): string {
  if (path.posix.basename(relative) !== "package.json") return text;
  const manifest: unknown = JSON.parse(text);
  if (typeof manifest !== "object" || manifest === null) return text;
  return JSON.stringify(Object.fromEntries(Object.entries(manifest).filter(([field]) => !MANIFEST_RESOLUTION_FIELDS.includes(field))));
}

/** Returns the keys of the files, which the program may contain. */
function addJsonModules(virtualFiles: Map<string, string>, { jsonModules = new Map() }: TypeScriptAnalysisOptions): string[] {
  return [...jsonModules].map(([relative, text]) => {
    if (!isConfinedTypeScriptInputPath(relative) || !relative.endsWith(".json")) throw new Error(`refusing unsafe JSON module input: ${relative}`);
    const file = path.join(VIRTUAL_ROOT, ...relative.split("/"));
    virtualFiles.set(file, jsonModuleText(relative, text));
    return pathKey(file);
  });
}

function addExternalDeclarations(
  virtualFiles: Map<string, string>, sources: ReadonlyMap<string, string>, declarations: ReadonlyMap<string, ExternalDeclarationFile>,
): Map<string, { locator: string; displayName: string }> {
  const externalDeclarationTargets = new Map<string, { locator: string; displayName: string }>();
  for (const [relative, declaration] of declarations) {
    if (!isExternalDeclarationPath(relative, sources)) {
      throw new Error(`refusing unsafe external declaration input: ${relative}`);
    }
    const virtualPath = path.join(VIRTUAL_ROOT, ...externalDeclarationVirtualPath(relative).split("/"));
    if (virtualFiles.has(virtualPath)) throw new Error("external declaration virtual path collision");
    virtualFiles.set(virtualPath, declaration.text);
    externalDeclarationTargets.set(pathKey(virtualPath), { locator: `package:${declaration.locator}`, displayName: declaration.locator });
  }
  return externalDeclarationTargets;
}

function startCompiler(compiler: string, stays: boolean): OpenCompiler {
  const open: OpenCompiler = {
    api: new API({
      cwd: NEUTRAL_CWD,
      fs: virtualFileSystem(() => open.index),
      tsserverPath: compiler,
    }),
    stays,
    files: new Map(),
    index: indexFiles(new Map()),
    snapshot: null,
  };
  return open;
}

/** The first request starts the compiler, which inherits the environment. */
async function firstSnapshot(compiler: OpenCompiler): Promise<Snapshot> {
  return await withNeutralEnvironment(
    compiler.stays ? STAYING_COMPILER_ENVIRONMENT : {},
    () => compiler.api.updateSnapshot({ openProjects: [VIRTUAL_CONFIG] }),
  );
}

async function nextSnapshot(compiler: OpenCompiler, previous: Snapshot, fileChanges: FileChanges): Promise<Snapshot> {
  const next = await compiler.api.updateSnapshot({ openProjects: [VIRTUAL_CONFIG], fileChanges });
  await previous.dispose();
  return next;
}

/**
 * Opens the project that `files` describe. A compiler that is still open keeps
 * what it knows of unchanged files, and the whole project when no file changed.
 */
async function openProject(compiler: OpenCompiler, files: ReadonlyMap<string, string>): Promise<Snapshot> {
  const previous = compiler.snapshot;
  const fileChanges = changedFiles(compiler.files, files);
  if (previous !== null && isUnchanged(fileChanges)) return previous;
  compiler.files = files;
  compiler.index = indexFiles(files);
  compiler.snapshot = await (previous === null
    ? firstSnapshot(compiler)
    : nextSnapshot(compiler, previous, fileChanges));
  return compiler.snapshot;
}

/**
 * Runs an analysis in the compiler that the one before left open, or in a new
 * one. Afterwards the compiler stays open if there is a place to keep it. One
 * that fails is closed.
 */
async function withCompiler(
  compiler: string,
  kept: KeptCompiler | undefined,
  timeoutMs: number,
  analyze: (open: OpenCompiler) => Promise<void>,
): Promise<void> {
  const place = kept ?? { open: null };
  const open = place.open ?? startCompiler(compiler, kept !== undefined);
  place.open = null;
  await runCompilerOperation(open.api, analyze(open), timeoutMs, open.stays);
  place.open = open;
}

type FileChanges = Record<"created" | "changed" | "deleted", string[]>;

function isUnchanged(changes: FileChanges): boolean {
  return Object.values(changes).every((files) => files.length === 0);
}

function changedFiles(
  previous: ReadonlyMap<string, string>,
  current: ReadonlyMap<string, string>,
): FileChanges {
  const files = [...current.keys()];
  return {
    created: files.filter((file) => !previous.has(file)),
    changed: files.filter((file) => previous.has(file) && previous.get(file) !== current.get(file)),
    deleted: [...previous.keys()].filter((file) => !current.has(file)),
  };
}

/** Run one trusted native TypeScript Program and TypeChecker for one scan. */
async function analyzeTypeScriptProjectInner(
  sources: ReadonlyMap<string, string>,
  staticConfig: TypeScriptStaticConfig,
  testRuntime?: TypeScriptAnalysisTestRuntime,
  progress: ProgressReporter = NOOP_PROGRESS,
  options: TypeScriptAnalysisOptions = {},
): Promise<TypeScriptProjectAnalysis> {
  progress.start("typescript_compiler_setup", { source_files: sources.size });
  // Validate the selected compiler even for repositories with no TS/JS
  // sources. The profile must not attest to a bundled, fail-closed compiler
  // that was never resolved.
  const compiler = testRuntime?.compiler ?? await resolveTypeScriptCompiler();
  let standardLibrary: BundledStandardLibrary;
  try {
    standardLibrary = await standardLibraryFor(
      options.keptCompiler,
      () => loadBundledStandardLibrary(compiler, testRuntime?.standardLibraryRoot),
    );
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`bundled TypeScript standard library is unavailable: ${detail}`, { cause: error });
  }
  const result = new TypeScriptProjectAnalysis();

  const virtualFiles = new Map<string, string>();
  const virtualToRelative = new Map<string, string>();
  const configFiles: string[] = [];
  for (const [file, source] of standardLibrary.files) virtualFiles.set(file, source);
  for (const [relativePath, source] of [...sources].sort(([left], [right]) => compareUtf8(left, right))) {
    if (!isConfinedTypeScriptInputPath(relativePath) || !TYPESCRIPT_SOURCE_EXTENSIONS.has(path.extname(relativePath).toLowerCase())) {
      throw new Error(`refusing unsafe or unsupported TypeScript project input path: ${relativePath}`);
    }
    const portable = relativePath.replaceAll("\\", "/");
    const virtualPath = path.join(VIRTUAL_ROOT, ...portable.split("/"));
    virtualFiles.set(virtualPath, source);
    virtualToRelative.set(pathKey(virtualPath), portable);
    configFiles.push(portable);
    result.set(portable, []);
    result.typeOnlyDependencyRanges.set(portable, []);
    result.importTypeModuleSpans.set(portable, []);
    result.moduleCallSpans.set(portable, []);
    result.nonLiteralModuleSpans.set(portable, []);
    result.typeUseSpans.set(portable, []);
    result.callSpans.set(portable, []);
  }
  const externalDeclarationTargets = addExternalDeclarations(virtualFiles, sources, options.externalDeclarations ?? new Map());
  const jsonModuleKeys = addJsonModules(virtualFiles, options);
  const internalRoot = path.join(VIRTUAL_ROOT, "__depgraph_empty_project__.d.ts");
  if (configFiles.length === 0) {
    virtualFiles.set(internalRoot, "declare const __depgraph_empty_project__: unique symbol;\n");
    configFiles.push(path.basename(internalRoot));
  }
  virtualFiles.set(VIRTUAL_CONFIG, `${JSON.stringify({
    compilerOptions: {
      allowJs: true,
      allowImportingTsExtensions: true,
      checkJs: false,
      jsx: "preserve",
      module: "preserve",
      moduleDetection: "force",
      moduleResolution: "bundler",
      noEmit: true,
      // Syntax units only need the native parser for their owned sources.
      // Import resolution and project-wide diagnostics belong to semantic
      // units, which still load the complete isolated compiler context.
      ...(options.stage === "syntax" ? { noResolve: true } : {}),
      paths: Object.fromEntries(Object.entries(staticConfig.paths).map(([pattern, replacements]) => [
        pattern,
        replacements.map((replacement) => compilerPathReplacement(replacement, options.externalDeclarations)),
      ])),
      rootDirs: (staticConfig.rootDirs ?? []).map((directory) => `./${directory}`),
      plugins: [],
      skipLibCheck: true,
      target: "esnext",
      typeRoots: [],
      types: [],
      verbatimModuleSyntax: true,
    },
    files: configFiles,
  })}\n`);

  const standardLibraryKeys = new Set([...standardLibrary.files.keys()].map(pathKey));
  const internalRootKey = pathKey(internalRoot);
  const workerOwnedKeys = new Set([internalRootKey, pathKey(VIRTUAL_CONFIG)]);
  const allowedCompilerFiles = new Set([...standardLibraryKeys, ...workerOwnedKeys, ...externalDeclarationTargets.keys(), ...jsonModuleKeys]);
  const checkTypes = async (program: Program): Promise<TypeScriptSemanticDiagnostic[]> => {
    if (options.stage === "syntax") return [];
    // These files, the compiler config among them, are all that the compiler reads.
    const shared = (options.scanCache ?? NO_SCAN_CACHE)<TypeScriptSemanticDiagnostic[]>("diagnostics", [...virtualFiles].flat());
    const cached = shared.read();
    if (cached !== undefined) return cached;
    const diagnostics = (await Promise.all([
      program.getProgramDiagnostics(),
      program.getGlobalDiagnostics(),
      program.getSemanticDiagnostics(),
    ])).flat().map((diagnostic) => semanticDiagnostic(
      diagnostic,
      sources,
      virtualToRelative,
      allowedCompilerFiles,
      standardLibrary.root,
    ));
    shared.write(diagnostics);
    return diagnostics;
  };
  progress.complete("typescript_compiler_setup", { source_files: sources.size });
  const operation = async (openCompiler: OpenCompiler): Promise<void> => {
    progress.start("typescript_project_open", { source_files: sources.size });
    const snapshot = await openProject(openCompiler, virtualFiles);
    try {
      const projects = snapshot.getProjects();
      if (projects.length !== 1) throw new Error(`TypeScript native project analysis opened ${projects.length} projects instead of one neutral project`);
      const project = projects[0]!;
      progress.complete("typescript_project_open", { source_files: sources.size });
      // The diagnostics take about as long as the graph extraction below, and
      // its TypeChecker queries do not change them, not even which declaration
      // of a cycle is reported, so the compiler works on both at the same time.
      const pendingDiagnostics = checkTypes(project.program);
      // An earlier failure of the extraction is reported instead.
      pendingDiagnostics.catch(() => undefined);
      // The async compiler API does not expose the serialized AST payload
      // size. Report the exact UTF-8 source payload corresponding to the ASTs
      // admitted to the transfer boundary. The complete source map remains in
      // the isolated VFS so the native Program and TypeChecker retain their
      // project-wide resolution context.
      const contextSourceBytes = [...sources.values()].reduce((total, source) => total + Buffer.byteLength(source, "utf8"), 0);
      const requestedAstPaths = options.astPaths === undefined
        ? new Set(sources.keys())
        : new Set([...options.astPaths].filter((relativePath) => sources.has(relativePath)));
      const requestedDefinitionPaths = options.definitionPaths === undefined
        ? requestedAstPaths
        : new Set([...requestedAstPaths].filter((relativePath) => options.definitionPaths!.has(relativePath)));
      const requestedAstBytes = [...requestedAstPaths].reduce(
        (total, relativePath) => total + Buffer.byteLength(sources.get(relativePath)!, "utf8"),
        0,
      );
      result.astSelectionTruncated = options.astSelectionTruncated === true;
      progress.start("typescript_ast_transfer", {
        context_source_files: sources.size,
        context_source_bytes: contextSourceBytes,
        requested_source_files: requestedAstPaths.size,
        requested_source_bytes: requestedAstBytes,
      });
      const actualRoots = new Set(project.rootFiles.map(pathKey));
      const sourceFiles = new Map<string, SourceFile>();
      const dependencyValidationQueryBudget = { value: 0 };
      const definitionSourceLimit = Math.min(
        testRuntime?.maxDefinitionSourceFiles ?? TYPESCRIPT_SEMANTIC_MAX_SOURCE_FILES,
        TYPESCRIPT_SEMANTIC_MAX_SOURCE_FILES,
      );
      const definitionSourceLimitExceeded = requestedDefinitionPaths.size > definitionSourceLimit;
      if (definitionSourceLimitExceeded) {
        result.definitionGraph = {
          definitions: [],
          relations: [],
          issues: [{
            code: "typescript_semantic_source_limit_exceeded",
            message: `TypeScript semantic definition extraction received ${requestedDefinitionPaths.size} sources; limit=${definitionSourceLimit}`,
            relativePath: null,
            fatal: true,
          }],
          typeCheckerQueries: 0,
        };
      }
      const pendingAstEntries: Array<{ virtualPath: string; relativePath: string }> = [];
      for (const virtualPath of virtualToRelative.keys()) {
        const relativePath = virtualToRelative.get(virtualPath)!;
        if (!actualRoots.has(virtualPath)) throw new Error(`TypeScript native project analysis omitted ${relativePath}`);
        if (!requestedAstPaths.has(relativePath)) continue;
        // Source count can be rejected before transferring remote ASTs. The
        // node-count guard necessarily runs after getSourceFile because the
        // async compiler API transfers each syntax tree as one remote object.
        if (definitionSourceLimitExceeded) continue;
        pendingAstEntries.push({ virtualPath, relativePath });
      }
      const astBatchSize = 64;
      for (let offset = 0; offset < pendingAstEntries.length; offset += astBatchSize) {
        const batch = pendingAstEntries.slice(offset, offset + astBatchSize);
        const fetched = await Promise.all(batch.map((entry) => project.program.getSourceFile(entry.virtualPath)));
        for (let index = 0; index < batch.length; index += 1) {
          const { virtualPath, relativePath } = batch[index]!;
          const sourceFile = fetched[index];
          if (sourceFile === undefined) throw new Error(`TypeScript native project analysis could not read AST for ${relativePath}`);
          const inventorySource = sources.get(relativePath);
          const sourceMismatches = [
            ...(inventorySource === undefined ? ["missing-inventory"] : []),
            ...(pathKey(String(sourceFile.path)).toLowerCase() !== virtualPath.toLowerCase() ? ["path"] : []),
            ...(pathKey(sourceFile.fileName) !== virtualPath ? ["fileName"] : []),
            ...(sourceFile.text !== inventorySource ? ["text"] : []),
          ];
          if (sourceMismatches.length > 0) {
            throw new Error(`TypeScript native project analysis returned an AST that disagrees with the confined inventory (${sourceMismatches.join(",")}) for ${relativePath}`);
          }
          sourceFiles.set(relativePath, sourceFile);
          if (options.frameworkContextPaths?.has(relativePath)) result.frameworkContextSourceFiles.set(relativePath, sourceFile);
          if (options.sourcePaths === undefined || options.sourcePaths.has(relativePath)) {
            result.semanticSourceFiles.set(relativePath, sourceFile);
          }
          result.importTypeModuleSpans.set(relativePath, []);
          result.nonLiteralModuleSpans.set(relativePath, []);
          result.moduleCallSpans.set(relativePath, []);
          result.typeUseSpans.set(relativePath, []);
          result.callSpans.set(relativePath, []);
          const commentDependencies = referencedPathDependencies(sourceFile);
          result.commentDependencies.set(relativePath, commentDependencies);
          // The definition slice needs every inventory AST. Import-type ranges
          // remain an independent lexical refinement and can avoid traversing a
          // second time when the source has no possible import token.
          if ((sources.get(relativePath) ?? "").includes("import")) {
            const { ranges, jsDocImports } = collectTypeDependencies(sourceFile);
            result.typeOnlyDependencyRanges.set(relativePath, ranges);
            commentDependencies.push(...jsDocImports);
          }
        }
      }
      if (sources.size === 0 && !actualRoots.has(internalRootKey)) {
        throw new Error("TypeScript native project analysis omitted its worker-owned empty root");
      }
      const programFiles = await project.program.getSourceFileNames();
      for (const file of programFiles) {
        const key = pathKey(file);
        if (!virtualToRelative.has(key) && !allowedCompilerFiles.has(key)) {
          throw new Error(`TypeScript native project analysis loaded a file outside its isolated VFS: ${file}`);
        }
      }
      const loadedStandardLibraryFiles = programFiles.filter((file) => standardLibraryKeys.has(pathKey(file)));
      if (!loadedStandardLibraryFiles.some((file) => path.basename(file) === "lib.esnext.full.d.ts")) {
        throw new Error(`TypeScript native project analysis did not load bundled lib.esnext.full.d.ts from ${standardLibrary.root}`);
      }
      let retainedSourceBytes = 0;
      for (const relativePath of sourceFiles.keys()) {
        retainedSourceBytes += Buffer.byteLength(sources.get(relativePath)!, "utf8");
      }
      progress.complete("typescript_ast_transfer", {
        program_files: programFiles.length,
        context_source_files: sources.size,
        context_source_bytes: contextSourceBytes,
        requested_source_files: requestedAstPaths.size,
        requested_source_bytes: requestedAstBytes,
        source_files: sourceFiles.size,
        source_bytes: retainedSourceBytes,
        ast_retained_source_files: sourceFiles.size,
        ast_retained_source_bytes: retainedSourceBytes,
      });
      result.astRetainedSourceFiles = sourceFiles.size;
      result.astRetainedSourceBytes = retainedSourceBytes;
      progress.start("typescript_syntax_diagnostics", { source_files: sources.size });
      const syntacticallyInvalidPaths = new Set<string>();
      for (const diagnostic of await project.program.getSyntacticDiagnostics()) {
        if (!diagnostic.fileName) throw new Error(`TypeScript native syntax diagnostic TS${diagnostic.code} has no source file`);
        const relativePath = virtualToRelative.get(pathKey(diagnostic.fileName));
        if (relativePath === undefined) throw new Error(`TypeScript native syntax diagnostic escaped the virtual input: ${diagnostic.fileName}`);
        const source = sources.get(relativePath);
        if (source === undefined) throw new Error(`TypeScript syntax input disappeared for ${relativePath}`);
        syntacticallyInvalidPaths.add(relativePath);
        const startOffset = Math.max(0, Math.min(source.length, diagnostic.pos));
        const endOffset = Math.max(startOffset, Math.min(source.length, diagnostic.end));
        result.get(relativePath)!.push({
          relativePath,
          code: diagnostic.code,
          message: boundedDiagnosticMessage(diagnostic, [VIRTUAL_ROOT, standardLibrary.root]),
          startOffset,
          endOffset,
        });
      }
      progress.complete("typescript_syntax_diagnostics", {
        invalid_files: syntacticallyInvalidPaths.size,
        source_files: sources.size,
      });
      for (const [relativePath, sourceFile] of [...sourceFiles.entries()]
        .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)) {
        result.importTypeModuleSpans.set(relativePath, []);
        result.nonLiteralModuleSpans.set(relativePath, []);
        result.moduleCallSpans.set(relativePath, []);
        result.typeUseSpans.set(relativePath, []);
        result.callSpans.set(relativePath, []);
      }
      const intrinsicString = await project.checker.getStringType();
      if (await project.checker.typeToString(intrinsicString) !== "string") {
        throw new Error("TypeScript native TypeChecker smoke query returned an unexpected intrinsic string type");
      }
      if (!definitionSourceLimitExceeded && options.stage !== "syntax") {
        const semanticSources = [...sourceFiles.entries()]
          .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)
          .map(([relativePath, sourceFile]) => ({
            relativePath,
            compilerPath: sourceFile.fileName,
            expectedText: sources.get(relativePath)!,
            sourceFile,
            syntacticallyValid: !syntacticallyInvalidPaths.has(relativePath),
          }));
        const definitionSources = semanticSources.filter((source) => requestedDefinitionPaths.has(source.relativePath));
        progress.start("typescript_definition_graph", { source_files: definitionSources.length });
        result.definitionGraph = await extractTypeScriptRawDefinitionDelta(
          project.checker,
          definitionSources,
          { verifyCorrelation: false },
        );
        const definitionSourcePaths = new Set(definitionSources.map((source) => source.relativePath));
        if ([...syntacticallyInvalidPaths].some((relativePath) => !definitionSourcePaths.has(relativePath))) {
          result.definitionGraph.issues.push({
            code: "typescript_semantic_syntax_invalid",
            message: "Compiler context outside the declaration batch contains syntactic diagnostics",
            relativePath: null,
            fatal: false,
          });
        }
        progress.complete("typescript_definition_graph", {
          definitions: result.definitionGraph.definitions.length,
          source_files: definitionSources.length,
        });
        if (!result.definitionGraph.issues.some((issue) => issue.fatal)) {
          // Keep every retained AST for file-target attestation and canonical
          // export lookup, but traverse dependency/call occurrences only
          // for this batch. The TypeChecker still resolves each occurrence
          // against the same Program, so imports, re-exports and calls into a
          // context-only file retain their targets without retaining a second
          // dependency DTO for every sibling source.
          const dependencySources = options.sourcePaths === undefined
            ? semanticSources
            : semanticSources.filter((source) => options.sourcePaths!.has(source.relativePath));
          progress.start("typescript_dependency_graph", {
            source_files: dependencySources.length,
            context_source_files: sources.size,
          });
          result.dependencyGraph = await extractTypeScriptRawDependencyDelta(
            project.checker,
            semanticSources,
            result.definitionGraph,
            result.definitionGraph.typeCheckerQueries,
            result,
            {
              ...options,
              externalDeclarationTargets,
              verifyCorrelation: false,
              ...(options.deferDependencyValidation === undefined ? {} : { deferValidation: options.deferDependencyValidation }),
            },
          );
          progress.complete("typescript_dependency_graph", {
            dependency_sites: result.dependencyGraph.sites.length,
            source_files: dependencySources.length,
            context_source_files: sources.size,
          });
        }
        // Context-only SourceFile objects are no longer needed once both raw
        // semantic DTOs have been extracted. Owned ASTs remain reachable only
        // through semanticSourceFiles for framework collectors. A compiler that
        // stays keeps the others for the next analysis.
        semanticSources.length = 0;
        sourceFiles.clear();
      } else {
        // Syntax units retain no AST beyond the type-only span refinement.
        sourceFiles.clear();
      }
      const typeCheckerQueries = 1
        + result.definitionGraph.typeCheckerQueries
        + result.dependencyGraph.typeCheckerQueries
        + dependencyValidationQueryBudget.value;
      progress.start("typescript_semantic_diagnostics", { source_files: sources.size });
      const diagnostics = await pendingDiagnostics;
      progress.complete("typescript_semantic_diagnostics", {
        diagnostics: diagnostics.length,
        source_files: sources.size,
      });
      const uniqueDiagnostics = [...new Map(diagnostics.map((diagnostic) => [
        JSON.stringify(diagnostic),
        diagnostic,
      ])).values()].sort((left, right) => (
        compareUtf8(left.relativePath ?? "", right.relativePath ?? "")
        || left.startOffset - right.startOffset
        || left.code - right.code
        || compareUtf8(left.message, right.message)
      ));
      result.semanticDiagnostics.push(...uniqueDiagnostics.slice(0, MAX_SEMANTIC_DIAGNOSTICS));
      result.project = {
        status: "ready",
        rootFiles: sources.size,
        programFiles: programFiles.filter((file) => !workerOwnedKeys.has(pathKey(file))).length,
        staticConfigFiles: staticConfig.configFiles,
        pathMappings: staticConfig.pathMappings ?? Object.keys(staticConfig.paths).length,
        standardLibraryFiles: loadedStandardLibraryFiles.length,
        typeCheckerQueries,
        semanticDiagnostics: uniqueDiagnostics.length,
        emittedSemanticDiagnostics: result.semanticDiagnostics.length,
        definitionGraphStatus: options.stage === "syntax"
          || [...result.definitionGraph.issues, ...result.dependencyGraph.issues].some((issue) => issue.fatal)
          ? "failed"
          : "ready",
        semanticNodes: options.stage === "syntax" ? 0 : result.definitionGraph.definitions.length,
        semanticRelations: options.stage === "syntax" ? 0 : result.definitionGraph.relations.length,
        semanticSites: options.stage === "syntax" ? 0 : result.dependencyGraph.sites.length + result.dependencyGraph.calls.length,
        semanticCallSites: options.stage === "syntax" ? 0 : result.dependencyGraph.calls.length,
        semanticIssues: options.stage === "syntax" ? 0 : result.definitionGraph.issues.length + result.dependencyGraph.issues.length,
      };
    } finally {
      if (!openCompiler.stays) await snapshot.dispose();
    }
  };
  await withCompiler(compiler, options.keptCompiler, testRuntime?.timeoutMs ?? COMPILER_TIMEOUT_MS, operation);
  for (const diagnostics of result.values()) {
    diagnostics.sort((left, right) => left.startOffset - right.startOffset || left.code - right.code || compareUtf8(left.message, right.message));
  }
  return result;
}

function projectFailure(error: unknown): TypeScriptProjectError {
  if (error instanceof TypeScriptProjectError) return error;
  const detail = error instanceof Error ? error.message : String(error);
  let reason: TypeScriptProjectFailureReason;
  if (error instanceof CompilerTimeoutError || /timed out/iu.test(detail)) {
    reason = "compiler_timeout";
  } else if (error instanceof CompilerProtocolError) {
    reason = "compiler_protocol_failure";
  } else if (/compiler is missing next to packaged worker|development compiler is unavailable/iu.test(detail)) {
    reason = "compiler_unavailable";
  } else if (/standard library/iu.test(detail)) {
    reason = "stdlib_unavailable";
  } else if (/opened \d+ projects/iu.test(detail)) {
    reason = "project_count_mismatch";
  } else if (/omitted/iu.test(detail)) {
    reason = "root_file_mismatch";
  } else if (/outside its isolated VFS|escaped the isolated project/iu.test(detail)) {
    reason = "unexpected_program_input";
  } else if (/TypeChecker smoke query/iu.test(detail)) {
    reason = "typechecker_smoke_failed";
  } else {
    reason = "compiler_protocol_failure";
  }
  const message = reason === "compiler_unavailable" && PACKAGED_WORKER
    ? `bundled TypeScript ${TYPESCRIPT_COMPILER_VERSION} compiler is missing next to packaged worker (${reason})`
    : `bundled TypeScript ${TYPESCRIPT_COMPILER_VERSION} project model failed (${reason})`;
  return new TypeScriptProjectError(reason, message, { cause: error });
}

/** @internal Cross-platform process lifecycle seam; the worker entrypoint never calls this. */
export async function exerciseTypeScriptCompilerLifecycleForTest(
  mode: TypeScriptLifecycleTestMode,
): Promise<TypeScriptLifecycleTestResult> {
  const { spawn } = await import("node:child_process");
  const errorListeners = new Set<(error: Error) => void>();
  const closeListeners = new Set<() => void>();
  const connection: CompilerConnection = {
    dispose: () => {
      errorListeners.clear();
      closeListeners.clear();
    },
    onError: (listener) => {
      errorListeners.add(listener);
      return { dispose: () => { errorListeners.delete(listener); } };
    },
    onClose: (listener) => {
      closeListeners.add(listener);
      return { dispose: () => { closeListeners.delete(listener); } };
    },
  };
  const child = spawn(
    process.execPath,
    ["-e", mode === "crash" ? "process.exit(17)" : "setInterval(() => undefined, 1000)"],
    { stdio: "ignore", windowsHide: true },
  );
  const client: { process?: ChildProcess; connection: CompilerConnection } = { process: child, connection };
  const api = {
    client,
    close: async (): Promise<void> => {
      if (mode === "strict-close") delete client.process;
    },
  } as unknown as API;
  let protocolTimer: NodeJS.Timeout | undefined;
  let failure: unknown;
  try {
    if (mode === "protocol-error") {
      protocolTimer = setTimeout(() => {
        for (const listener of [...errorListeners]) listener(new Error("injected protocol failure"));
      }, 10);
    }
    await runCompilerOperation(
      api,
      mode === "strict-close" ? Promise.resolve() : new Promise<never>(() => undefined),
      mode === "timeout" ? 100 : 2_000,
    );
  } catch (error) {
    failure = error;
  } finally {
    if (protocolTimer) clearTimeout(protocolTimer);
    await closeCompiler(api, true, child);
  }
  if (failure === undefined) throw new Error(`TypeScript compiler lifecycle test ${mode} did not fail`);
  return {
    reason: projectFailure(failure).reason,
    reaped: child.exitCode !== null || child.signalCode !== null,
    listenersDisposed: errorListeners.size === 0 && closeListeners.size === 0,
  };
}

export async function analyzeTypeScriptProject(
  sources: ReadonlyMap<string, string>,
  staticConfig: TypeScriptStaticConfig = { configFiles: 0, paths: {} },
  progress: ProgressReporter = NOOP_PROGRESS,
  options: TypeScriptAnalysisOptions = {},
): Promise<TypeScriptProjectAnalysis> {
  try {
    return await analyzeTypeScriptProjectInner(sources, staticConfig, undefined, progress, options);
  } catch (error) {
    throw projectFailure(error);
  }
}

/** @internal Test-only failure-injection seam; the worker entrypoint never calls this. */
export async function analyzeTypeScriptProjectWithRuntimeForTest(
  sources: ReadonlyMap<string, string>,
  runtime: TypeScriptAnalysisTestRuntime,
  options: TypeScriptAnalysisOptions = {},
): Promise<TypeScriptProjectAnalysis> {
  try {
    return await analyzeTypeScriptProjectInner(sources, { configFiles: 0, paths: {} }, runtime, NOOP_PROGRESS, options);
  } catch (error) {
    throw projectFailure(error);
  }
}
