import path from "node:path";
import { lstat, stat } from "node:fs/promises";
import { parse as parseAstro } from "@astrojs/compiler/sync";
import type { RootNode } from "@astrojs/compiler/types";
import { createScanner, LanguageVariant, SyntaxKind } from "typescript/unstable/ast";
import { parseWithRegexes, type AstroParse } from "./astro-regex-repair";
import { collectAstroTemplateSources, frontmatterStart, type AstroScriptSource, type AstroTemplateCode } from "./astro-template";
import { isFile, isTypeScriptConfigPath, isWithinRoot, normalizeRelative, noteFailure, portableRelativePath, readJson, readUtf8, recordProbe, resolvePortableRepositoryPath, resolveWithinRoot, WEB_SOURCE_EXTENSIONS } from "./fs";
import { frameworkEnvironmentCondition, type ExecutionEnvironment } from "./framework-semantic";
import { globbedFiles, globCallOpenIndex, locateGlob, readGlobImport } from "./glob-imports";
import { compareById } from "./ids";
import { memoize } from "./memoize";
import { NODE_BUILTIN_SPECIFIERS, nodeBuiltinLocator } from "./node-builtins";
import { hasScheme, isAddress, isRuntimeProvidedModule } from "./runtime-modules";
import { sourceSpan } from "./source-positions";
import { parseStaticJsonc } from "./static-jsonc";
import { packageTargetIsSyntacticallyValid } from "./package-targets";
import { declaredPath, declaredTemplate, packageConfigNames, projectFileMatcher, referencedConfigs, type ConfigReference, type ProjectConfig } from "./typescript-project-files";
import type { CommentDependency, TypeOnlyDependencyRange, TypeScriptStaticConfig } from "./typescript-compiler";
import {
  aggregateConditions,
  canonicalizeCondition,
  compareUtf8,
  WEB_CONDITION,
  WEB_ENVIRONMENTS,
  type Condition,
  type Evidence,
  type Precision,
  type ResolutionStatus,
} from "./types";
import {
  LOCKFILE_IMPORTER_REASONS,
  UNLISTED_PACKAGE_REASON,
  canNamePackage,
  selectPackageInstallCandidates,
  declaredLocalPath,
  isPackageArchive,
  hasPackageName,
  owningPackage,
  packageAt,
  packageCountingFile,
  type LockInstance,
  type PackageRecord,
  type PackageInstallSelection,
  type Workspace,
} from "./workspace";

/** Version of the installed `@astrojs/compiler`, recorded in evidence. */
export const ASTRO_COMPILER_VERSION = "4.0.0";

export interface RawDependency {
  kind: string;
  edgeKind: "imports" | "reexports" | "lazy_imports" | "side_effect_imports" | "depends_on";
  specifier: string;
  literal: boolean;
  typeOnly: boolean;
  /** Enable TypeScript's `types`/`types@` conditions independently of syntax type-onlyness. */
  useTypesCondition?: boolean;
  resolutionMode?: "import" | "require";
  evidence: Evidence;
  precisionHint?: "heuristic";
  /** Names a file, as `/// <reference path>` does, so module resolution does not apply. */
  isFilePath?: true;
  /** What an `import.meta.glob()` call names. `ModuleResolver.resolveSites` gives a site for each matching file. */
  globPatterns?: readonly string[];
  /** The only environment that loads the module. Absent when nothing limits it to one. */
  environment?: ExecutionEnvironment;
}

export interface ResolvedSite {
  dependency: RawDependency;
  resolution: Resolution;
}

/** What resolution reads of a dependency. */
export type ResolutionRequest = Omit<RawDependency, "edgeKind" | "evidence"> & Partial<RawDependency>;

/** TypeScript enables `types` for every import that it resolves, type-only or not. */
function usesTypes({ typeOnly, useTypesCondition }: ResolutionRequest): boolean {
  return typeOnly || useTypesCondition === true;
}

/** A dependency under one of the condition sets that may apply to its types. */
type ConditionedDependency = ResolutionRequest & { customConditions: ReadonlySet<string> };

export type ResolvedTarget =
  | { kind: "file"; absolutePath: string }
  | { kind: "workspace_package"; package: PackageRecord }
  | { kind: "external_package"; name: string; version: string; locator: string };

/** Suffixes that are always a file extension. Any other suffix can belong to the module name. */
const MODULE_FILE_EXTENSIONS: ReadonlySet<string> = new Set([
  ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".json", ".astro",
]);

/** A workspace package that a reference leads to without an edge to any file of it. */
export interface UnlocatedPackage {
  readonly package: PackageRecord;
  /** Repository-relative paths that the lookup tried and no file has. They can lie outside the package. */
  readonly missingPaths: readonly string[];
}

/** Where a reference can lead in the workspace without getting an edge there. */
export interface UnlocatedTargets {
  /** The workspace packages that the reference or its import map names, or that a path alias leads into. */
  readonly packages: readonly UnlocatedPackage[];
  /** Repository-relative files that were found but get no edge, because another branch failed or they cannot be used. */
  readonly files: readonly string[];
  /**
   * The search followed every branch, so the packages and paths are all there
   * are. False unless the code that searched has established it.
   */
  readonly complete: boolean;
}

const UNKNOWN_TARGETS: UnlocatedTargets = { packages: [], files: [], complete: false };
/** Whether the graph takes no definitions from the file, as from JSON or an image. */
export function isWithoutDefinitions(file: string): boolean {
  return !/\.[cm]?[jt]sx?$/iu.test(file);
}

/** The file is there, but TypeScript does not load it without a declaration, as for an image or a style sheet. */
export const UNTYPED_ASSET: Resolution = { status: "unresolved", precision: "heuristic", targets: [], reason: "asset_type_declaration_unavailable" };
const MISSING_FILE: Resolution = { status: "unresolved", precision: "heuristic", targets: [], reason: "relative_target_not_found" };
const NO_UNLOCATED_TARGETS: UnlocatedTargets = { packages: [], files: [], complete: true };

export interface Resolution {
  status: ResolutionStatus;
  precision: Precision;
  targets: ResolvedTarget[];
  reason: string | null;
  condition?: Condition;
  /** Per-target conditions, in the same order as targets. */
  targetConditions?: Condition[];
  /**
   * Also present when other candidates of the same reference were found. A
   * resolution without targets that lacks it leaves the search of the `#` import
   * or path alias that led to it incomplete. For the reference itself nothing is
   * recorded then: relative and computed references do not name a package.
   */
  unlocated?: UnlocatedTargets;
  /** The reference can lead elsewhere in a way that no target shows, as when an alias comes from a config that was not read. */
  mayHaveOtherTargets?: boolean;
  /** `moduleSuffixes` of a TypeScript config decides the targets, so the compiler, which does not get it, may read another file. */
  needsModuleSuffix?: boolean;
}

interface FileLookup {
  files: string[];
  /** The files, or every path that was tried when there are none. */
  candidates: string[];
}

interface SuffixedFiles {
  files: string[];
  /** Whether `moduleSuffixes`, which the compiler does not get, changes the files. */
  needsModuleSuffix: boolean;
  /** Whether only names with a suffix lead to the files, so that a build for another platform finds none. */
  hasOnlySuffixedFiles: boolean;
}

interface AliasLookup extends SuffixedFiles {
  /**
   * What the alias names without a file. Empty for the pattern `*`: it matches
   * every import, so it does not say where one leads.
   */
  missedBases: string[];
}

/** What the projects of one source make of an alias. */
interface ProjectAliasLookup extends AliasLookup {
  /** Whether every project finds a file, so that none falls back to ordinary resolution. */
  coversEveryProject: boolean;
  /** Whether no project leaves it open where the import leads, by a config that is not read or an alias that it lacks. */
  isNamedInEveryProject: boolean;
  /** Why the files are not certain to be the target, or `null` for one file that every project agrees on. */
  uncertainty: string | null;
}

interface AliasRule {
  pattern: string;
  /** Relative to the repository, and normalized only once `*` is replaced, which a `..` after it depends on. */
  replacements: string[];
}

/** How a project turns the path of an import into a file. */
interface FileLookupOptions {
  /** Directories that TypeScript treats as one. Relative to the repository. */
  rootDirs: readonly string[];
  /** Tried in order between the name and the extension of a file, such as `.ios`. */
  moduleSuffixes: readonly string[];
}

/** A TypeScript config with the path aliases that it applies to its files. */
interface TypeScriptProject {
  /** Repository-relative. */
  configPath: string;
  rules: readonly AliasRule[];
  /** `false` when a parent that was not read may set `paths`. */
  knowsRules: boolean;
  /** The conditions of `exports` and `imports` that hold for types, besides those of TypeScript. More than one set when an unread parent may replace them. */
  customConditionSets: readonly ReadonlySet<string>[];
  /** What TypeScript 6 tried in turn for a project with `baseUrl`, which TypeScript 7 removed. It only explains why an import leads nowhere. */
  baseUrlLookups: ReadonlyArray<readonly AliasRule[]>;
  fileLookup: FileLookupOptions;
  containsFile: (relativePath: string) => boolean;
  /** Some option of the config was not applied. */
  hasIssue: boolean;
}

const NO_ALIAS_RULES: readonly AliasRule[] = [];
const NO_CUSTOM_CONDITIONS: ReadonlySet<string> = new Set();
const DEFAULT_FILE_LOOKUP: FileLookupOptions = { rootDirs: [], moduleSuffixes: [""] };
/** Stands for the config of a file that has none, so that no path mapping is taken for one that all files share. */
const WITHOUT_PROJECT: TypeScriptProject = { configPath: "", rules: NO_ALIAS_RULES, knowsRules: true, customConditionSets: [NO_CUSTOM_CONDITIONS], baseUrlLookups: [], fileLookup: DEFAULT_FILE_LOOKUP, containsFile: () => true, hasIssue: false };

interface LoadedProject {
  project: TypeScriptProject;
  /** The config itself without its parents, or `undefined` when it is not valid JSONC. It contains no file then. */
  config: ProjectConfig | undefined;
}

/** A `tsconfig.json` or `jsconfig.json` and the projects that its `references` name. */
interface ProjectGroup {
  root: TypeScriptProject;
  references: readonly TypeScriptProject[];
  /** An option of the root was not applied, or one of `references` could not be read. */
  isIncomplete: boolean;
}

interface LoadedConfig extends ProjectConfig {
  /** Repository-relative. */
  configPath: string;
  reportPath: string;
  /** Stands for a parent that was not read, whose options are not known. */
  isUnread: boolean;
}

/** The file that an `extends` entry names, or why it is not read. */
type ExtendedConfig = { file: string; reason?: undefined } | { file?: undefined; reason: string };

interface ParsedAliasRules {
  rules: readonly AliasRule[];
  /** Why some of `paths` was not applied. */
  reasons: readonly string[];
}

/** `reportPath` is the config that the reason is reported against. Each reason is reported once for a config. */
type ConfigIssueReporter = (reportPath: string, reason: string) => void;

export interface ResolverIssue {
  path: string;
  reason: string;
  /** The module request that produced the issue, when one is known. */
  specifier?: string;
}

export interface TypeScriptPathRequest {
  sourceFile: string;
  specifier: string;
}

function astroTokenizerSource(source: string): string {
  if (!source.startsWith("---")) return source.replace(/[^\r\n]/gu, " ");
  const firstEnd = source.indexOf("\n");
  const closing = firstEnd < 0 ? -1 : source.indexOf("\n---", firstEnd);
  if (closing < 0) return source.replace(/[^\r\n]/gu, " ");
  const contentStart = firstEnd + 1;
  const contentEnd = closing;
  return `${source.slice(0, contentStart).replace(/[^\r\n]/gu, " ")}${source.slice(contentStart, contentEnd)}${source.slice(contentEnd).replace(/[^\r\n]/gu, " ")}`;
}

interface PreparedSource {
  input: string;
  extractor: string;
  extractorVersion: string;
  precisionHint?: "heuristic";
  fallbackReason?: string;
  /** Present when the Astro compiler could read the file. */
  astroRoot?: RootNode;
}

function maskOutside(source: string, start: number, end: number): string {
  return `${source.slice(0, start).replace(/[^\r\n]/gu, " ")}${source.slice(start, end)}${source.slice(end).replace(/[^\r\n]/gu, " ")}`;
}

type AstroParseOutcome = { ok: true; value: AstroParse } | { ok: false; error: unknown };

const ASTRO_PARSE_CACHE_LIMIT = 256;
const astroParseCache = new Map<string, AstroParseOutcome>();

function unwrapAstroParseOutcome(outcome: AstroParseOutcome): AstroParse {
  if (outcome.ok) return outcome.value;
  throw outcome.error;
}

function storeAstroParseOutcome(source: string, outcome: AstroParseOutcome): AstroParseOutcome {
  if (astroParseCache.size >= ASTRO_PARSE_CACHE_LIMIT) astroParseCache.clear();
  astroParseCache.set(source, outcome);
  return outcome;
}

const ASTRO_READER = {
  parse: (source: string) => parseAstro(source, { position: true }),
  // Only a slash starts a regular expression.
  expressionsOf: (source: string, root: RootNode) => tokenizeAstroTemplate(source, root, /\//u).code
    .filter(({ kind, tokens }) => kind === "expression" && tokens.length > 0)
    .map(({ tokens }) => ({ tokens, start: tokens[0]!.start })),
  tokensFrom: (source: string, start: number) => scanTokens(source.slice(start), LanguageVariant.JSX),
};

function computeAstroParseOutcome(source: string): AstroParseOutcome {
  try {
    return { ok: true, value: parseWithRegexes(source, ASTRO_READER) };
  } catch (error) {
    return { ok: false, error };
  }
}

/** For code that is derived from a file, so the cache keeps the files. */
export const parseAstroUncached = (source: string): AstroParse => parseWithRegexes(source, ASTRO_READER);

export function parseAstroCached(source: string): AstroParse {
  const cached = astroParseCache.get(source);
  if (cached !== undefined) return unwrapAstroParseOutcome(cached);
  return unwrapAstroParseOutcome(storeAstroParseOutcome(source, computeAstroParseOutcome(source)));
}

function prepareSource(absoluteFile: string, source: string): PreparedSource {
  if (path.extname(absoluteFile).toLowerCase() !== ".astro") {
    return { input: source, extractor: "typescript-static", extractorVersion: "7.0.2" };
  }
  try {
    const parsed = parseAstroCached(source);
    const errors = parsed.diagnostics.filter((diagnostic) => diagnostic.severity === 1);
    if (errors.length > 0) throw new Error(errors.map((diagnostic) => diagnostic.text).join("; "));
    const compiled = { extractor: "astro-compiler-frontmatter", extractorVersion: ASTRO_COMPILER_VERSION, astroRoot: parsed.ast };
    const frontmatter = parsed.ast.children.find((node) => node.type === "frontmatter");
    if (!frontmatter || frontmatter.type !== "frontmatter") {
      return { ...compiled, input: source.replace(/[^\r\n]/gu, " ") };
    }
    const start = frontmatterStart(source, frontmatter);
    if (start < 0) throw new Error("compiler frontmatter span could not be mapped to source text");
    return { ...compiled, input: maskOutside(source, start, start + frontmatter.value.length) };
  } catch (error) {
    return {
      input: astroTokenizerSource(source),
      extractor: "astro-frontmatter-tokenizer",
      extractorVersion: "0.1.0",
      precisionHint: "heuristic",
      fallbackReason: error instanceof Error ? error.message : String(error),
    };
  }
}

export interface TypeScriptSyntaxToken {
  kind: SyntaxKind;
  text: string;
  value: string;
  start: number;
  end: number;
  unterminated: boolean;
  scannerError?: string;
}

type Token = TypeScriptSyntaxToken;

export function span(
  source: string,
  startOffset: number,
  endOffset: number,
  relativePath: string,
  extractor = "typescript-static",
  extractorVersion = "7.0.2",
  detail?: string,
): Evidence {
  return {
    kind: "source",
    extractor,
    extractor_version: extractorVersion,
    path: relativePath,
    ...sourceSpan(source, startOffset, endOffset),
    ...(detail ? { detail } : {}),
  };
}

/** Values that a following `<` always compares, even on the next line. */
const COMPARED_VALUE_TOKENS: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.NumericLiteral,
  SyntaxKind.BigIntLiteral,
  SyntaxKind.RegularExpressionLiteral,
  SyntaxKind.NoSubstitutionTemplateLiteral,
  SyntaxKind.TemplateTail,
  SyntaxKind.PlusPlusToken,
  SyntaxKind.MinusMinusToken,
  SyntaxKind.FalseKeyword,
  SyntaxKind.NullKeyword,
  SyntaxKind.TrueKeyword,
]);

const EXPRESSION_END_TOKENS = new Set<SyntaxKind>([
  ...COMPARED_VALUE_TOKENS,
  SyntaxKind.StringLiteral,
  SyntaxKind.Identifier,
  SyntaxKind.PrivateIdentifier,
  SyntaxKind.CloseParenToken,
  SyntaxKind.CloseBracketToken,
  SyntaxKind.CloseBraceToken,
  SyntaxKind.SuperKeyword,
  SyntaxKind.ThisKeyword,
]);

function slashStartsRegularExpression(previous: Token | undefined): boolean {
  return previous === undefined || !EXPRESSION_END_TOKENS.has(previous.kind);
}

function nextCodePointOffset(source: string, offset: number): number {
  const codePoint = source.codePointAt(offset);
  return Math.min(source.length, offset + (codePoint !== undefined && codePoint > 0xffff ? 2 : 1));
}

const GENERIC_TSX_CALL_PREDECESSORS = new Set([
  SyntaxKind.Identifier,
  SyntaxKind.PrivateIdentifier,
  SyntaxKind.CloseParenToken,
  SyntaxKind.CloseBracketToken,
  SyntaxKind.ThisKeyword,
  SyntaxKind.SuperKeyword,
  SyntaxKind.FunctionKeyword,
]);

const GENERIC_TSX_PROPERTY_ACCESS = new Set([SyntaxKind.DotToken, SyntaxKind.QuestionDotToken]);
const JSX_CONTEXTUAL_EXPRESSION_PREFIXES = new Set([SyntaxKind.AwaitKeyword, SyntaxKind.OfKeyword]);

function followsPropertyAccess(previous: Token | undefined): boolean {
  return previous !== undefined && GENERIC_TSX_PROPERTY_ACCESS.has(previous.kind);
}

const MODULE_SPECIFIER_PREDECESSORS = new Set([SyntaxKind.FromKeyword, SyntaxKind.ImportKeyword]);
const OPERAND_PREFIX_KEYWORDS = new Set([
  SyntaxKind.CaseKeyword,
  SyntaxKind.DeleteKeyword,
  SyntaxKind.DoKeyword,
  SyntaxKind.ElseKeyword,
  SyntaxKind.InKeyword,
  SyntaxKind.InstanceOfKeyword,
  SyntaxKind.ReturnKeyword,
  SyntaxKind.ThrowKeyword,
  SyntaxKind.TypeOfKeyword,
  SyntaxKind.VoidKeyword,
]);

function isOperator(kind: SyntaxKind): boolean {
  if (kind < SyntaxKind.FirstPunctuation || kind > SyntaxKind.LastPunctuation) return false;
  // `x!` ends a binding, so `!` is not a sure sign of an operand.
  return kind !== SyntaxKind.ExclamationToken && !EXPRESSION_END_TOKENS.has(kind);
}

/** Whether an operand has to follow, so that `of` there is a variable and not the `of` of a `for`. */
function expectsOperand(previous: Token | undefined, previousIsOperand: boolean): boolean {
  if (previous === undefined) return true;
  return !previousIsOperand && (OPERAND_PREFIX_KEYWORDS.has(previous.kind) || isOperator(previous.kind));
}

function isStringValue(token: Token, previous: Token | undefined): boolean {
  if (token.kind !== SyntaxKind.StringLiteral) return false;
  return previous === undefined || !MODULE_SPECIFIER_PREDECESSORS.has(previous.kind);
}

/** Whether the tokens before it make the token an operand: a property name, the variable `of`, or a string that is no module specifier. */
function isOperandInContext(token: Token, previous: Token | undefined, previousIsOperand: boolean): boolean {
  if (followsPropertyAccess(previous)) return true;
  if (token.kind === SyntaxKind.OfKeyword) return expectsOperand(previous, previousIsOperand);
  return isStringValue(token, previous);
}

const LITERAL_TYPE_TOKENS = new Set([
  SyntaxKind.AmpersandToken,
  SyntaxKind.AnyKeyword,
  SyntaxKind.BarToken,
  SyntaxKind.BigIntKeyword,
  SyntaxKind.BigIntLiteral,
  SyntaxKind.BooleanKeyword,
  SyntaxKind.DotToken,
  SyntaxKind.FalseKeyword,
  SyntaxKind.Identifier,
  SyntaxKind.MinusToken,
  SyntaxKind.NeverKeyword,
  SyntaxKind.NoSubstitutionTemplateLiteral,
  SyntaxKind.NullKeyword,
  SyntaxKind.NumberKeyword,
  SyntaxKind.NumericLiteral,
  SyntaxKind.ObjectKeyword,
  SyntaxKind.StringKeyword,
  SyntaxKind.StringLiteral,
  SyntaxKind.SymbolKeyword,
  SyntaxKind.TrueKeyword,
  SyntaxKind.UndefinedKeyword,
  SyntaxKind.UnknownKeyword,
]);

type LiteralTypeAlias = "none" | "keyword" | "name" | "value";

const LITERAL_TYPE_ALIAS_STEPS: Record<LiteralTypeAlias, { kinds: ReadonlySet<SyntaxKind>; next: LiteralTypeAlias }> = {
  none: { kinds: new Set(), next: "none" },
  keyword: { kinds: new Set([SyntaxKind.Identifier]), next: "name" },
  name: { kinds: new Set([SyntaxKind.EqualsToken]), next: "value" },
  value: { kinds: LITERAL_TYPE_TOKENS, next: "value" },
};

function hasLineBreakBefore(source: string, previous: Token | undefined, start: number): boolean {
  return /[\r\n\u2028\u2029]/u.test(source.slice(previous?.end, start));
}

/** The name is on the line of `type`, which is a variable otherwise. */
function continuesLiteralTypeAlias(alias: LiteralTypeAlias, token: Token, previous: Token | undefined, source: string): boolean {
  if (!LITERAL_TYPE_ALIAS_STEPS[alias].kinds.has(token.kind)) return false;
  return alias !== "keyword" || !hasLineBreakBefore(source, previous, token.start);
}

/** Follows `type Name = "a" | "b"` token by token. */
function advanceLiteralTypeAlias(alias: LiteralTypeAlias, token: Token, previous: Token | undefined, source: string): LiteralTypeAlias {
  if (token.kind === SyntaxKind.TypeKeyword) return followsPropertyAccess(previous) ? "none" : "keyword";
  return continuesLiteralTypeAlias(alias, token, previous, source) ? LITERAL_TYPE_ALIAS_STEPS[alias].next : "none";
}

/** Whether a line break ends the type alias at the previous token. No comparison continues a type, so `<` there opens an element. */
function endsLiteralTypeAlias(alias: LiteralTypeAlias, source: string, previous: Token | undefined, start: number): boolean {
  return alias === "value" && hasLineBreakBefore(source, previous, start);
}

function isContextualGenericCallee(kind: SyntaxKind): boolean {
  return kind >= SyntaxKind.FirstContextualKeyword
    && kind <= SyntaxKind.LastContextualKeyword
    && !JSX_CONTEXTUAL_EXPRESSION_PREFIXES.has(kind);
}

function isGenericCallee(kind: SyntaxKind): boolean {
  return GENERIC_TSX_CALL_PREDECESSORS.has(kind) || isContextualGenericCallee(kind);
}

/** Whether `<` after this token opens type arguments or compares, so that no JSX element starts there. */
function isOperandBeforeLessThan(previous: Token | undefined, isOperand: boolean): boolean {
  if (previous === undefined) return false;
  return isOperand || isGenericCallee(previous.kind) || COMPARED_VALUE_TOKENS.has(previous.kind);
}

const GENERIC_ARROW_PARAMETER_DELIMITERS = new Set([SyntaxKind.CommaToken, SyntaxKind.EqualsToken]);
const JSX_EXTENDS_ATTRIBUTE_FOLLOWERS = new Set([
  SyntaxKind.EqualsToken,
  SyntaxKind.GreaterThanToken,
  SyntaxKind.EndOfFile,
]);

function startsGenericArrowParameters(scanner: ReturnType<typeof createScanner>, first: SyntaxKind): boolean {
  if (first !== SyntaxKind.Identifier) return false;
  const next = scanner.scan();
  if (GENERIC_ARROW_PARAMETER_DELIMITERS.has(next)) return true;
  // `extends` alone or followed by `=` can be a JSX attribute. An actual
  // type constraint disambiguates an arrow before its parameter list.
  return next === SyntaxKind.ExtendsKeyword && !JSX_EXTENDS_ATTRIBUTE_FOLLOWERS.has(scanner.scan());
}

function cannotStartJsxElement(source: string, offset: number, previous: Token | undefined, isOperand: boolean): boolean {
  // A compared value, callee, or declaration name remains the predecessor
  // across whitespace and comments. JSX expressions instead follow tokens such as `=`,
  // `return`, `(`, or `=>`, so parenthesized JSX text stays in JSX mode.
  if (isOperandBeforeLessThan(previous, isOperand)) return true;
  const scanner = createScanner(true, LanguageVariant.Standard, source, offset);
  scanner.scan(); // `<`
  let first = scanner.scan();
  if (first === SyntaxKind.ConstKeyword) first = scanner.scan();
  return startsGenericArrowParameters(scanner, first);
}

const JSX_OPEN_TAG_STICKY = /<([$_\p{ID_Start}][$_\p{ID_Continue}.:-]*|>)/yu;
const JSX_CLOSE_TAG_STICKY = /<\/[$_\p{ID_Start}][$_\p{ID_Continue}.:-]*\s*>/yu;
const JSX_CLOSE_ANGLE_STICKY = /\s*>/yu;
const UNICODE_WHITESPACE = /\s/u;

function isAsciiWhitespace(code: number): boolean {
  return code === 32 || (code >= 9 && code <= 13);
}

function isWhitespaceCodeUnit(source: string, index: number): boolean {
  const code = source.charCodeAt(index);
  return code < 0x80 ? isAsciiWhitespace(code) : UNICODE_WHITESPACE.test(source[index]!);
}

function isSelfClosingJsxTag(source: string, offset: number, tagEnd: number): boolean {
  let cursor = tagEnd - 1;
  while (cursor >= offset && isWhitespaceCodeUnit(source, cursor)) cursor -= 1;
  return cursor >= offset && source.charCodeAt(cursor) === 47;
}

function hasMatchingJsxClosingTag(source: string, searchFrom: number, tagName: string): boolean {
  const needle = `</${tagName}`;
  let position = source.indexOf(needle, searchFrom);
  while (position >= 0) {
    JSX_CLOSE_ANGLE_STICKY.lastIndex = position + needle.length;
    if (JSX_CLOSE_ANGLE_STICKY.test(source)) return true;
    position = source.indexOf(needle, position + 1);
  }
  return false;
}

function looksLikeNamedJsxElementStart(source: string, offset: number, tagName: string): boolean {
  const tagEnd = source.indexOf(">", offset + tagName.length + 1);
  if (tagEnd < 0) return false;
  if (isSelfClosingJsxTag(source, offset, tagEnd)) return true;
  // Match the entire tag name: `<T>` must not consume a later `</Text>`.
  return hasMatchingJsxClosingTag(source, tagEnd + 1, tagName);
}

function looksLikeJsxElementStart(source: string, offset: number, previous?: Token, isOperand = false): boolean {
  JSX_OPEN_TAG_STICKY.lastIndex = offset;
  const match = JSX_OPEN_TAG_STICKY.exec(source);
  if (!match?.[1]) return false;
  if (match[1] === ">") return source.indexOf("</>", offset + 2) >= 0;
  if (cannotStartJsxElement(source, offset, previous, isOperand)) return false;
  return looksLikeNamedJsxElementStart(source, offset, match[1]);
}

function looksLikeJsxClosingElement(source: string, offset: number): boolean {
  if (source.startsWith("</>", offset)) return true;
  JSX_CLOSE_TAG_STICKY.lastIndex = offset;
  return JSX_CLOSE_TAG_STICKY.test(source);
}

/**
 * Files whose `<` can open a JSX element. TypeScript parses every JavaScript
 * file as if it contained JSX; `.ts`, `.mts`, and `.cts` files cannot.
 */
const JSX_SOURCE_EXTENSIONS: ReadonlySet<string> = new Set([".tsx", ".jsx", ".js", ".mjs", ".cjs"]);

export function canContainJsx(filePath: string): boolean {
  return JSX_SOURCE_EXTENSIONS.has(path.extname(filePath).toLowerCase());
}

function scanTokens(
  source: string,
  languageVariant: LanguageVariant,
  skipTrivia = true,
  codeTokensOut?: Token[],
): Token[] {
  const scanner = createScanner(skipTrivia, languageVariant, source);
  const tokens: Token[] = [];
  let previousSignificantToken: Token | undefined;
  let previousSignificantTokenIsOperand = false;
  let literalTypeAlias: LiteralTypeAlias = "none";
  let braceDepth = 0;
  const templateBases: number[] = [];
  let consumedOffset = 0;
  let jsxMode: "code" | "tag" | "text" = "code";
  let jsxDepth = 0;
  let jsxClosingTag = false;
  const jsxExpressions: Array<{ returnMode: "tag" | "text"; depth: number }> = [];
  const jsxCodeReturnDepths: number[] = [];
  for (;;) {
    const modeAtScan = jsxMode;
    let kind = modeAtScan === "text" ? scanner.scanJsxToken() as SyntaxKind : scanner.scan();
    if (kind === SyntaxKind.EndOfFile) break;
    if (
      modeAtScan === "code"
      && (kind === SyntaxKind.SlashToken || kind === SyntaxKind.SlashEqualsToken)
      && slashStartsRegularExpression(previousSignificantToken)
    ) {
      kind = scanner.reScanSlashToken();
    }
    if (kind === SyntaxKind.TemplateHead) templateBases.push(braceDepth);
    else if (kind === SyntaxKind.OpenBraceToken) braceDepth += 1;
    else if (kind === SyntaxKind.CloseBraceToken) {
      const templateBase = templateBases.at(-1);
      if (templateBase !== undefined && braceDepth === templateBase) {
        kind = scanner.reScanTemplateToken(false);
        if (kind === SyntaxKind.TemplateTail) templateBases.pop();
      } else if (braceDepth > 0) braceDepth -= 1;
    }
    const start = scanner.getTokenStart();
    const end = scanner.getTokenEnd();
    if (end <= start || end <= consumedOffset) {
      const recoveryStart = Math.max(consumedOffset, start, end);
      if (recoveryStart >= source.length) break;
      const recoveryEnd = nextCodePointOffset(source, recoveryStart);
      const recoveryToken: Token = {
        kind: SyntaxKind.Unknown,
        text: source.slice(recoveryStart, recoveryEnd),
        value: source.slice(recoveryStart, recoveryEnd),
        start: recoveryStart,
        end: recoveryEnd,
        unterminated: false,
        scannerError: `TypeScript scanner made no progress at offset ${recoveryStart}; skipped one code point`,
      };
      tokens.push(recoveryToken);
      codeTokensOut?.push(recoveryToken);
      previousSignificantToken = recoveryToken;
      scanner.resetTokenState(recoveryEnd);
      consumedOffset = recoveryEnd;
      continue;
    }
    const token: Token = {
      kind,
      text: scanner.getTokenText(),
      value: scanner.getTokenValue(),
      start,
      end,
      unterminated: scanner.isUnterminated(),
    };
    const previousToken = previousSignificantToken;
    const previousTokenIsOperand = previousSignificantTokenIsOperand
      && !endsLiteralTypeAlias(literalTypeAlias, source, previousToken, start);
    tokens.push(token);
    if (isSignificantTokenInMode(modeAtScan, token)) {
      codeTokensOut?.push(token);
      literalTypeAlias = advanceLiteralTypeAlias(literalTypeAlias, token, previousSignificantToken, source);
      previousSignificantTokenIsOperand = isOperandInContext(token, previousSignificantToken, previousSignificantTokenIsOperand);
      previousSignificantToken = token;
    }
    consumedOffset = end;

    if (languageVariant === LanguageVariant.JSX) {
      if (
        modeAtScan === "code"
        && kind === SyntaxKind.LessThanToken
        && looksLikeJsxElementStart(source, start, previousToken, previousTokenIsOperand)
      ) {
        if (jsxExpressions.length > 0) jsxCodeReturnDepths.push(jsxDepth);
        jsxMode = "tag";
        jsxClosingTag = false;
      } else if (modeAtScan === "text") {
        const startsOpeningElement = kind === SyntaxKind.LessThanToken
          && looksLikeJsxElementStart(source, start);
        const startsClosingElement = kind === SyntaxKind.LessThanSlashToken
          && looksLikeJsxClosingElement(source, start);
        if (startsOpeningElement || startsClosingElement) {
          jsxMode = "tag";
          jsxClosingTag = startsClosingElement;
        } else if (kind === SyntaxKind.OpenBraceToken) {
          jsxExpressions.push({ returnMode: "text", depth: 1 });
          jsxMode = "code";
        }
      } else if (modeAtScan === "tag") {
        if (kind === SyntaxKind.OpenBraceToken) {
          jsxExpressions.push({ returnMode: "tag", depth: 1 });
          jsxMode = "code";
        } else if (kind === SyntaxKind.GreaterThanToken) {
          const selfClosing = previousToken?.kind === SyntaxKind.SlashToken;
          if (jsxClosingTag) jsxDepth = Math.max(0, jsxDepth - 1);
          else if (!selfClosing) jsxDepth += 1;
          jsxClosingTag = false;
          const codeReturnDepth = jsxCodeReturnDepths.at(-1);
          if (codeReturnDepth !== undefined && jsxDepth === codeReturnDepth) {
            jsxCodeReturnDepths.pop();
            jsxMode = "code";
          } else {
            jsxMode = jsxDepth > 0 ? "text" : "code";
          }
        }
      } else if (modeAtScan === "code" && jsxExpressions.length > 0) {
        const jsxExpression = jsxExpressions.at(-1)!;
        if (kind === SyntaxKind.OpenBraceToken) jsxExpression.depth += 1;
        else if (kind === SyntaxKind.CloseBraceToken) {
          jsxExpression.depth -= 1;
          if (jsxExpression.depth === 0) {
            jsxMode = jsxExpression.returnMode;
            jsxExpressions.pop();
          }
        }
      }
    }
  }
  return tokens;
}

export interface ScannedTypeScriptFile {
  readonly withTrivia: readonly TypeScriptSyntaxToken[];
  readonly codeTokens: readonly TypeScriptSyntaxToken[];
}

// NonTextFileMarkerTrivia is returned by TypeScript's scanner even when
// skipTrivia=true, so it must stay out of TRIVIA_SYNTAX_KINDS for token parity.
const TRIVIA_SYNTAX_KINDS: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.WhitespaceTrivia,
  SyntaxKind.NewLineTrivia,
  SyntaxKind.SingleLineCommentTrivia,
  SyntaxKind.MultiLineCommentTrivia,
  SyntaxKind.ConflictMarkerTrivia,
]);

function isLeadingShebangToken(token: Token): boolean {
  return token.kind === SyntaxKind.Unknown && token.start === 0 && token.text.startsWith("#!");
}

function isSkippedTriviaToken(token: Token): boolean {
  return TRIVIA_SYNTAX_KINDS.has(token.kind) || isLeadingShebangToken(token);
}

function isSignificantTokenInMode(modeAtScan: "code" | "tag" | "text", token: Token): boolean {
  return modeAtScan === "text" || !isSkippedTriviaToken(token);
}

/** Single-pass scan producing both full trivia tokens and non-trivia code tokens. */
export function scanTypeScriptFileOnce(source: string, jsx = false): ScannedTypeScriptFile {
  const codeTokens: TypeScriptSyntaxToken[] = [];
  const withTrivia = scanTokens(source, jsx ? LanguageVariant.JSX : LanguageVariant.Standard, false, codeTokens);
  return { withTrivia, codeTokens };
}

/** Shared context-aware tokenization for source attestation consumers. */
export function scanTypeScriptSyntaxTokens(source: string, jsx = false): TypeScriptSyntaxToken[] {
  return scanTokens(source, jsx ? LanguageVariant.JSX : LanguageVariant.Standard);
}

/** Shared bounded tokenization that retains comments and whitespace. */
export function scanTypeScriptSyntaxTokensWithTrivia(source: string, jsx = false): TypeScriptSyntaxToken[] {
  return scanTokens(source, jsx ? LanguageVariant.JSX : LanguageVariant.Standard, false);
}

function quotedCommentValues(comment: string): string[] {
  const values: string[] = [];
  for (let index = 0; index < comment.length; index += 1) {
    const quote = comment[index];
    if (quote !== '"' && quote !== "'") continue;
    let end = index + 1;
    while (end < comment.length) {
      if (comment[end] === "\\") {
        end += 2;
        continue;
      }
      if (comment[end] === quote) break;
      if (comment[end] === "\n" || comment[end] === "\r") break;
      end += 1;
    }
    if (comment[end] !== quote) continue;
    const literal = comment.slice(index, end + 1);
    const scanner = createScanner(true, LanguageVariant.Standard, literal);
    if (scanner.scan() === SyntaxKind.StringLiteral) values.push(scanner.getTokenValue());
    index = end;
  }
  return values;
}

/**
 * Conservative pre-compiler request inventory for owner-scoped exact hints.
 * All code strings and quoted comment/JSDoc strings are retained so an
 * unresolved foreign type reference cannot be hidden by another owner's hint.
 */
export function extractPotentialTypeScriptModuleSpecifiers(
  absoluteFile: string,
  source: string,
  preScannedTokensWithTrivia?: readonly TypeScriptSyntaxToken[],
): string[] {
  const languageVariant = languageVariantOf(absoluteFile);
  const specifiers = new Set<string>();
  const tokens = preScannedTokensWithTrivia ?? scanTokens(source, languageVariant, false);
  for (const token of tokens) {
    if (token.kind === SyntaxKind.StringLiteral || token.kind === SyntaxKind.NoSubstitutionTemplateLiteral) {
      specifiers.add(token.value);
    } else if (token.kind === SyntaxKind.SingleLineCommentTrivia || token.kind === SyntaxKind.MultiLineCommentTrivia) {
      for (const value of quotedCommentValues(token.text)) specifiers.add(value);
    }
  }
  return [...specifiers].sort(compareUtf8);
}

export function isStringToken(token: Token | undefined): token is Token {
  return token?.kind === SyntaxKind.StringLiteral || token?.kind === SyntaxKind.NoSubstitutionTemplateLiteral;
}

export function matchingParen(tokens: readonly Token[], openIndex: number): number | null {
  let depth = 0;
  for (let index = openIndex; index < tokens.length; index += 1) {
    if (tokens[index]!.kind === SyntaxKind.OpenParenToken) depth += 1;
    else if (tokens[index]!.kind === SyntaxKind.CloseParenToken) {
      depth -= 1;
      if (depth === 0) return index;
    }
  }
  return null;
}

export function isMemberName(tokens: readonly Token[], index: number): boolean {
  const previous = tokens[index - 1]?.kind;
  return previous === SyntaxKind.DotToken || previous === SyntaxKind.QuestionDotToken;
}

/** Whether a keyword only names a property, as in `exports.import` or `{ import: 1 }`. */
function isPropertyName(tokens: readonly Token[], index: number): boolean {
  return isMemberName(tokens, index) || tokens[index + 1]?.kind === SyntaxKind.ColonToken;
}

function isMetaProperty(tokens: readonly Token[], index: number): boolean {
  return tokens[index + 1]?.kind === SyntaxKind.DotToken;
}

/** The loading phases that can be called like `import()`. `import.meta` is not one of them. */
export const IMPORT_CALL_PHASES: ReadonlySet<string> = new Set(["defer", "source"]);

type ImportCallTokens = ReadonlyArray<Pick<Token, "kind" | "value">>;

function isTokenKindAt(tokens: ImportCallTokens, index: number, kind: SyntaxKind): boolean {
  return tokens[index]?.kind === kind;
}

function hasImportCallPhase(tokens: ImportCallTokens, importIndex: number): boolean {
  const phase = tokens[importIndex + 2];
  return phase !== undefined
    && isTokenKindAt(tokens, importIndex + 1, SyntaxKind.DotToken)
    && IMPORT_CALL_PHASES.has(phase.value);
}

/** Index of the `(` that calls `import`, `import.defer`, or `import.source` at `importIndex`. */
export function importCallOpenIndex(tokens: ImportCallTokens, importIndex: number): number | null {
  if (!isTokenKindAt(tokens, importIndex, SyntaxKind.ImportKeyword)) return null;
  const openIndex = importIndex + (hasImportCallPhase(tokens, importIndex) ? 3 : 1);
  return isTokenKindAt(tokens, openIndex, SyntaxKind.OpenParenToken) ? openIndex : null;
}

function isMethodDeclaration(tokens: readonly Token[], closeParen: number | null): boolean {
  return closeParen !== null && tokens[closeParen + 1]?.kind === SyntaxKind.OpenBraceToken;
}

/** What ends a clause that has no `from`, as in `export const x = 1` and `export function f(`. */
const AFTER_MODULE_CLAUSE: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.SemicolonToken,
  SyntaxKind.EqualsToken,
  SyntaxKind.OpenParenToken,
]);
/** What a list of names follows. After anything else, `{` opens a body, as in `export class C {`. */
const BEFORE_NAME_LIST: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.ImportKeyword,
  SyntaxKind.ExportKeyword,
  SyntaxKind.TypeKeyword,
  // Flow has `import typeof { Foo } from`.
  SyntaxKind.TypeOfKeyword,
  SyntaxKind.CommaToken,
]);
/** What follows a listed name, as `import` in `{ default as import }`. */
const AFTER_LISTED_NAME: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.AsKeyword,
  SyntaxKind.CommaToken,
  SyntaxKind.CloseBraceToken,
]);

/** Whether the token is an `import` or `export` that starts a declaration, not a name listed in braces. */
function startsDeclaration(token: Token, next: Token, insideBraces: boolean): boolean {
  if (token.kind !== SyntaxKind.ImportKeyword && token.kind !== SyntaxKind.ExportKeyword) return false;
  return !insideBraces || !AFTER_LISTED_NAME.has(next.kind);
}

function opensBody(tokens: readonly Token[], index: number): boolean {
  return tokens[index]!.kind === SyntaxKind.OpenBraceToken && !BEFORE_NAME_LIST.has(tokens[index - 1]!.kind);
}

/** Any other token stays in the clause, so that a malformed clause still leads to its module. */
function leavesModuleClause(tokens: readonly Token[], index: number, insideBraces: boolean): boolean {
  const { kind } = tokens[index]!;
  if (insideBraces) return kind === SyntaxKind.SemicolonToken;
  return AFTER_MODULE_CLAUSE.has(kind) || opensBody(tokens, index);
}

/** `export default from`x`` is a tagged template, so only a quoted string names a module. */
function isModuleFrom(tokens: readonly Token[], index: number): boolean {
  return tokens[index]?.kind === SyntaxKind.FromKeyword && tokens[index + 1]?.kind === SyntaxKind.StringLiteral;
}

/** The token at the index must have one after it. */
function endsModuleClause(tokens: readonly Token[], index: number, insideBraces: boolean): boolean {
  const token = tokens[index]!;
  const next = tokens[index + 1]!;
  return isModuleFrom(tokens, index) || startsDeclaration(token, next, insideBraces) || leavesModuleClause(tokens, index, insideBraces);
}

function isInsideBracesAfter({ kind }: Token, insideBraces: boolean): boolean {
  return kind === SyntaxKind.OpenBraceToken || (insideBraces && kind !== SyntaxKind.CloseBraceToken);
}

/**
 * The index of the token that ends the clause of the `import` or `export` at
 * `declarationIndex`: the `from` before a module specifier, or a token that
 * leaves the clause. The clause has no size limit. Every `import` or `export`
 * before the returned index is a name listed in braces.
 */
function moduleClauseEnd(tokens: readonly Token[], declarationIndex: number): number {
  let insideBraces = false;
  let index = declarationIndex + 1;
  while (index + 1 < tokens.length && !endsModuleClause(tokens, index, insideBraces)) {
    insideBraces = isInsideBracesAfter(tokens[index]!, insideBraces);
    index += 1;
  }
  return index;
}

/** The index of the `from` before the module specifier of the declaration, or -1. */
function moduleFromIndex(tokens: readonly Token[], clauseEnd: number): number {
  return isModuleFrom(tokens, clauseEnd) ? clauseEnd : -1;
}

/** What a default binding named `from` follows, as in `import type from from "module"`. */
const BEFORE_BINDING_NAME: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.ImportKeyword,
  SyntaxKind.TypeKeyword,
  SyntaxKind.TypeOfKeyword,
]);

/** Whether the token is the name of a default or a namespace binding, as in `* as from`. */
function isBindingName(tokens: readonly Token[], index: number): boolean {
  const before = tokens[index - 1]!.kind;
  return BEFORE_BINDING_NAME.has(before) || (before === SyntaxKind.AsKeyword && tokens[index - 2]!.kind === SyntaxKind.AsteriskToken);
}

/** Whether a stray `from` stands before the one at the index, as in `import { a } from from "module"`. */
function repeatsFrom(tokens: readonly Token[], fromIndex: number): boolean {
  return tokens[fromIndex - 1]!.kind === SyntaxKind.FromKeyword && !isBindingName(tokens, fromIndex - 1);
}

/** The index of `require` in `import name = require("module")`, or -1. */
function importEqualsRequireIndex(tokens: readonly Token[], clauseEnd: number): number {
  const expected = [SyntaxKind.EqualsToken, SyntaxKind.RequireKeyword, SyntaxKind.OpenParenToken];
  return expected.every((kind, offset) => tokens[clauseEnd + offset]?.kind === kind) ? clauseEnd + 1 : -1;
}

function namedBindingsAreEntirelyTypeOnly(tokens: readonly Token[], declarationIndex: number, fromIndex: number): boolean {
  const open = declarationIndex + 1;
  if (tokens[open]?.kind !== SyntaxKind.OpenBraceToken) return false;
  let segmentStart = open + 1;
  let sawSpecifier = false;
  const checkSegment = (end: number): boolean => {
    const segment = tokens.slice(segmentStart, end);
    if (segment.length === 0) return true;
    sawSpecifier = true;
    // `type` by itself (and the ambiguous `type as name`) imports a value
    // named "type". A genuine inline modifier is followed by the imported
    // name before an optional `as` alias.
    return segment.length >= 2
      && segment[0]?.kind === SyntaxKind.TypeKeyword
      && segment[1]?.kind !== SyntaxKind.AsKeyword;
  };
  for (let index = segmentStart; index < fromIndex; index += 1) {
    const kind = tokens[index]!.kind;
    if (kind === SyntaxKind.CommaToken) {
      if (!checkSegment(index)) return false;
      segmentStart = index + 1;
      continue;
    }
    if (kind === SyntaxKind.CloseBraceToken) {
      if (!checkSegment(index)) return false;
      return sawSpecifier && index + 1 === fromIndex;
    }
  }
  return false;
}

function containingTypeOnlyRange(
  ranges: readonly TypeOnlyDependencyRange[],
  offset: number,
  syntax?: TypeOnlyDependencyRange["syntax"],
): number {
  return ranges.findIndex((range) => (
    (syntax === undefined || range.syntax === syntax)
    && offset >= range.startOffset
    && offset < range.endOffset
  ));
}

/**
 * TypeScript 7 exposes its tokenizer independently from the native compiler.
 * Keep a small parser pass here so scanner recovery never turns malformed
 * source into a silently "complete" file. This pass validates the delimiter
 * structure used by import/export declarations and call expressions; scanner
 * diagnostics are added below as well.
 */
function typescriptParseDiagnostics(tokens: readonly Token[], source: string, relativePath: string, prepared: PreparedSource): Array<{ message: string; evidence: Evidence }> {
  const diagnostics: Array<{ message: string; evidence: Evidence }> = [];
  const add = (message: string, token: Token): void => {
    diagnostics.push({
      message: `TypeScript parser: ${message}`,
      evidence: span(source, token.start, token.end, relativePath, prepared.extractor, prepared.extractorVersion),
    });
  };
  const stack: Token[] = [];
  const pairs = new Map<SyntaxKind, SyntaxKind>([
    [SyntaxKind.OpenParenToken, SyntaxKind.CloseParenToken],
    [SyntaxKind.OpenBracketToken, SyntaxKind.CloseBracketToken],
    [SyntaxKind.OpenBraceToken, SyntaxKind.CloseBraceToken],
  ]);
  const openingFor = new Map<SyntaxKind, SyntaxKind>([...pairs].map(([opening, closing]) => [closing, opening]));
  for (const token of tokens) {
    if (pairs.has(token.kind)) {
      stack.push(token);
      continue;
    }
    const expectedOpening = openingFor.get(token.kind);
    if (expectedOpening === undefined) continue;
    const opening = stack.at(-1);
    if (opening?.kind === expectedOpening) {
      stack.pop();
      continue;
    }
    add(`unexpected ${SyntaxKind[token.kind] ?? "closing token"}`, token);
  }
  for (const opening of stack) {
    const expected = pairs.get(opening.kind);
    add(`${SyntaxKind[expected ?? SyntaxKind.Unknown] ?? "closing token"} expected`, opening);
  }

  // The standalone TS 7 tokenizer intentionally does not expose parse
  // diagnostics. Validate the declaration forms that define dependency sites
  // so balanced-but-invalid input cannot be reported as syntax-complete.
  const addIncompleteClause = (declarationIndex: number, clauseEnd: number): void => {
    const from = tokens.slice(declarationIndex + 1, clauseEnd + 1).findIndex(({ kind }) => kind === SyntaxKind.FromKeyword);
    if (from < 0) {
      add("FromKeyword expected in module declaration", tokens[clauseEnd]!);
      return;
    }
    const fromIndex = declarationIndex + 1 + from;
    add("module string literal expected after FromKeyword", tokens[fromIndex + 1] ?? tokens[fromIndex]!);
  };
  let clauseEnd = 0;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index]!;
    // A name listed in an `export`, as in `{ default as import }`, starts no declaration.
    if (token.kind === SyntaxKind.ExportKeyword && index >= clauseEnd) clauseEnd = moduleClauseEnd(tokens, index);
    if (token.kind === SyntaxKind.ImportKeyword && index >= clauseEnd) {
      const first = tokens[index + 1];
      if (
        first === undefined
        || isPropertyName(tokens, index)
        || first.kind === SyntaxKind.OpenParenToken
        || first.kind === SyntaxKind.DotToken
        || first.kind === SyntaxKind.StringLiteral
        || first.kind === SyntaxKind.NoSubstitutionTemplateLiteral
      ) continue;
      const bindingIndex = index + (first.kind === SyntaxKind.TypeKeyword ? 2 : 1);
      const binding = tokens[bindingIndex];
      if (binding === undefined) {
        add("import binding expected", token);
        continue;
      }
      // `import name = require("name")` is a complete import-equals form.
      if (
        binding.kind === SyntaxKind.Identifier
        && tokens[bindingIndex + 1]?.kind === SyntaxKind.EqualsToken
        && (tokens[bindingIndex + 2]?.kind === SyntaxKind.Identifier || tokens[bindingIndex + 2]?.kind === SyntaxKind.RequireKeyword)
        && tokens[bindingIndex + 2]?.value === "require"
      ) continue;
      clauseEnd = moduleClauseEnd(tokens, index);
      if (moduleFromIndex(tokens, clauseEnd) < 0) addIncompleteClause(index, clauseEnd);
      else if (repeatsFrom(tokens, clauseEnd)) add("module string literal expected after FromKeyword", tokens[clauseEnd]!);
      continue;
    }
    if (token.kind === SyntaxKind.ConstKeyword || token.kind === SyntaxKind.LetKeyword || token.kind === SyntaxKind.VarKeyword) {
      // TypeScript 7's standalone scanner represents the `const` in `as
      // const` as a ConstKeyword. It is the assertion type, not a variable
      // declaration, so do not apply declaration validation to it.
      if (token.kind === SyntaxKind.ConstKeyword && tokens[index - 1]?.kind === SyntaxKind.AsKeyword) continue;
      const declaration = tokens[index + 1];
      if (token.kind === SyntaxKind.ConstKeyword && declaration?.kind === SyntaxKind.EnumKeyword) continue;
      const identifierLike = declaration !== undefined && /^[$_\p{ID_Start}][$_\p{ID_Continue}]*$/u.test(declaration.text);
      if (
        declaration === undefined
        || (!identifierLike && ![SyntaxKind.Identifier, SyntaxKind.OpenBraceToken, SyntaxKind.OpenBracketToken].includes(declaration.kind))
      ) {
        add("variable declaration name or binding pattern expected", declaration ?? token);
      }
    }
  }
  return diagnostics.filter((diagnostic, index, all) => all.findIndex((candidate) => (
    candidate.message === diagnostic.message
    && candidate.evidence.start_line === diagnostic.evidence.start_line
    && candidate.evidence.start_column === diagnostic.evidence.start_column
  )) === index);
}

interface TokenizedSource {
  readonly prepared: PreparedSource;
  readonly tokens: readonly Token[];
}

/**
 * Astro input is a masked script frontmatter even when the component body
 * contains JSX-like markup. Files that can contain JSX must use the JSX
 * lexical variant so closing tags and JSX tokens are not reinterpreted as JS.
 */
function languageVariantOf(filePath: string): LanguageVariant {
  return canContainJsx(filePath) ? LanguageVariant.JSX : LanguageVariant.Standard;
}

export function tokenizeSource(
  absoluteFile: string,
  source: string,
  preScannedTokens?: readonly TypeScriptSyntaxToken[],
): TokenizedSource {
  const prepared = prepareSource(absoluteFile, source);
  const isAstro = path.extname(absoluteFile).toLowerCase() === ".astro";
  const scanned = isAstro ? undefined : preScannedTokens;
  return { prepared, tokens: scanned ?? scanTokens(prepared.input, languageVariantOf(absoluteFile)) };
}

interface ExtractedDependencies {
  dependencies: RawDependency[];
  parseErrors: Array<{ message: string; evidence: Evidence }>;
}

const ASTRO_SCRIPT_EXTRACTOR = { extractor: "astro-compiler-script", extractor_version: ASTRO_COMPILER_VERSION } as const;
const ASTRO_EXPRESSION_EXTRACTOR = { extractor: "astro-compiler-expression", extractor_version: ASTRO_COMPILER_VERSION } as const;

/** Limits a dependency to the environment that runs it, unless the profile leaves that one out. */
function runsOnlyIn(environment: ExecutionEnvironment): Pick<RawDependency, "environment"> {
  return WEB_ENVIRONMENTS.includes(environment) ? { environment } : {};
}

function scriptSourceDependency(source: string, relativePath: string, { specifier, start, end }: AstroScriptSource): RawDependency {
  const { extractor, extractor_version: extractorVersion } = ASTRO_SCRIPT_EXTRACTOR;
  return {
    kind: "side_effect_import",
    edgeKind: "side_effect_imports",
    specifier,
    literal: true,
    typeOnly: false,
    evidence: span(source, start, end, relativePath, extractor, extractorVersion),
    ...runsOnlyIn("browser"),
  };
}

function templateCodeTokens(source: string, { kind, parts }: AstroTemplateCode): Token[] {
  const start = parts[0]?.start ?? 0;
  // Spaces stand for the elements inside an expression, which keeps its strings and offsets whole.
  const code = parts.reduce((text, part) => text.padEnd(part.start - start) + source.slice(part.start, part.end), "");
  // The expression of an attribute still contains its elements.
  return scanTokens(code, kind === "script" ? LanguageVariant.Standard : LanguageVariant.JSX)
    .map((token) => ({ ...token, start: token.start + start, end: token.end + start }));
}

/** A dependency of template code, with the extractor that found the code and the environment that runs it. */
export function inAstroTemplate(kind: AstroTemplateCode["kind"], dependency: RawDependency): RawDependency {
  const isScript = kind === "script";
  return {
    ...dependency,
    // Astro evaluates the expressions while it renders the page on the server.
    ...runsOnlyIn(isScript ? "browser" : "server"),
    evidence: { ...dependency.evidence, ...(isScript ? ASTRO_SCRIPT_EXTRACTOR : ASTRO_EXPRESSION_EXTRACTOR) },
  };
}

interface TokenizedTemplateCode extends Pick<AstroTemplateCode, "kind"> {
  readonly tokens: readonly Token[];
}

interface TokenizedAstroTemplate {
  readonly code: readonly TokenizedTemplateCode[];
  readonly scriptSources: readonly AstroScriptSource[];
}

/** The code outside the frontmatter. Empty unless the Astro compiler could read the source. */
export function tokenizeAstroTemplate(source: string, root: RootNode | undefined, wanted?: RegExp): TokenizedAstroTemplate {
  if (root === undefined) return { code: [], scriptSources: [] };
  const { code, scriptSources } = collectAstroTemplateSources(root, source, wanted);
  return { code: code.map((item) => ({ kind: item.kind, tokens: templateCodeTokens(source, item) })), scriptSources };
}

function templateCodeDependencies(source: string, relativePath: string, { kind, tokens }: TokenizedTemplateCode): ExtractedDependencies {
  // The compiler removes the types from scripts and expressions, so both are TypeScript.
  const { dependencies, parseErrors } = extractDependencies("template.ts", relativePath, source, [], tokens);
  return {
    dependencies: dependencies.map((dependency) => inAstroTemplate(kind, dependency)),
    // Astro markup is not quite JSX, so errors in an expression say nothing.
    parseErrors: kind === "script"
      ? parseErrors.map((error) => ({ ...error, evidence: { ...error.evidence, ...ASTRO_SCRIPT_EXTRACTOR } }))
      : [],
  };
}

function extractAstroTemplate(source: string, relativePath: string, root: RootNode | undefined): ExtractedDependencies {
  const { code, scriptSources } = tokenizeAstroTemplate(source, root);
  const extracted = code.map((item) => templateCodeDependencies(source, relativePath, item));
  return {
    dependencies: [
      ...extracted.flatMap((item) => item.dependencies),
      ...scriptSources.map((item) => scriptSourceDependency(source, relativePath, item)),
    ],
    parseErrors: extracted.flatMap((item) => item.parseErrors),
  };
}

export function extractDependencies(
  absoluteFile: string,
  relativePath: string,
  source: string,
  parserTypeOnlyRanges: readonly TypeOnlyDependencyRange[] = [],
  preScannedTokens?: readonly TypeScriptSyntaxToken[],
  commentDependencies: readonly CommentDependency[] = [],
): ExtractedDependencies & { fallbackReason?: string } {
  const { prepared, tokens } = tokenizeSource(absoluteFile, source, preScannedTokens);
  const dependencies: RawDependency[] = [];
  const matchedTypeOnlyRanges = new Set<number>();
  function add(
    startIndex: number,
    endIndex: number,
    expressionStart: number,
    expressionEnd: number,
    literal: string | null,
    kind: string,
    edgeKind: RawDependency["edgeKind"],
    typeOnly = false,
  ): RawDependency {
    const dependency: RawDependency = {
      kind,
      edgeKind,
      specifier: literal ?? source.slice(expressionStart, expressionEnd).trim(),
      literal: literal !== null,
      typeOnly,
      evidence: span(source, startIndex, endIndex, relativePath, prepared.extractor, prepared.extractorVersion, typeOnly ? "type_only=true" : undefined),
      ...(prepared.precisionHint ? { precisionHint: prepared.precisionHint } : {}),
    };
    dependencies.push(dependency);
    return dependency;
  }
  let clauseEnd = 0;
  /** The `)` of each glob, by its `(`. Type arguments before the `(` can name modules. */
  const globCloseIndexes = new Map<number, number>();
  for (let index = 0; index < tokens.length; index += 1) {
    index = globCloseIndexes.get(index) ?? index;
    const token = tokens[index]!;
    // An `import` or `export` in a clause is a listed name. Searching from it would read the clause again.
    const isInsideClause = index < clauseEnd;
    // `exports.import` names a property. It is neither a declaration nor a dynamic import.
    if (token.kind === SyntaxKind.ImportKeyword && isPropertyName(tokens, index)) continue;
    const importOpenIndex = importCallOpenIndex(tokens, index);
    if (importOpenIndex !== null) {
      const close = matchingParen(tokens, importOpenIndex);
      // Only a bare `import(...) {` can be a method that is named `import`.
      if (importOpenIndex === index + 1 && isMethodDeclaration(tokens, close)) {
        index = close!;
        continue;
      }
      const expressionTokens = tokens.slice(importOpenIndex + 1, close ?? undefined);
      // Import attributes/options are subsequent arguments. Resolution is
      // determined solely by the first argument, which remains literal for
      // `import("./data.json", { with: { type: "json" } })`.
      const first = expressionTokens[0];
      const literal = isStringToken(first)
        && (expressionTokens.length === 1 || expressionTokens[1]?.kind === SyntaxKind.CommaToken)
        ? first
        : null;
      const expressionStart = expressionTokens[0]?.start ?? tokens[importOpenIndex]!.end;
      const expressionEnd = expressionTokens.at(-1)?.end ?? expressionStart;
      const end = close === null ? expressionEnd : tokens[close]!.end;
      const typeOnlyRange = containingTypeOnlyRange(parserTypeOnlyRanges, token.start, "import_type");
      const typeOnly = typeOnlyRange >= 0;
      if (typeOnly) matchedTypeOnlyRanges.add(typeOnlyRange);
      add(
        token.start,
        end,
        expressionStart,
        expressionEnd,
        literal?.value ?? null,
        typeOnly ? "type_import" : "dynamic_import",
        typeOnly ? "imports" : "lazy_imports",
        typeOnly,
      );
      if (close !== null) index = close;
      continue;
    }
    const globOpenIndex = token.kind === SyntaxKind.ImportKeyword ? globCallOpenIndex(tokens, index) : null;
    const globCloseIndex = globOpenIndex === null ? null : matchingParen(tokens, globOpenIndex);
    if (globOpenIndex !== null && globCloseIndex !== null) {
      const glob = readGlobImport(tokens.slice(globOpenIndex + 1, globCloseIndex));
      const kinds = glob?.isEager ? { kind: "import", edgeKind: "imports" } as const : { kind: "dynamic_import", edgeKind: "lazy_imports" } as const;
      const { end } = tokens[globCloseIndex]!;
      const dependency = add(token.start, end, tokens[globOpenIndex]!.end, tokens[globCloseIndex]!.start, null, kinds.kind, kinds.edgeKind);
      if (glob !== null) dependency.globPatterns = glob.patterns;
      globCloseIndexes.set(globOpenIndex, globCloseIndex);
      continue;
    }
    // `import.meta` is a meta-property, not a declaration or dynamic import.
    // Do not let a later `from`-shaped token in the same statement turn it
    // into a synthetic dependency site.
    if (token.kind === SyntaxKind.ImportKeyword && isMetaProperty(tokens, index)) continue;
    if (token.kind === SyntaxKind.ImportKeyword && !isInsideClause) {
      const first = tokens[index + 1];
      const parserRange = containingTypeOnlyRange(parserTypeOnlyRanges, token.start, "declaration");
      if (parserRange >= 0) matchedTypeOnlyRanges.add(parserRange);
      const sideEffect = isStringToken(first);
      let literalIndex = sideEffect ? index + 1 : -1;
      clauseEnd = sideEffect ? index : moduleClauseEnd(tokens, index);
      const fromIndex = moduleFromIndex(tokens, clauseEnd);
      if (fromIndex >= 0) literalIndex = fromIndex + 1;
      const requireIndex = importEqualsRequireIndex(tokens, clauseEnd);
      const typeOnly = first?.kind === SyntaxKind.TypeKeyword
        || parserRange >= 0
        || (fromIndex >= 0 && namedBindingsAreEntirelyTypeOnly(tokens, index, fromIndex));
      if (requireIndex >= 0 && isStringToken(tokens[requireIndex + 2])) literalIndex = requireIndex + 2;
      const literal = tokens[literalIndex];
      if (literal && isStringToken(literal)) {
        const close = requireIndex >= 0 ? matchingParen(tokens, requireIndex + 1) : null;
        add(token.start, close === null ? literal.end : tokens[close]!.end, literal.start, literal.end, literal.value, requireIndex >= 0 ? typeOnly ? "type_import_equals" : "require" : typeOnly ? "type_import" : sideEffect ? "side_effect_import" : "import", sideEffect ? "side_effect_imports" : "imports", typeOnly);
        index = close ?? literalIndex;
      }
      continue;
    }
    if (token.kind === SyntaxKind.ExportKeyword && !isInsideClause) {
      const parserRange = containingTypeOnlyRange(parserTypeOnlyRanges, token.start, "declaration");
      if (parserRange >= 0) matchedTypeOnlyRanges.add(parserRange);
      clauseEnd = moduleClauseEnd(tokens, index);
      const fromIndex = moduleFromIndex(tokens, clauseEnd);
      const literalIndex = fromIndex >= 0 ? fromIndex + 1 : -1;
      const typeOnly = tokens[index + 1]?.kind === SyntaxKind.TypeKeyword
        || parserRange >= 0
        || (fromIndex >= 0 && namedBindingsAreEntirelyTypeOnly(tokens, index, fromIndex));
      const literal = tokens[literalIndex];
      if (literal && isStringToken(literal)) {
        add(token.start, literal.end, literal.start, literal.end, literal.value, typeOnly ? "type_reexport" : "reexport", "reexports", typeOnly);
        index = literalIndex;
      }
      continue;
    }
    if (
      (token.kind === SyntaxKind.Identifier || token.kind === SyntaxKind.RequireKeyword)
      && token.value === "require"
      && tokens[index + 1]?.kind === SyntaxKind.OpenParenToken
      && !isMemberName(tokens, index)
    ) {
      const close = matchingParen(tokens, index + 1);
      if (isMethodDeclaration(tokens, close)) {
        index = close!;
        continue;
      }
      const expressionTokens = close === null ? tokens.slice(index + 2) : tokens.slice(index + 2, close);
      const only = expressionTokens.length === 1 && isStringToken(expressionTokens[0]) ? expressionTokens[0] : null;
      const expressionStart = expressionTokens[0]?.start ?? tokens[index + 1]!.end;
      const expressionEnd = expressionTokens.at(-1)?.end ?? expressionStart;
      add(token.start, close === null ? expressionEnd : tokens[close]!.end, expressionStart, expressionEnd, only?.value ?? null, "require", "imports");
      if (close !== null) index = close;
    }
  }

  // The normal tokenizer deliberately skips comments. Recover parser-confirmed
  // ImportType nodes stored in JSDoc without treating arbitrary prose or a
  // textual `import()` example as a dependency site.
  for (const [rangeIndex, range] of parserTypeOnlyRanges.entries()) {
    if (range.syntax !== "import_type" || matchedTypeOnlyRanges.has(rangeIndex)) continue;
    const boundedStart = Math.max(0, Math.min(source.length, range.startOffset));
    const boundedEnd = Math.max(boundedStart, Math.min(source.length, range.endOffset));
    const rangeSource = source.slice(boundedStart, boundedEnd);
    const importMatch = /\bimport\s*\(/u.exec(rangeSource);
    if (importMatch?.index === undefined) continue;
    const importStart = boundedStart + importMatch.index;
    const rangeTokens = scanTokens(source.slice(importStart, boundedEnd), LanguageVariant.Standard);
    const importIndex = rangeTokens.findIndex((candidate) => candidate.kind === SyntaxKind.ImportKeyword);
    if (importIndex < 0 || rangeTokens[importIndex + 1]?.kind !== SyntaxKind.OpenParenToken) continue;
    const close = matchingParen(rangeTokens, importIndex + 1);
    const expressionTokens = close === null ? rangeTokens.slice(importIndex + 2) : rangeTokens.slice(importIndex + 2, close);
    const first = expressionTokens[0];
    const literal = isStringToken(first)
      && (expressionTokens.length === 1 || expressionTokens[1]?.kind === SyntaxKind.CommaToken)
      ? first
      : null;
    const expressionStart = importStart + (expressionTokens[0]?.start ?? rangeTokens[importIndex + 1]!.end);
    const expressionEnd = importStart + (expressionTokens.at(-1)?.end ?? expressionTokens[0]?.start ?? rangeTokens[importIndex + 1]!.end);
    const dependencyEnd = importStart + (close === null ? expressionEnd - importStart : rangeTokens[close]!.end);
    add(
      importStart + rangeTokens[importIndex]!.start,
      dependencyEnd,
      expressionStart,
      expressionEnd,
      literal?.value ?? null,
      "type_import",
      "imports",
      true,
    );
  }
  for (const { startOffset, endOffset, specifier, syntax } of commentDependencies) {
    const dependency = add(startOffset, endOffset, startOffset, endOffset, specifier, "type_import", "imports", true);
    if (syntax === "reference_path") dependency.isFilePath = true;
  }
  const template = extractAstroTemplate(source, relativePath, prepared.astroRoot);
  dependencies.push(...template.dependencies);
  dependencies.sort((left, right) => (
    left.evidence.start_line - right.evidence.start_line
    || left.evidence.start_column - right.evidence.start_column
    || compareUtf8(left.kind, right.kind)
    || compareUtf8(left.specifier, right.specifier)
  ));
  const parseErrors = [...typescriptParseDiagnostics(tokens, source, relativePath, prepared), ...template.parseErrors];
  for (const token of tokens.filter((candidate) => candidate.unterminated || candidate.scannerError !== undefined)) {
    parseErrors.push({
      message: token.scannerError ?? `Unterminated ${SyntaxKind[token.kind] ?? "token"}`,
      evidence: span(source, token.start, token.end, relativePath, prepared.extractor, prepared.extractorVersion),
    });
  }
  return {
    dependencies,
    parseErrors,
    ...(prepared.fallbackReason ? { fallbackReason: prepared.fallbackReason } : {}),
  };
}

const INVALID_MANIFEST_REASON = "external_package_manifest_invalid";
/** For an import that leads to a file only with `baseUrl`. */
export const BASE_URL_REASON = "tsconfig_base_url_not_applied";
const BASE_URL_MESSAGE = "compilerOptions.baseUrl is not applied, because TypeScript 7 removed it; use paths relative to the config";
/** The specifier has no name that npm accepts, so it is more likely an alias that the scan did not read. */
const INVALID_PACKAGE_NAME_REASON = "package_name_invalid";

/** A bundler plugin or an unlisted runtime makes a module such as `virtual:x`, which may load files of the repository. */
const VIRTUAL_MODULE_REASON = "virtual_module_unresolved";

/** Whether a manifest, a lockfile or an installation shows the package that the import leads to. */
function leadsToListedPackage({ targets, reason }: Resolution): boolean {
  return targets.length > 0 && !(reason ?? "").split(",").includes(UNLISTED_PACKAGE_REASON);
}

/** Every distinct reason, with one for a path alias that leads to no file. */
function unresolvedReasons(missedAlias: ProjectAliasLookup | null, reasons: ReadonlyArray<string | null | undefined>): string {
  const aliasReason = missedAlias === null ? [] : ["path_alias_target_not_found"];
  const known = reasons.filter((reason): reason is string => typeof reason === "string" && reason !== "");
  return [...new Set([...aliasReason, ...known])].sort(compareUtf8).join(",");
}

/** For an import that leads to `unlocated` only with `baseUrl`, unless its installation is repaired. */
function unresolvedWithoutBaseUrl(missedAlias: ProjectAliasLookup | null, installationProblem: string | null, unlocated: UnlocatedTargets): Resolution {
  return {
    status: "unresolved",
    precision: "heuristic",
    targets: [],
    reason: unresolvedReasons(missedAlias, [installationProblem, BASE_URL_REASON]),
    unlocated,
  };
}

/** Whether the alias says where an import leads. */
function namesTarget({ files, missedBases }: AliasLookup): boolean {
  return files.length > 0 || missedBases.length > 0;
}

/** Whether the name is a directory of `node_modules`. `@scope` holds packages, and `@/..` leads out of its scope. */
function canBeInstalled(name: string): boolean {
  return /^(?:@[^/]*\/[^/]+|[^@/][^/]*)$/u.test(name) && !/(?:^|\/)\.{1,2}$/u.test(name);
}

/**
 * Drops a bundler query such as `?raw`, or a fragment, which names no package.
 * A scheme reads its own query, and so does a loader in `loader?option!./x`.
 */
function withoutQuery(specifier: string): string {
  if (hasScheme(specifier) || specifier.includes("!")) return specifier;
  // A `#` at the start names an import of the package itself.
  const end = specifier.search(/(?<!^)[?#]/u);
  return end < 0 ? specifier : specifier.slice(0, end);
}

export function packageNameOf(specifier: string): string {
  const segments = withoutQuery(specifier).split("/");
  return segments.slice(0, specifier.startsWith("@") ? 2 : 1).join("/");
}

function subpathOf(specifier: string): string {
  const packageName = packageNameOf(specifier);
  // A query that TypeScript keeps on a package root names no file in it.
  return specifier === packageName ? "." : `./${specifier.slice(packageName.length).replace(/^\//u, "")}`;
}

interface ConditionalStringTarget {
  value: string;
  /** Package.json keys which selected this declaration, for diagnostics. */
  conditions: string[];
  /** Exact profile/conditional predicates under which this target is selected. */
  guards: Condition[];
}

interface PackageEntrySelection {
  targets: ConditionalStringTarget[];
  /**
   * Targets that some branches of the search selected (an environment or a
   * custom condition), unused because another branch failed. A runtime search
   * does not check that their files exist.
   */
  droppedTargets?: ConditionalStringTarget[];
  /** The dropped targets may still apply, because no other branch fails whatever the unknown conditions are. */
  mayApplyDropped?: boolean;
  /** The search decided every branch. A limit or an unsupported selector ends it early. */
  searchComplete: boolean;
  exportsDefined: boolean;
  matched: boolean;
  reason: string | null;
}

type ModuleResolutionKind = "import" | "require";

function moduleResolutionKind(dependencyKind: string): ModuleResolutionKind {
  return ["require", "require_call", "require_resolve", "import_equals", "type_import_equals"].includes(dependencyKind)
    ? "require"
    : "import";
}

interface PackageMapEntry {
  value: unknown;
  capture?: string;
  invalid?: boolean;
}

type ConditionalSearchState = "target" | "missing" | "blocked" | "invalid" | "unsupported" | "exhausted";

interface ConditionalSearchResult {
  state: ConditionalSearchState;
  guards: Condition[];
  conditions: string[];
  value?: string;
}

interface ConditionalSearchOptions {
  environment: string;
  typeOnly: boolean;
  moduleKind: ModuleResolutionKind;
  customConditions: ReadonlySet<string>;
  targetKind: "exports" | "imports";
  patternCapture?: string;
  probe: (value: string) => boolean | Promise<boolean>;
  budget: { remaining: number };
}

interface SemanticVersion {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

interface PartialSemanticVersion {
  version: SemanticVersion;
  majorWildcard: boolean;
  minorWildcard: boolean;
  patchWildcard: boolean;
}

type VersionComparatorOperator = "<" | "<=" | "=" | ">=" | ">";

interface VersionComparator {
  operator: VersionComparatorOperator;
  operand: SemanticVersion;
}

const TYPESCRIPT_VERSION: SemanticVersion = { major: 7, minor: 0, patch: 2, prerelease: [] };
const UINT32_MAX = 0xffff_ffff;
const UINT32_MODULUS = 0x1_0000_0000;
const VERSION_ZERO: SemanticVersion = { major: 0, minor: 0, patch: 0, prerelease: ["0"] };
const MAX_CONDITIONAL_TARGET_NODES = 512;
const MAX_CONDITIONAL_TARGET_DEPTH = 32;

function compareVersions(left: SemanticVersion, right: SemanticVersion): number {
  for (const key of ["major", "minor", "patch"] as const) {
    const difference = left[key] - right[key];
    if (difference !== 0) return difference;
  }
  if (left.prerelease.length === 0 || right.prerelease.length === 0) {
    return left.prerelease.length === right.prerelease.length ? 0 : left.prerelease.length === 0 ? 1 : -1;
  }
  for (let index = 0; index < Math.max(left.prerelease.length, right.prerelease.length); index += 1) {
    const leftPart = left.prerelease[index];
    const rightPart = right.prerelease[index];
    if (leftPart === undefined || rightPart === undefined) return leftPart === rightPart ? 0 : leftPart === undefined ? -1 : 1;
    if (leftPart === rightPart) continue;
    const leftNumeric = /^(?:0|[1-9]\d*)$/u.test(leftPart);
    const rightNumeric = /^(?:0|[1-9]\d*)$/u.test(rightPart);
    if (leftNumeric && rightNumeric) {
      return leftPart.length - rightPart.length || compareUtf8(leftPart, rightPart);
    }
    if (leftNumeric !== rightNumeric) return leftNumeric ? -1 : 1;
    return compareUtf8(leftPart, rightPart);
  }
  return 0;
}

function parsePartialVersion(value: string): PartialSemanticVersion | null {
  const match = value.match(/^([x*0]|[1-9]\d*)(?:\.([x*0]|[1-9]\d*)(?:\.([x*0]|[1-9]\d*)(?:-([a-z0-9-.]+))?(?:\+([a-z0-9-.]+))?)?)?$/iu);
  if (match === null) return null;
  const majorText = match[1]!;
  const minorText = match[2] ?? "*";
  const patchText = match[3] ?? "*";
  const majorWildcard = /^(?:x|\*)$/iu.test(majorText);
  const minorWildcard = /^(?:x|\*)$/iu.test(minorText);
  const patchWildcard = /^(?:x|\*)$/iu.test(patchText);
  let major = 0;
  let minor = 0;
  let patch = 0;
  if (!majorWildcard) {
    major = Number(majorText);
    if (!Number.isInteger(major) || major > UINT32_MAX) return null;
    if (!minorWildcard) {
      minor = Number(minorText);
      if (!Number.isInteger(minor) || minor > UINT32_MAX) return null;
      if (!patchWildcard) {
        patch = Number(patchText);
        if (!Number.isInteger(patch) || patch > UINT32_MAX) return null;
      }
    }
  }
  return {
    version: {
      major,
      minor,
      patch,
      prerelease: match[4] === undefined ? [] : match[4].split("."),
    },
    majorWildcard,
    minorWildcard,
    patchWildcard,
  };
}

function incrementMajor(version: SemanticVersion): SemanticVersion {
  return { major: (version.major + 1) % UINT32_MODULUS, minor: 0, patch: 0, prerelease: [] };
}

function incrementMinor(version: SemanticVersion): SemanticVersion {
  return { major: version.major, minor: (version.minor + 1) % UINT32_MODULUS, patch: 0, prerelease: [] };
}

function incrementPatch(version: SemanticVersion): SemanticVersion {
  return { major: version.major, minor: version.minor, patch: (version.patch + 1) % UINT32_MODULUS, prerelease: [] };
}

function cloneVersion(version: SemanticVersion, prerelease = version.prerelease): SemanticVersion {
  return { major: version.major, minor: version.minor, patch: version.patch, prerelease: [...prerelease] };
}

function parseComparator(operatorText: string, value: string): VersionComparator[] | null {
  const partial = parsePartialVersion(value);
  if (partial === null) return null;
  if (partial.majorWildcard) {
    return operatorText === "<" || operatorText === ">"
      ? [{ operator: "<", operand: VERSION_ZERO }]
      : [];
  }
  if (operatorText === "~") {
    return [
      { operator: ">=", operand: partial.version },
      { operator: "<", operand: partial.minorWildcard ? incrementMajor(partial.version) : incrementMinor(partial.version) },
    ];
  }
  if (operatorText === "^") {
    const upper = partial.version.major > 0 || partial.minorWildcard
      ? incrementMajor(partial.version)
      : partial.version.minor > 0 || partial.patchWildcard
        ? incrementMinor(partial.version)
        : incrementPatch(partial.version);
    return [
      { operator: ">=", operand: partial.version },
      { operator: "<", operand: upper },
    ];
  }
  if (operatorText === "<" || operatorText === ">=") {
    const operand = partial.minorWildcard || partial.patchWildcard
      ? cloneVersion(partial.version, ["0"])
      : partial.version;
    return [{ operator: operatorText, operand }];
  }
  if (operatorText === "<=" || operatorText === ">") {
    let operator: VersionComparatorOperator = operatorText;
    let operand = partial.version;
    if (partial.minorWildcard) {
      operator = operatorText === "<=" ? "<" : ">=";
      operand = cloneVersion(incrementMajor(partial.version), ["0"]);
    } else if (partial.patchWildcard) {
      operator = operatorText === "<=" ? "<" : ">=";
      operand = cloneVersion(incrementMinor(partial.version), ["0"]);
    }
    return [{ operator, operand }];
  }
  if (operatorText !== "" && operatorText !== "=") return null;
  if (partial.minorWildcard || partial.patchWildcard) {
    const lower = cloneVersion(partial.version, ["0"]);
    const upper = cloneVersion(
      partial.minorWildcard ? incrementMajor(partial.version) : incrementMinor(partial.version),
      ["0"],
    );
    return [
      { operator: ">=", operand: lower },
      { operator: "<", operand: upper },
    ];
  }
  return [{ operator: "=", operand: partial.version }];
}

function parseHyphenRange(lowerText: string, upperText: string): VersionComparator[] | null {
  const lower = parsePartialVersion(lowerText);
  const upper = parsePartialVersion(upperText);
  if (lower === null || upper === null) return null;
  const comparators: VersionComparator[] = [];
  if (!lower.majorWildcard) comparators.push({ operator: ">=", operand: lower.version });
  if (!upper.majorWildcard) {
    if (upper.minorWildcard) comparators.push({ operator: "<", operand: incrementMajor(upper.version) });
    else if (upper.patchWildcard) comparators.push({ operator: "<", operand: incrementMinor(upper.version) });
    else comparators.push({ operator: "<=", operand: upper.version });
  }
  return comparators;
}

function matchesComparator(comparator: VersionComparator): boolean {
  const comparison = compareVersions(TYPESCRIPT_VERSION, comparator.operand);
  if (comparator.operator === "<") return comparison < 0;
  if (comparator.operator === "<=") return comparison <= 0;
  if (comparator.operator === "=") return comparison === 0;
  if (comparator.operator === ">=") return comparison >= 0;
  return comparison > 0;
}

function trimTypeScriptVersionSpace(value: string): string {
  // TypeScript's Go implementation uses strings.TrimSpace at range
  // boundaries, while its regexp `\\s` is the smaller ASCII/RE2 set below.
  return value.replace(
    /^[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/gu,
    "",
  );
}

/** Mirrors the full range forms accepted by TypeScript's versioned `types@` keys. */
function matchesTypeScriptVersionRange(range: string): boolean | null {
  const alternatives: VersionComparator[][] = [];
  for (const rawAlternative of trimTypeScriptVersionSpace(range).split("||")) {
    const alternative = trimTypeScriptVersionSpace(rawAlternative);
    if (alternative === "") continue;
    const hyphen = alternative.match(/^([a-z0-9+.*-]+)[ \t\n\f\r]+-[ \t\n\f\r]+([a-z0-9+.*-]+)$/iu);
    if (hyphen) {
      const comparators = parseHyphenRange(hyphen[1]!, hyphen[2]!);
      if (comparators === null) return null;
      alternatives.push(comparators);
      continue;
    }
    const comparators: VersionComparator[] = [];
    for (const simple of alternative.split(/[ \t\n\f\r]+/u)) {
      const match = trimTypeScriptVersionSpace(simple).match(/^([~^<>=]|<=|>=)?[ \t\n\f\r]*([a-z0-9+.*-]+)$/iu);
      if (match === null) return null;
      const parsed = parseComparator(match[1] ?? "", match[2]!);
      if (parsed === null) return null;
      comparators.push(...parsed);
    }
    alternatives.push(comparators);
  }
  if (alternatives.length === 0) return true;
  return alternatives.some((alternative) => {
    for (const comparator of alternative) {
      if (!matchesComparator(comparator)) return false;
    }
    return true;
  });
}

function customConditionKey(key: string): string {
  return `package.exports.condition:${key}`;
}

function isArrayIndexProperty(key: string): boolean {
  if (!/^(?:0|[1-9]\d*)$/u.test(key)) return false;
  const value = Number(key);
  return Number.isSafeInteger(value) && value >= 0 && value < 0xffff_ffff;
}

function selectorState(
  key: string,
  options: ConditionalSearchOptions,
): { state: boolean | "unknown" | "unsupported"; guard?: Condition } {
  if (key === "default") return { state: true };
  if (key === "import" || key === "require") return { state: key === options.moduleKind || options.customConditions.has(key) };
  if (key === "types") return { state: options.typeOnly };
  if (key.startsWith("types@")) {
    if (!options.typeOnly) return { state: false };
    const matches = matchesTypeScriptVersionRange(key.slice("types@".length));
    // TypeScript treats an unparseable versioned key as non-applicable and
    // continues evaluating later conditions (usually `types` or `default`).
    return { state: matches ?? false };
  }
  // Once `types` is active, browser/node/mode and arbitrary package conditions
  // must not shadow a later `types` declaration, unless the tsconfig names them.
  if (options.typeOnly) return { state: options.customConditions.has(key) };
  if (key === "browser") {
    return { state: options.environment === "browser", guard: { op: "eq", key: "environment", value: "browser" } };
  }
  if (key === "node" || key === "node-addons") {
    return { state: options.environment === "server", guard: { op: "eq", key: "environment", value: "server" } };
  }
  if (key === "production") return { state: true, guard: { op: "eq", key: "mode", value: "production" } };
  if (key === "development") return { state: false };
  return { state: "unknown" };
}

async function searchConditionalTarget(
  value: unknown,
  options: ConditionalSearchOptions,
  guards: Condition[] = [],
  conditions: string[] = [],
  depth = 0,
): Promise<ConditionalSearchResult[]> {
  options.budget.remaining -= 1;
  if (depth > MAX_CONDITIONAL_TARGET_DEPTH || options.budget.remaining < 0) {
    return [{ state: "exhausted", guards, conditions }];
  }
  if (value === null) return [{ state: "blocked", guards, conditions }];
  if (typeof value === "string") {
    const target = options.patternCapture === undefined ? value : value.replaceAll("*", options.patternCapture);
    if (!packageTargetIsSyntacticallyValid(target, options.targetKind)) {
      return [{ state: "invalid", guards, conditions }];
    }
    // Node treats a syntactically valid runtime string as terminal even when
    // its file is absent. TypeScript's type probe may advance array/object
    // fallbacks when the substitution cannot be loaded.
    if (!options.typeOnly || await options.probe(target)) {
      return [{ state: "target", value: target, guards, conditions }];
    }
    return [{ state: "missing", guards, conditions }];
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return [{ state: options.typeOnly ? "missing" : "blocked", guards, conditions }];
    }
    let pending: ConditionalSearchResult[] = [{ state: "missing", guards, conditions }];
    const terminal: ConditionalSearchResult[] = [];
    for (let index = 0; index < value.length && pending.length > 0; index += 1) {
      const nextPending: ConditionalSearchResult[] = [];
      for (const branch of pending) {
        const results = await searchConditionalTarget(
          value[index],
          options,
          branch.guards,
          [...branch.conditions, `fallback[${index}]`],
          depth + 1,
        );
        for (const result of results) {
          if (result.state === "missing" || result.state === "invalid") {
            nextPending.push({ ...result, conditions: branch.conditions });
          }
          else terminal.push(result);
        }
      }
      if (nextPending.length > 128) {
        return [...terminal, { state: "exhausted", guards, conditions }];
      }
      pending = nextPending;
    }
    return [...terminal, ...pending];
  }
  if (typeof value !== "object") return [{ state: "invalid", guards, conditions }];

  let pending: ConditionalSearchResult[] = [{ state: "missing", guards, conditions }];
  const terminal: ConditionalSearchResult[] = [];
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (pending.length === 0) break;
    if (isArrayIndexProperty(key)) {
      return [...terminal, { state: "invalid", guards, conditions }];
    }
    const selector = selectorState(key, options);
    if (selector.state === false) continue;
    if (selector.state === "unsupported") {
      return [...terminal, { state: "unsupported", guards, conditions: [...conditions, key] }];
    }
    const nextPending: ConditionalSearchResult[] = [];
    for (const branch of pending) {
      if (selector.state === "unknown") {
        const positive: Condition = { op: "defined", key: customConditionKey(key) };
        const active = await searchConditionalTarget(
          child,
          options,
          [...branch.guards, positive],
          [...branch.conditions, key],
          depth + 1,
        );
        for (const result of active) {
          if (result.state === "missing" || (options.typeOnly && result.state === "invalid")) {
            nextPending.push({ ...result, conditions: branch.conditions });
          }
          else terminal.push(result);
        }
        nextPending.push({
          state: "missing",
          guards: [...branch.guards, { op: "not", condition: positive }],
          conditions: branch.conditions,
        });
        continue;
      }
      const active = await searchConditionalTarget(
        child,
        options,
        selector.guard === undefined ? branch.guards : [...branch.guards, selector.guard],
        [...branch.conditions, key],
        depth + 1,
      );
      for (const result of active) {
        if (result.state === "missing" || (options.typeOnly && result.state === "invalid")) {
          nextPending.push({ ...result, conditions: branch.conditions });
        }
        else terminal.push(result);
      }
    }
    if (nextPending.length > 128) {
      return [...terminal, { state: "exhausted", guards, conditions }];
    }
    pending = nextPending;
  }
  return [...terminal, ...pending];
}

function selectPackageMapEntry(
  map: Record<string, unknown>,
  request: string,
  keyPrefix: "./" | "#",
): PackageMapEntry | null {
  // Match the pinned TypeScript resolver: a request containing `*` (or ending
  // in `/`) is never eligible for the exact-key fast path. In particular, a
  // malformed multi-star pattern must not become valid merely because the
  // request text is identical to the manifest key.
  if (!request.includes("*") && !request.endsWith("/") && Object.hasOwn(map, request)) {
    return { value: map[request] };
  }
  const matches = Object.keys(map).flatMap((key, order) => {
    if (!key.startsWith(keyPrefix) || key.split("*").length !== 2) return [];
    const star = key.indexOf("*");
    const prefix = key.slice(0, star);
    const suffix = key.slice(star + 1);
    if (
      request.length < prefix.length + suffix.length
      || !request.startsWith(prefix)
      || !request.endsWith(suffix)
    ) return [];
    return [{ key, prefix, suffix, order, capture: request.slice(prefix.length, request.length - suffix.length) }];
  }).sort((left, right) => (
    right.prefix.length - left.prefix.length
    || right.suffix.length - left.suffix.length
    || left.order - right.order
  ));
  const selected = matches[0];
  if (selected === undefined) return null;
  const invalidCapture = selected.capture.includes("\0")
    || selected.capture.includes("\\")
    || /%(?:2f|5c)/iu.test(selected.capture)
    || selected.capture.split("/").some((segment) => {
      const dotsDecoded = segment.replaceAll(/%2e/giu, ".");
      return dotsDecoded === "."
        || dotsDecoded === ".."
        || dotsDecoded.toLowerCase() === "node_modules";
    });
  return invalidCapture
    ? { value: undefined, invalid: true }
    : { value: map[selected.key], capture: selected.capture };
}

function declaredPackageEntry(manifest: Record<string, unknown>, subpath: string): PackageMapEntry | null {
  const exportsValue = manifest.exports;
  if (subpath === "." && (typeof exportsValue === "string" || Array.isArray(exportsValue) || exportsValue === null)) {
    return { value: exportsValue };
  }
  if (exportsValue === null || typeof exportsValue !== "object" || Array.isArray(exportsValue)) return null;
  const exportMap = exportsValue as Record<string, unknown>;
  const keys = Object.keys(exportMap);
  const hasSubpaths = keys.some((key) => key.startsWith("."));
  if (hasSubpaths && keys.some((key) => !key.startsWith("."))) return { value: undefined, invalid: true };
  if (subpath === "." && !hasSubpaths) return { value: exportMap };
  return selectPackageMapEntry(exportMap, subpath, "./");
}

function packageExportsAreEnabled(manifest: Record<string, unknown>, effectiveTypes: boolean): boolean {
  if (!Object.hasOwn(manifest, "exports")) return false;
  const value = manifest.exports;
  // The pinned TypeScript resolver uses JavaScript truthiness for effective
  // type/self-name resolution. Runtime Node resolution uses a nullish check.
  return effectiveTypes ? Boolean(value) : value !== null && value !== undefined;
}

/**
 * Why a search failed, by the state that decides it. The first one present
 * applies: beside a failed branch, `target` means that only a part succeeded.
 */
const SEARCH_FAILURE_REASONS: Record<"exports" | "imports", ReadonlyMap<ConditionalSearchState, string>> = {
  exports: new Map([
    ["exhausted", "package_condition_state_limit_exceeded"],
    ["unsupported", "package_types_version_selector_unsupported"],
    ["target", "package_export_target_partially_unavailable"],
    ["blocked", "package_subpath_blocked"],
    ["invalid", "package_export_target_invalid"],
    ["missing", "package_export_target_not_found"],
  ]),
  imports: new Map([
    ["exhausted", "package_condition_state_limit_exceeded"],
    ["unsupported", "package_types_version_selector_unsupported"],
    ["target", "package_import_target_partially_unavailable"],
    ["blocked", "package_import_blocked"],
    ["invalid", "package_import_target_invalid"],
    ["missing", "package_import_target_not_found"],
  ]),
};

const DECIDED_SEARCH_STATES: ReadonlySet<ConditionalSearchState> = new Set(["target", "missing", "blocked", "invalid"]);

/** Searches the conditions of one manifest entry in every environment that applies. */
async function searchPackageTargets(
  entry: PackageMapEntry,
  targetKind: "exports" | "imports",
  typeOnly: boolean,
  moduleKind: ModuleResolutionKind,
  customConditions: ReadonlySet<string>,
  probe: (value: string) => boolean | Promise<boolean>,
  environments: readonly string[],
): Promise<Pick<PackageEntrySelection, "targets" | "droppedTargets" | "mayApplyDropped" | "searchComplete" | "reason">> {
  const profiles = typeOnly
    ? [{ environment: "neutral", guards: [] as Condition[] }]
    : environments.map((environment) => ({
      environment,
      guards: [{ op: "eq", key: "environment", value: environment } as Condition],
    }));
  const outcomes = (await Promise.all(profiles.map(async ({ environment, guards }) => searchConditionalTarget(
    entry.value,
    {
      environment,
      typeOnly,
      moduleKind,
      customConditions,
      targetKind,
      ...(entry.capture === undefined ? {} : { patternCapture: entry.capture }),
      probe,
      budget: { remaining: MAX_CONDITIONAL_TARGET_NODES },
    },
    guards,
  )))).flat();
  const targets = outcomes
    .filter((outcome): outcome is ConditionalSearchResult & { state: "target"; value: string } => (
      outcome.state === "target" && outcome.value !== undefined
    ))
    .map((outcome) => ({ value: outcome.value, conditions: outcome.conditions, guards: outcome.guards }));
  const searchComplete = outcomes.every((outcome) => DECIDED_SEARCH_STATES.has(outcome.state));
  if (targets.length === outcomes.length && targets.length > 0) return { targets, searchComplete, reason: null };
  const failure = [...SEARCH_FAILURE_REASONS[targetKind]]
    .find(([state]) => outcomes.some((outcome) => outcome.state === state));
  return { targets: [], droppedTargets: targets, mayApplyDropped: mayStillApply(targets, outcomes), searchComplete, reason: failure![1] };
}

async function packageEntrySelection(
  manifest: Record<string, unknown>,
  subpath: string,
  typeOnly: boolean,
  moduleKind: ModuleResolutionKind,
  customConditions: ReadonlySet<string>,
  probe: (value: string) => boolean | Promise<boolean>,
  environments: readonly string[] = WEB_ENVIRONMENTS,
): Promise<PackageEntrySelection> {
  const exportsDefined = packageExportsAreEnabled(manifest, typeOnly);
  if (exportsDefined) {
    const entry = declaredPackageEntry(manifest, subpath);
    if (entry === null) return { targets: [], searchComplete: true, exportsDefined: true, matched: false, reason: "package_subpath_not_exported" };
    if (entry.invalid === true) {
      return { targets: [], searchComplete: true, exportsDefined: true, matched: true, reason: "package_exports_configuration_invalid" };
    }
    const search = await searchPackageTargets(entry, "exports", typeOnly, moduleKind, customConditions, probe, environments);
    return { ...search, exportsDefined: true, matched: true };
  }

  const legacy: Array<{ value: string; condition: string }> = [];
  if (subpath !== ".") legacy.push({ value: subpath.slice(2), condition: "default" });
  else {
    const fields = typeOnly ? ["typings", "types", "main"] : ["module", "main"];
    for (const field of fields) {
      const value = manifest[field];
      if (typeof value === "string") legacy.push({ value, condition: field });
    }
    legacy.push({ value: "index", condition: "default" });
  }
  for (const target of legacy) {
    if (await probe(target.value)) {
      return {
        targets: [{
          value: target.value,
          conditions: [target.condition],
          guards: [],
        }],
        searchComplete: true,
        exportsDefined: false,
        matched: true,
        reason: null,
      };
    }
  }
  return { targets: [], searchComplete: true, exportsDefined: false, matched: true, reason: "package_legacy_target_not_found" };
}

async function packageImportSelection(
  manifest: Record<string, unknown>,
  specifier: string,
  typeOnly: boolean,
  moduleKind: ModuleResolutionKind,
  customConditions: ReadonlySet<string>,
  probe: (value: string) => boolean | Promise<boolean>,
  environments: readonly string[],
): Promise<PackageEntrySelection> {
  if (specifier === "#") {
    return { targets: [], searchComplete: true, exportsDefined: false, matched: false, reason: "package_import_specifier_invalid" };
  }
  const imports = manifest.imports;
  if (imports === null || typeof imports !== "object" || Array.isArray(imports)) {
    return { targets: [], searchComplete: true, exportsDefined: false, matched: false, reason: "package_import_not_defined" };
  }
  const entry = selectPackageMapEntry(imports as Record<string, unknown>, specifier, "#");
  if (entry === null) {
    return { targets: [], searchComplete: true, exportsDefined: false, matched: false, reason: "package_import_not_defined" };
  }
  if (entry.invalid === true) {
    return { targets: [], searchComplete: true, exportsDefined: false, matched: true, reason: "package_import_specifier_invalid" };
  }
  const search = await searchPackageTargets(entry, "imports", typeOnly, moduleKind, customConditions, probe, environments);
  return { ...search, exportsDefined: false, matched: true };
}

function combineConditions(...conditions: Array<Condition | undefined>): Condition {
  return canonicalizeCondition({
    op: "all",
    conditions: conditions.filter((condition): condition is Condition => condition !== undefined),
  });
}

function conditionIsSatisfiable(condition: Condition): boolean {
  const atomKeys = new Set<string>();
  const collect = (current: Condition): void => {
    switch (current.op) {
      case "all":
      case "any":
        current.conditions.forEach(collect);
        return;
      case "not":
        collect(current.condition);
        return;
      case "defined":
      case "eq":
      case "in":
        if (current.key !== "environment" && current.key !== "mode") atomKeys.add(JSON.stringify(current));
    }
  };
  collect(condition);
  const atoms = [...atomKeys];
  // Condition manifests are already bounded. If a deliberately adversarial
  // manifest still creates too many independent atoms, retain the target
  // conservatively instead of claiming an impossible proof.
  if (atoms.length > 12) return true;
  const evaluate = (current: Condition, environment: string, assignment: ReadonlyMap<string, boolean>): boolean => {
    switch (current.op) {
      case "all": return current.conditions.every((child) => evaluate(child, environment, assignment));
      case "any": return current.conditions.some((child) => evaluate(child, environment, assignment));
      case "not": return !evaluate(current.condition, environment, assignment);
      case "defined": return assignment.get(JSON.stringify(current)) ?? false;
      case "eq":
        if (current.key === "environment") return current.value === environment;
        if (current.key === "mode") return current.value === "production";
        return assignment.get(JSON.stringify(current)) ?? false;
      case "in":
        if (current.key === "environment") return current.values.includes(environment);
        if (current.key === "mode") return current.values.includes("production");
        return assignment.get(JSON.stringify(current)) ?? false;
    }
  };
  for (const environment of WEB_ENVIRONMENTS) {
    for (let mask = 0; mask < 2 ** atoms.length; mask += 1) {
      const assignment = new Map(atoms.map((atom, index) => [atom, (mask & (1 << index)) !== 0]));
      if (evaluate(condition, environment, assignment)) return true;
    }
  }
  return false;
}

function resolvedTargetKey(target: ResolvedTarget): string {
  if (target.kind === "file") return `file\0${target.absolutePath}`;
  if (target.kind === "workspace_package") return `workspace\0${target.package.id}`;
  return `external\0${target.locator}`;
}

function conditionForTargets(targets: ConditionalStringTarget[]): Condition | undefined {
  const branches = targets
    .filter((target) => target.guards.length > 0)
    .map((target): Condition => canonicalizeCondition({
      op: "all",
      conditions: [WEB_CONDITION, ...target.guards],
    }));
  if (branches.length === 0) return undefined;
  return canonicalizeCondition({ op: "any", conditions: branches });
}

function typeScriptPathPatternMatches(pattern: string, specifier: string): boolean {
  const star = pattern.indexOf("*");
  if (star < 0) return pattern === specifier;
  const prefix = pattern.slice(0, star);
  const suffix = pattern.slice(star + 1);
  return specifier.length >= prefix.length + suffix.length
    && specifier.startsWith(prefix)
    && specifier.endsWith(suffix);
}

/** Whether two admitted single-wildcard TypeScript path patterns can match one request. */
function typeScriptPathPatternsOverlap(left: string, right: string): boolean {
  const leftStar = left.indexOf("*");
  const rightStar = right.indexOf("*");
  if (leftStar < 0) return typeScriptPathPatternMatches(right, left);
  if (rightStar < 0) return typeScriptPathPatternMatches(left, right);
  const leftPrefix = left.slice(0, leftStar);
  const rightPrefix = right.slice(0, rightStar);
  const leftSuffix = left.slice(leftStar + 1);
  const rightSuffix = right.slice(rightStar + 1);
  return (leftPrefix.startsWith(rightPrefix) || rightPrefix.startsWith(leftPrefix))
    && (leftSuffix.endsWith(rightSuffix) || rightSuffix.endsWith(leftSuffix));
}

function typeScriptPathPatternCanMatchNodeBuiltin(pattern: string): boolean {
  return typeScriptPathPatternsOverlap(pattern, "node:*")
    || NODE_BUILTIN_SPECIFIERS.some((specifier) => typeScriptPathPatternMatches(pattern, specifier));
}

function extensionlessFileCandidates(clean: string, includeDirectoryIndex: boolean, typeScriptLoadableOnly: boolean): string[] {
  // Unknown suffixes (for example .gen) remain part of the module basename.
  // Explicit assets retain their identity in the syntax profile.
  const extensions = typeScriptLoadableOnly
    ? [".ts", ".tsx", ".d.ts", ".js", ".jsx"]
    : [".ts", ".tsx", ".d.ts", ".js", ".jsx", ".json", ".astro"];
  const exact = typeScriptLoadableOnly ? [] : [clean];
  return [
    ...exact.filter((candidate) => path.extname(candidate) !== ""),
    ...extensions.map((extension) => `${clean}${extension}`),
    ...(includeDirectoryIndex ? extensions.map((extension) => path.join(clean, `index${extension}`)) : []),
  ];
}

/** The files that a module path can name, the preferred one first. */
export function fileBaseCandidates(
  base: string,
  includeDirectoryIndex = true,
  stripSpecifierSuffix = true,
  typeScriptLoadableOnly = false,
): string[] {
  const clean = stripSpecifierSuffix ? base.replace(/[?#].*$/u, "") : base;
  const extension = path.extname(clean).toLowerCase();
  const stem = extension === "" ? clean : clean.slice(0, -extension.length);
  let candidates: string[];
  if (extension === ".js") candidates = [`${stem}.ts`, `${stem}.tsx`, `${stem}.d.ts`, clean, `${stem}.jsx`];
  else if (extension === ".jsx") candidates = [`${stem}.tsx`, `${stem}.ts`, `${stem}.d.ts`, clean, `${stem}.js`];
  else if (extension === ".mjs") candidates = [`${stem}.mts`, `${stem}.d.mts`, clean];
  else if (extension === ".cjs") candidates = [`${stem}.cts`, `${stem}.d.cts`, clean];
  else if ([".ts", ".tsx", ".mts", ".cts", ".json", ".astro"].includes(extension)) {
    // TypeScript loads `./data.json`, and neither `./data.JSON` nor `./Card.astro`.
    candidates = !typeScriptLoadableOnly || /^\.[cm]?tsx?$/u.test(extension) || clean.endsWith(".json")
      ? [clean]
      : [];
  }
  else {
    // TS extensionless lookup does not synthesize .mts/.cts: those are only
    // substitutions for explicit .mjs/.cjs specifiers.
    candidates = extensionlessFileCandidates(clean, includeDirectoryIndex, typeScriptLoadableOnly);
  }
  return [...new Set(candidates.map((item) => path.resolve(item)))];
}

interface ExternalPackageManifest {
  root: string;
  manifest: Record<string, unknown>;
  version: string | null;
}

interface PackageFileTargets {
  files: string[];
  targetDeclarations: ConditionalStringTarget[];
  condition?: Condition;
  conditionNames: string[];
  reason: string | null;
}

function isDeclarationPackageSpecifier(specifier: string): boolean {
  return /^(?:@[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/)?[a-zA-Z0-9_-][a-zA-Z0-9_.-]*(?:\/[a-zA-Z0-9_.-]+)*$/u.test(specifier) && nodeBuiltinLocator(specifier) === null;
}

function singlePackageFileSelection(selection: PackageFileTargets): boolean {
  return selection.reason === null && selection.files.length === 1;
}

function declarationTypesSpecifier(specifier: string): string | null {
  const name = packageNameOf(specifier);
  if (name.startsWith("@types/")) return null;
  const typesName = name.startsWith("@") ? name.slice(1).replace("/", "__") : name;
  return `@types/${typesName}${specifier.slice(name.length)}`;
}

function declarationEntryForFile(file: string | null, packageRoot: string, locator: string): { file: string; packageRoot: string; locator: string } | null {
  return file !== null && /\.d\.[cm]?ts$/u.test(file) ? { file, packageRoot, locator } : null;
}

function externalDeclarationLocator(selection: PackageInstallSelection, version: string, manager: string, packageName: string): string | null {
  if (selection.workspacePackages.length > 0) return null;
  const locked = selection.externalInstances.filter((instance) => instance.version === version);
  if (locked.length > 1) return null;
  return locked.length === 1 ? locked[0]!.locator : `${manager}:${packageName}@${version}`;
}

async function hasLexicalPackageBoundary(packageDirectory: string): Promise<boolean> {
  recordProbe(packageDirectory);
  try {
    await lstat(packageDirectory);
    return true;
  } catch (error) {
    noteFailure(error);
    const code = (error as NodeJS.ErrnoException).code;
    return code !== "ENOENT" && code !== "ENOTDIR";
  }
}

async function resolveConfinedPackageDir(root: string, packageDirectory: string): Promise<string | null> {
  const resolved = await resolveWithinRoot(root, packageDirectory);
  if (resolved === null) return null;
  const isDir = await stat(resolved).then((entry) => entry.isDirectory(), (error: unknown) => { noteFailure(error); return false; });
  return isDir ? resolved : null;
}

async function loadExternalPackageManifestAt(
  root: string,
  resolvedPackageDirectory: string,
): Promise<ExternalPackageManifest | null> {
  const resolvedManifest = await resolveWithinRoot(root, path.join(resolvedPackageDirectory, "package.json"));
  const manifest = resolvedManifest === null ? {} : await readJson(root, resolvedManifest);
  if (manifest === null) return null;
  // A physical directory without a manifest version cannot be correlated to an
  // arbitrary lock entry. Keep the version unknown so every selected lock
  // instance remains a candidate.
  const version = typeof manifest.version === "string" ? manifest.version : null;
  return { root: resolvedPackageDirectory, manifest, version };
}

async function probePackageAtNodeModules(
  root: string,
  hasNodeModules: boolean,
  directory: string,
  packageName: string,
): Promise<{ lexicalBoundary: boolean; record: ExternalPackageManifest | null }> {
  if (!hasNodeModules) return { lexicalBoundary: false, record: null };
  const packageDirectory = path.join(directory, "node_modules", packageName);
  if (!await hasLexicalPackageBoundary(packageDirectory)) return { lexicalBoundary: false, record: null };
  const resolvedDir = await resolveConfinedPackageDir(root, packageDirectory);
  if (resolvedDir === null) return { lexicalBoundary: true, record: null };
  return { lexicalBoundary: true, record: await loadExternalPackageManifestAt(root, resolvedDir) };
}

function missingExternalTargetReason(exportsDefined: boolean): string {
  return exportsDefined ? "package_export_target_not_found" : "package_legacy_target_not_found";
}

function unavailableExternalTargetReason(
  resolvedCount: number,
  exportsDefined: boolean,
): string {
  return resolvedCount > 0 ? "package_export_target_partially_unavailable" : missingExternalTargetReason(exportsDefined);
}

function externalPackageReason(
  selectionReason: string | null,
  exportsDefined: boolean,
  fileCount: number,
  resolvedCount: number,
  targetCount: number,
): string | null {
  if (selectionReason !== null) return selectionReason;
  if (fileCount === 0) return missingExternalTargetReason(exportsDefined);
  return resolvedCount < targetCount ? "package_export_target_partially_unavailable" : null;
}

/** A condition such as `@w/source` holds only when the runtime or the tsconfig names it. */
function dependsOnUnknownCondition(branches: ReadonlyArray<{ guards: readonly Condition[] }>): boolean {
  return branches.some(({ guards }) => guards.some(({ op }) => op === "defined" || op === "not"));
}

/** Whether a branch names an unusable target, or is undecided, whatever the unknown conditions are. */
function failsInAnyCondition(branch: ConditionalSearchResult): boolean {
  if (branch.state === "blocked" || branch.state === "invalid") return !dependsOnUnknownCondition([branch]);
  return branch.state !== "target" && branch.state !== "missing";
}

function mayStillApply(targets: readonly ConditionalStringTarget[], outcomes: readonly ConditionalSearchResult[]): boolean {
  return dependsOnUnknownCondition(targets) && !outcomes.some(failsInAnyCondition);
}

/**
 * The targets to look for. Where a condition is unknown, a branch without a
 * target or a file, such as `dist` before a build, leaves the others possible.
 */
function declarationsOf({ targets, droppedTargets = [], mayApplyDropped }: PackageEntrySelection): readonly ConditionalStringTarget[] {
  return mayApplyDropped ? droppedTargets : targets;
}

interface LocatedSelection {
  targets: Array<ResolvedTarget & { kind: "file" }>;
  condition?: Condition;
  targetConditions: Condition[];
  conditionNames: string[];
  reason: string | null;
}

interface LocatedPackage extends LocatedSelection {
  candidates: readonly string[];
  searchComplete: boolean;
}

/** The files that a selection names. Every target needs one, unless an unknown condition decides between them. */
function locateSelection(selection: PackageEntrySelection, filesOf: (target: string) => string[]): LocatedSelection {
  const declarations = declarationsOf(selection);
  const byFile = Map.groupBy(
    declarations.flatMap((declaration) => filesOf(declaration.value).map((file) => ({ file, declaration }))),
    ({ file }) => file,
  );
  const files = [...byFile.keys()].sort(compareUtf8);
  const located = files.map((file) => byFile.get(file)!.map(({ declaration }) => declaration));
  const reason = externalPackageReason(selection.reason, selection.exportsDefined, files.length, located.flat().length, declarations.length);
  if (reason !== null && !dependsOnUnknownCondition(declarations)) return { targets: [], targetConditions: [], conditionNames: [], reason };
  const condition = conditionForTargets(located.flat());
  return {
    targets: files.map((absolutePath) => ({ kind: "file", absolutePath })),
    targetConditions: located.map((ofFile) => conditionForTargets(ofFile) ?? WEB_CONDITION),
    ...(condition ? { condition } : {}),
    conditionNames: [...new Set(located.flat().flatMap((target) => target.conditions))].sort(compareUtf8),
    reason,
  };
}

function isEmptyFailedSelection(selection: Awaited<ReturnType<typeof packageEntrySelection>>): boolean {
  return selection.reason !== null && selection.targets.length === 0;
}

async function resolveSelectedExternalTargets(
  selection: Awaited<ReturnType<typeof packageEntrySelection>>,
  resolveRootTarget: (target: string) => Promise<string | null>,
): Promise<PackageFileTargets> {
  if (isEmptyFailedSelection(selection)) {
    return { files: [], targetDeclarations: [], conditionNames: [], reason: selection.reason };
  }
  const files = new Set<string>();
  const resolvedDeclarations: ConditionalStringTarget[] = [];
  for (const target of selection.targets) {
    const resolved = await resolveRootTarget(target.value);
    if (resolved === null) continue;
    files.add(resolved);
    resolvedDeclarations.push(target);
  }
  return finalizeExternalPackageTargets(selection, files, resolvedDeclarations);
}

function finalizeExternalPackageTargets(
  selection: Awaited<ReturnType<typeof packageEntrySelection>>,
  files: ReadonlySet<string>,
  resolvedDeclarations: ConditionalStringTarget[],
): PackageFileTargets {
  if (resolvedDeclarations.length < selection.targets.length) {
    return {
      files: [],
      targetDeclarations: [],
      conditionNames: [],
      reason: unavailableExternalTargetReason(resolvedDeclarations.length, selection.exportsDefined),
    };
  }
  const condition = conditionForTargets(resolvedDeclarations);
  return {
    files: [...files].sort(compareUtf8),
    targetDeclarations: resolvedDeclarations,
    ...(condition ? { condition } : {}),
    conditionNames: [...new Set(resolvedDeclarations.flatMap((target) => target.conditions))].sort(compareUtf8),
    reason: externalPackageReason(
      selection.reason,
      selection.exportsDefined,
      files.size,
      resolvedDeclarations.length,
      selection.targets.length,
    ),
  };
}

function environmentsOf({ environment }: ResolutionRequest): readonly string[] {
  return environment === undefined ? WEB_ENVIRONMENTS : [environment];
}

function buildResolveCacheKey(
  dependency: ResolutionRequest,
  sourceDir: string,
  owner: PackageRecord,
  projectKey: string,
): string {
  const moduleKind = dependency.resolutionMode ?? moduleResolutionKind(dependency.kind);
  const useTypesCondition = usesTypes(dependency);
  return `${owner.id}\0${dependency.specifier}\0${useTypesCondition ? "1" : "0"}\0${moduleKind}\0${environmentsOf(dependency).join(",")}\0${sourceDir}\0${projectKey}`;
}

function targetConditionsOf(
  { targets, targetConditions, condition = WEB_CONDITION }: Pick<Resolution, "targets" | "targetConditions" | "condition">,
): Condition[] {
  return targetConditions ?? targets.map(() => condition);
}

function conditionInEnvironment(condition: Condition, environment: ExecutionEnvironment): Condition {
  return combineConditions(frameworkEnvironmentCondition(environment), condition === WEB_CONDITION ? undefined : condition);
}

/** Records that only the environment of the dependency, if it has one, uses the targets. */
export function limitToEnvironment(resolution: Resolution, { environment }: Pick<RawDependency, "environment">): Resolution {
  return environment === undefined ? resolution : {
    ...resolution,
    condition: conditionInEnvironment(resolution.condition ?? WEB_CONDITION, environment),
    targetConditions: targetConditionsOf(resolution).map((condition) => conditionInEnvironment(condition, environment)),
  };
}

/** The `tsconfig.json` of each directory, or the `jsconfig.json` where there is none. */
function configsByDirectory(files: readonly string[]): Map<string, string> {
  return new Map(["jsconfig.json", "tsconfig.json"].flatMap((name) => (
    files.filter((file) => path.basename(file) === name).map((file) => [path.dirname(file), file] as const)
  )));
}

type DirectoryLookup = (directory: string) => string | undefined;

/** Finds the nearest directory at or above another, within the repository, that has an entry. Remembers each answer. */
function nearestDirectoryIn(root: string, entries: ReadonlyMap<string, unknown>): DirectoryLookup {
  const known = new Map<string, string | undefined>();
  const search = (directory: string): string | undefined => {
    if (entries.has(directory)) return directory;
    return directory === root || !isWithinRoot(root, directory) ? undefined : nearest(path.dirname(directory));
  };
  const nearest: DirectoryLookup = (directory) => {
    if (!known.has(directory)) known.set(directory, search(directory));
    return known.get(directory);
  };
  return nearest;
}

/** Reads `paths`, relative to the config which declares it as in the bundled TS 7 resolver; `baseUrl` is deliberately not applied. */
function aliasRulesIn(chain: readonly ProjectConfig[], declaration: ProjectConfig): ParsedAliasRules {
  const { paths } = compilerOptionsOf(declaration);
  if (paths === null || typeof paths !== "object" || Array.isArray(paths)) {
    return { rules: [], reasons: ["compilerOptions.paths is not a static object"] };
  }
  const rules: AliasRule[] = [];
  const reasons: string[] = [];
  for (const [pattern, replacements] of Object.entries(paths)) {
    if (!Array.isArray(replacements) || !replacements.every((item) => typeof item === "string")) {
      reasons.push(`invalid path alias replacements for ${pattern}`);
      continue;
    }
    if (replacements.some((replacement) => replacement.split("*").length > 2)) {
      reasons.push(`path alias replacement contains multiple wildcards: ${pattern}`);
      continue;
    }
    const admitted = replacements
      .filter((replacement) => declaredPath(chain, declaration, replacement) !== null)
      .map((replacement) => declaredTemplate(chain, declaration, replacement));
    if (admitted.length !== replacements.length) {
      reasons.push(`path alias replacement escapes the repository: ${pattern}`);
    }
    if (admitted.length > 0) {
      const normalizedPattern = pattern.replaceAll("\\", "/");
      if (normalizedPattern.split("*").length > 2) {
        reasons.push(`path alias pattern contains multiple wildcards: ${pattern}`);
        continue;
      }
      rules.push({ pattern: normalizedPattern, replacements: admitted });
    }
  }
  return { rules, reasons };
}

/** Repository-relative replacements by pattern, in declaration order. */
function pathMappingsOf(rules: readonly AliasRule[]): Map<string, string[]> {
  const mappings = new Map<string, string[]>();
  for (const { pattern, replacements } of rules) {
    mappings.set(pattern, [...new Set([...mappings.get(pattern) ?? [], ...replacements.map((replacement) => path.posix.normalize(replacement))])]);
  }
  return mappings;
}

function compilerOptionsOf({ config }: ProjectConfig): Record<string, unknown> {
  const options = config.compilerOptions;
  return options !== null && typeof options === "object" && !Array.isArray(options) ? options as Record<string, unknown> : {};
}

/** The config whose value of an option applies. A child replaces the value of its parents, and an unread config may do so too. */
function optionDeclaration(chain: readonly LoadedConfig[], option: string): { declaration: LoadedConfig | undefined; isKnown: boolean } {
  const index = chain.findLastIndex((config) => Object.hasOwn(compilerOptionsOf(config), option));
  return { declaration: chain[index], isKnown: chain.slice(index + 1).every(({ isUnread }) => !isUnread) };
}

/** Names the config when the reason is reported against the one that extends it. */
function reasonOf({ configPath, reportPath }: Pick<LoadedConfig, "configPath" | "reportPath">, reason: string): string {
  return reportPath === configPath ? reason : `${configPath}: ${reason}`;
}

function stringsOfOption(chain: readonly LoadedConfig[], option: string): ReturnType<typeof optionDeclaration> & { values: string[] } {
  const declared = optionDeclaration(chain, option);
  const value = declared.declaration === undefined ? undefined : compilerOptionsOf(declared.declaration)[option];
  return { ...declared, values: Array.isArray(value) ? value.filter((item) => typeof item === "string") : [] };
}

function customConditionSetsIn(chain: readonly LoadedConfig[]): ReadonlySet<string>[] {
  const { declaration, isKnown, values } = stringsOfOption(chain, "customConditions");
  if (declaration === undefined) return [NO_CUSTOM_CONDITIONS];
  return [new Set(values), ...(isKnown ? [] : [NO_CUSTOM_CONDITIONS])];
}

/** A parent that was not read may replace either option, so an inherited value that is not certain is left out. */
function fileLookupIn(chain: readonly LoadedConfig[]): FileLookupOptions {
  const knownStrings = (option: string): ReturnType<typeof stringsOfOption> => {
    const declared = stringsOfOption(chain, option);
    return declared.isKnown ? declared : { ...declared, values: [] };
  };
  const { declaration, values } = knownStrings("rootDirs");
  const rootDirs = values.map((value) => declaredPath(chain, declaration!, value)).filter((directory) => directory !== null);
  // A bundler also reads the file without a suffix, which TypeScript does only for an empty one.
  const moduleSuffixes = [...new Set([...knownStrings("moduleSuffixes").values, ""])];
  return rootDirs.length === 0 && moduleSuffixes.length === 1 ? DEFAULT_FILE_LOOKUP : { rootDirs, moduleSuffixes };
}

/** The result of the first search that finds something. The later ones do not run. */
function firstNonEmpty(searches: ReadonlyArray<() => string[]>): string[] {
  for (const search of searches) {
    const found = search();
    if (found.length > 0) return found;
  }
  return [];
}

/** `button.ios.ts` for `button.ts` and `.ios`. */
function withModuleSuffix(file: string, moduleSuffix: string): string {
  return moduleSuffix === "" ? file : file.replace(/(?:\.d)?\.[^./\\]+$/u, (extension) => `${moduleSuffix}${extension}`);
}

/** Identifies a set of conditions, whatever their order. */
function conditionsKey(conditions: ReadonlySet<string>): string {
  return JSON.stringify([...conditions].sort(compareUtf8));
}

/** `paths` started from `baseUrl` too, and came before `baseUrl` itself. */
function baseUrlLookupsIn(chain: readonly LoadedConfig[], declaration: LoadedConfig, baseUrl: string): Array<readonly AliasRule[]> {
  const directory = declaredPath(chain, declaration, baseUrl);
  if (directory === null) return [];
  const paths = optionDeclaration(chain, "paths").declaration;
  return [
    ...(paths === undefined ? [] : [aliasRulesIn(chain, { ...paths, directory }).rules]),
    [{ pattern: "*", replacements: [`${directory}/*`] }],
  ];
}

const UNKNOWN_CONFIG_REASON = "path_alias_config_unresolved";
const DIFFERING_PROJECTS_REASON = "path_alias_differs_between_projects";
/** The platform that a bundler builds for, or the project that the import belongs to, decides between the files. */
const SEVERAL_FILES_REASON = "tsconfig_file_lookup_not_unique";

function findsFileOnEveryPlatform(lookup: AliasLookup | null): boolean {
  return lookup !== null && lookup.files.length > 0 && !lookup.hasOnlySuffixedFiles;
}

function aliasUncertainty(projects: readonly TypeScriptProject[], lookups: readonly AliasLookup[], isAgreed: boolean): string | null {
  if (projects.some(({ knowsRules }) => !knowsRules)) return UNKNOWN_CONFIG_REASON;
  if (lookups.some(({ files }) => files.length > 1)) return SEVERAL_FILES_REASON;
  return isAgreed ? null : DIFFERING_PROJECTS_REASON;
}

function projectsContaining({ root, references }: ProjectGroup, relativePath: string): readonly TypeScriptProject[] {
  if (references.length === 0) return [root];
  const containing = [root, ...references].filter((project) => project.containsFile(relativePath));
  return containing.length === 0 ? [root] : containing;
}

export class ModuleResolver {
  readonly #root: string;
  readonly #workspace: Workspace;
  readonly #fileSet: Set<string>;
  /** Finds the nearest directory with an Astro config. */
  readonly #nearestAstroProject: DirectoryLookup;
  /** The files of each glob, or the reason why they are unknown. */
  readonly #globbedFiles = new Map<string, string[] | string>();
  /** Keyed by the directory of the root config. */
  readonly #projectGroups = new Map<string, ProjectGroup>();
  readonly #projectsByFile = new Map<string, readonly TypeScriptProject[]>();
  /** The projects that apply to at least one source, in the order of the sources. */
  readonly #sourceProjects = new Set<TypeScriptProject>();
  readonly #nearestProjectGroup: DirectoryLookup;
  /** One array for equal rules, so that many projects count as one source of aliases. Keyed by their content. */
  readonly #aliasRules = new Map<string, readonly AliasRule[]>();
  readonly #staticConfigFiles = new Set<string>();
  readonly #projectPathMappings = new Map<string, string[]>();
  readonly #projectPathMappingOwners = new Map<string, string>();
  readonly #ambiguousProjectPathMappings = new Set<string>();
  readonly #externalPackages = new Map<string, Promise<ExternalPackageManifest[]>>();
  readonly #externalPackageBoundaries = new Set<string>();
  readonly #externalPackageFilesCache = new Map<string, Promise<PackageFileTargets>>();
  readonly #nodeModulesDirExists = new Map<string, Promise<boolean>>();
  readonly #nodeModulesPackageProbe = new Map<string, Promise<{ lexicalBoundary: boolean; record: ExternalPackageManifest | null }>>();
  readonly #confinedFileCache = new Map<string, Promise<string | null>>();
  readonly #parsedJsoncConfigs = new Map<string, Promise<Record<string, unknown> | null>>();
  readonly #resolveCache = new Map<string, Promise<Resolution>>();
  readonly #declarationIssues = new Map<string, ResolverIssue>();
  readonly #directoryPackageEntries = new Map<string, string[]>();
  readonly #configIssues = new Map<string, ResolverIssue>();
  /** Keyed by the config that sets `baseUrl`, which is not applied. */
  readonly #baseUrlIssues = new Map<string, ResolverIssue>();
  readonly #unresolvedConfigReaders = new Set<PackageRecord>();

  private constructor(workspace: Workspace, allFiles: string[]) {
    this.#root = workspace.root;
    this.#nearestProjectGroup = nearestDirectoryIn(workspace.root, this.#projectGroups);
    this.#workspace = workspace;
    this.#fileSet = new Set(allFiles.map((file) => path.resolve(file)));
    this.#nearestAstroProject = nearestDirectoryIn(workspace.root, new Map([...this.#fileSet]
      .filter((file) => path.basename(file).startsWith("astro.config."))
      .map((file) => [path.dirname(file), file])));
  }

  static async create(workspace: Workspace, allFiles: string[]): Promise<ModuleResolver> {
    const resolver = new ModuleResolver(workspace, allFiles);
    await resolver.#loadDirectoryPackageEntries();
    await resolver.#loadProjectGroups();
    for (const record of workspace.packages) await resolver.#loadWorkspaceCompilerMappings(record);
    return resolver;
  }

  async #loadDirectoryPackageEntries(): Promise<void> {
    const knownManifests = new Map<string, Record<string, unknown>>();
    for (const record of this.#workspace.packages) {
      if (record.manager !== "synthetic") {
        knownManifests.set(path.resolve(record.absolutePath, "package.json"), record.manifest);
      }
    }
    const manifests = [...this.#fileSet]
      .filter((file) => path.basename(file) === "package.json")
      .sort(compareUtf8);
    const missing = manifests.filter((file) => !knownManifests.has(file));
    const batchSize = 32;
    for (let offset = 0; offset < missing.length; offset += batchSize) {
      const batch = missing.slice(offset, offset + batchSize);
      const loaded = await Promise.all(batch.map((file) => readJson(this.#root, file)));
      for (let index = 0; index < batch.length; index += 1) {
        const parsed = loaded[index];
        if (parsed !== null && parsed !== undefined) knownManifests.set(batch[index]!, parsed);
      }
    }
    for (const manifestPath of manifests) {
      const manifest = knownManifests.get(manifestPath);
      if (manifest === undefined) continue;
      const directory = path.dirname(manifestPath);
      const entries: string[] = [];
      for (const field of ["typings", "types", "main"] as const) {
        const value = manifest[field];
        if (typeof value !== "string") continue;
        const portable = portableRelativePath(value);
        if (portable === null) continue;
        const target = path.resolve(directory, portable);
        if (isWithinRoot(this.#root, target)) entries.push(target);
      }
      if (entries.length > 0) this.#directoryPackageEntries.set(directory, entries);
    }
  }

  #addProjectPathMapping(ownerId: string, pattern: string, normalized: string): void {
    if (this.#ambiguousProjectPathMappings.has(pattern)) return;
    const existingOwner = this.#projectPathMappingOwners.get(pattern);
    if (existingOwner !== undefined && existingOwner !== ownerId) {
      // A single neutral TypeScript Program cannot represent package-scoped
      // aliases with the same key. Omit the ambiguous global hint; the
      // owner-aware resolver and TypeChecker module-export proof correlate it.
      this.#projectPathMappings.delete(pattern);
      this.#ambiguousProjectPathMappings.add(pattern);
      return;
    }
    this.#projectPathMappingOwners.set(pattern, ownerId);
    const mappings = this.#projectPathMappings.get(pattern) ?? [];
    if (!mappings.includes(normalized)) mappings.push(normalized);
    this.#projectPathMappings.set(pattern, mappings);
  }

  async #loadWorkspaceCompilerMappings(record: PackageRecord): Promise<void> {
    const add = (pattern: string, targetValue: string): void => {
      if (!targetValue.startsWith("./")) return;
      const packageBase = record.relativePath === "." ? "" : record.relativePath;
      const normalized = resolvePortableRepositoryPath(packageBase, targetValue);
      if (normalized === null) return;
      this.#addProjectPathMapping(record.id, pattern, normalized);
    };
    const exportsValue = record.manifest.exports;
    const subpaths = exportsValue !== null && typeof exportsValue === "object" && !Array.isArray(exportsValue)
      && Object.keys(exportsValue as Record<string, unknown>).some((key) => key.startsWith("."))
      ? Object.keys(exportsValue as Record<string, unknown>).filter((key) => (
        (key === "." || key.startsWith("./")) && key.split("*").length <= 2
      ))
      : ["."];
    for (const subpath of subpaths) {
      const probe = (target: string): boolean => (
        target.includes("*") || this.#resolveFileBase(path.resolve(record.absolutePath, target)).length > 0
      );
      const [importSelection, requireSelection] = await Promise.all([
        packageEntrySelection(record.manifest, subpath, true, "import", NO_CUSTOM_CONDITIONS, probe),
        packageEntrySelection(record.manifest, subpath, true, "require", NO_CUSTOM_CONDITIONS, probe),
      ]);
      const importTargets = importSelection.targets.map((target) => target.value);
      const requireTargets = requireSelection.targets.map((target) => target.value);
      // The neutral Program has one paths table for both resolver phases.
      // Publishing either phase alone can make import-equals prove the import
      // declaration while owner-aware refinement correctly selects require.
      if (
        importTargets.length !== requireTargets.length
        || importTargets.some((target, index) => target !== requireTargets[index])
      ) continue;
      const pattern = subpath === "." ? record.name : `${record.name}${subpath.slice(1)}`;
      for (const target of importTargets) {
        const normalized = target.startsWith("./") ? target : `./${target}`;
        add(pattern, normalized);
      }
    }
  }

  typeScriptStaticConfig(requests: readonly TypeScriptPathRequest[] = []): TypeScriptStaticConfig {
    const paths = new Map<string, string[]>();
    const sourceProjects = [...this.#sourceProjects];
    const sourceMappings = [...new Set(sourceProjects.map(({ rules }) => rules))].map(pathMappingsOf);
    const projectPatternSequences = sourceMappings.map((mappings) => [...mappings.keys()]);
    const firstPatternSequence = projectPatternSequences[0] ?? [];
    const sharedPatternOrder = projectPatternSequences.every((patterns) => (
      patterns.length === firstPatternSequence.length
      && patterns.every((pattern, index) => pattern === firstPatternSequence[index])
    ));
    const projectPatterns = new Set(projectPatternSequences.flat());
    const projectPatternList = [...projectPatterns];
    if (sharedPatternOrder && sourceProjects.every(({ knowsRules }) => knowsRules)) {
      for (const [pattern, replacements] of sourceMappings[0] ?? []) {
        if (typeScriptPathPatternCanMatchNodeBuiltin(pattern)) continue;
        if (sourceMappings.every((mappings) => {
          const candidate = mappings.get(pattern);
          return candidate !== undefined
            && candidate.length === replacements.length
            && candidate.every((value, index) => value === replacements[index]);
        })) paths.set(pattern, [...replacements]);
      }
    }
    for (const [pattern, replacements] of this.#projectPathMappings) {
      // Resolution applies tsconfig aliases before workspace packages,
      // while a combined TypeScript `paths` table chooses among every pattern.
      // Any intersecting workspace hint could therefore shadow or be shadowed
      // by a project alias and make the neutral Program prove another target.
      if (
        typeScriptPathPatternCanMatchNodeBuiltin(pattern)
        || projectPatternList.some((projectPattern) => typeScriptPathPatternsOverlap(pattern, projectPattern))
      ) continue;
      if (!paths.has(pattern)) paths.set(pattern, [...replacements]);
    }
    const projects = [...this.#projectGroups.values()].flatMap(({ root, references }) => [root, ...references]);
    const aliasPatterns = new Set([...new Set(projects.map(({ rules }) => rules))].flat().map(({ pattern }) => pattern));
    if (aliasPatterns.size > 0 && requests.length > 0) {
      const requestsBySpecifier = new Map<string, Set<string>>();
      const inventoryFiles = new Map<string, { readonly file: string; readonly known: boolean }>();
      const inventoryFile = (requested: string): { readonly file: string; readonly known: boolean } => {
        const file = path.resolve(requested);
        return { file, known: this.#fileSet.has(file) && isWithinRoot(this.#root, file) };
      };
      for (const request of requests) {
        const { file: sourceFile, known } = memoize(inventoryFiles, request.sourceFile, () => inventoryFile(request.sourceFile));
        if (
          !known
          || request.specifier === ""
          || request.specifier.includes("*")
          || request.specifier.startsWith(".")
          || request.specifier.startsWith("/")
          || request.specifier.startsWith("node:")
          || nodeBuiltinLocator(request.specifier) !== null
        ) continue;
        const sources = requestsBySpecifier.get(request.specifier) ?? new Set<string>();
        sources.add(sourceFile);
        requestsBySpecifier.set(request.specifier, sources);
      }
      for (const [specifier, sourceFiles] of [...requestsBySpecifier].sort(([left], [right]) => compareUtf8(left, right))) {
        let sharedTarget: string | null = null;
        let safe = true;
        for (const sourceFile of sourceFiles) {
          const aliases = this.#resolveAlias(specifier, sourceFile, false);
          if (aliases?.uncertainty !== null) {
            safe = false;
            break;
          }
          const target = repositoryPath(this.#root, aliases.files[0]!);
          if (sharedTarget !== null && target !== sharedTarget) {
            safe = false;
            break;
          }
          sharedTarget = target;
        }
        // Exact, observed request hints cannot affect a different specifier.
        // Admit one only when every source occurrence's alias proof
        // selects the same repository file; otherwise retain fail-closed paths.
        if (safe && sharedTarget !== null) paths.set(specifier, [sharedTarget]);
      }
    }
    return {
      configFiles: this.#staticConfigFiles.size,
      pathMappings: aliasPatterns.size,
      paths: Object.fromEntries(paths),
      rootDirs: this.#sharedRootDirs(),
    };
  }

  /**
   * The compiler reads all files as one project, so only directories that every
   * project has apply. It gets no `moduleSuffixes`, of which it would take the
   * first that has a file.
   */
  #sharedRootDirs(): readonly string[] {
    const [first, ...others] = new Set([...this.#sourceProjects].map(({ fileLookup }) => JSON.stringify(fileLookup.rootDirs)));
    return first === undefined || others.length > 0 ? [] : JSON.parse(first) as string[];
  }

  /**
   * The static config with an entry for each requested workspace module that
   * custom conditions lead elsewhere. The importers share one table, so where
   * they disagree the entry without custom conditions stays. `requests` also
   * has strings that only look like a specifier, and `imports` has none.
   */
  async compilerConfigFor(requests: readonly TypeScriptPathRequest[], imports: readonly TypeScriptPathRequest[]): Promise<TypeScriptStaticConfig> {
    const config = this.typeScriptStaticConfig(requests);
    if (![...this.#sourceProjects].some(({ customConditionSets }) => customConditionSets.some((set) => set.size > 0))) return config;
    const entries = await Promise.all([...Map.groupBy(imports, ({ specifier }) => specifier)].map(async ([specifier, importers]) => {
      const file = await this.#customConditionTarget(specifier, [...new Set(importers.map(({ sourceFile }) => sourceFile))]);
      return file === null ? [] : [[specifier, [repositoryPath(this.#root, file)]] as const];
    }));
    return { ...config, paths: { ...config.paths, ...Object.fromEntries(entries.flat()) } };
  }

  /** The file that every importer gets through `import` and `require`, when one of them has custom conditions. */
  async #customConditionTarget(specifier: string, importers: readonly string[]): Promise<string | null> {
    if (specifier.includes("*") || !this.#workspace.packageByName.has(packageNameOf(specifier))) return null;
    if (!importers.some((importer) => this.#hasCustomConditions(importer))) return null;
    const resolutions = await Promise.all(importers.flatMap((importer) => (["import", "require"] as const).map((resolutionMode) => this.resolve(
      { kind: "type_import", specifier, literal: true, typeOnly: true, resolutionMode },
      importer,
      owningPackage(this.#workspace, importer),
    ))));
    return sharedExactFile(resolutions);
  }

  #configReaders(sources: readonly string[], configs: ReadonlyMap<string, string>): Map<string, Set<PackageRecord>> {
    const nearestConfig = nearestDirectoryIn(this.#root, configs);
    const directories = [...configs.keys()].sort(compareUtf8);
    const readers = new Map(directories.map((directory) => [directory, new Set<PackageRecord>()]));
    for (const record of this.#workspace.packages) readers.get(path.resolve(record.absolutePath))?.add(record);
    for (const file of sources) {
      const directory = nearestConfig(path.dirname(file));
      if (directory !== undefined) readers.get(directory)!.add(owningPackage(this.#workspace, file));
    }
    return new Map([...readers].filter(([, records]) => records.size > 0));
  }

  async #loadProjectGroups(): Promise<void> {
    const sources = [...this.#fileSet].filter((file) => WEB_SOURCE_EXTENSIONS.has(path.extname(file).toLowerCase())).sort(compareUtf8);
    const configs = configsByDirectory([...this.#fileSet]);
    for (const [directory, records] of this.#configReaders(sources, configs)) {
      const group = await this.#loadProjectGroup(configs.get(directory)!);
      this.#projectGroups.set(directory, group);
      if (group.isIncomplete) for (const record of records) this.#unresolvedConfigReaders.add(record);
    }
    for (const file of sources) {
      const projects = this.#projectsOf(file);
      for (const project of projects) this.#sourceProjects.add(project);
      if (projects.some(({ hasIssue }) => hasIssue)) this.#unresolvedConfigReaders.add(owningPackage(this.#workspace, file));
    }
  }

  async #loadProjectGroup(configPath: string): Promise<ProjectGroup> {
    const root = await this.#loadProject(configPath);
    const loaded = await Promise.all((root.config === undefined ? [] : referencedConfigs(root.config)).map((reference) => this.#loadReference(root.project, reference)));
    const references = loaded.filter((project) => project !== null);
    return { root: root.project, references, isIncomplete: root.project.hasIssue || references.length < loaded.length };
  }

  async #loadReference(root: TypeScriptProject, { name, relativePath }: ConfigReference): Promise<TypeScriptProject | null> {
    // Outside the repository, this is the root directory, which is not a file.
    const configPath = path.join(this.#root, relativePath ?? "");
    if (!this.#fileSet.has(configPath)) {
      this.#reportConfigIssue(root.configPath, `referenced config is missing, a symlink, or outside the repository: ${name}`);
      return null;
    }
    const { project, config } = await this.#loadProject(configPath, root.configPath);
    return config === undefined ? null : project;
  }

  #reportConfigIssue(reportPath: string, reason: string): void {
    this.#configIssues.set(`${reportPath}\0${reason}`, { path: reportPath, reason });
  }

  async #loadProject(configPath: string, referencedBy?: string): Promise<LoadedProject> {
    let hasIssue = false;
    const report: ConfigIssueReporter = (reportPath, reason) => {
      hasIssue = true;
      this.#reportConfigIssue(reportPath, reason);
    };
    const chain = await this.#loadConfigChain(report, configPath, new Set(), referencedBy);
    const isReadable = chain.length > 0;
    const rules = this.#aliasRulesOf(report, chain);
    return {
      project: {
        configPath: repositoryPath(this.#root, configPath),
        rules,
        knowsRules: isReadable && optionDeclaration(chain, "paths").isKnown,
        customConditionSets: customConditionSetsIn(chain),
        baseUrlLookups: this.#baseUrlLookupsOf(chain),
        fileLookup: fileLookupIn(chain),
        containsFile: isReadable ? projectFileMatcher(chain) : () => false,
        hasIssue,
      },
      config: chain.at(-1),
    };
  }

  /**
   * The projects whose path aliases apply to a file: of the nearest config and
   * the projects that it references, the ones that contain the file. When none
   * does, the nearest config applies, because editors and bundlers use it for
   * files such as tests that it excludes.
   */
  #projectsOf(sourceFile: string): readonly TypeScriptProject[] {
    const cached = this.#projectsByFile.get(sourceFile);
    if (cached !== undefined) return cached;
    const directory = this.#nearestProjectGroup(path.dirname(sourceFile));
    const projects = directory === undefined ? [WITHOUT_PROJECT] : projectsContaining(this.#projectGroups.get(directory)!, repositoryPath(this.#root, sourceFile));
    this.#projectsByFile.set(sourceFile, projects);
    return projects;
  }

  #hasCustomConditions(sourceFile: string): boolean {
    return this.#projectsOf(path.resolve(sourceFile)).some(({ customConditionSets }) => customConditionSets.some((set) => set.size > 0));
  }

  /**
   * Every distinct set of conditions that may apply to the types of a specifier.
   * A project whose path alias certainly finds a file on every platform reads no conditions.
   */
  #customConditionSetsFor(specifier: string, sourceFile: string): ReadonlySet<string>[] {
    const sets = this.#projectsOf(path.resolve(sourceFile))
      .filter(({ rules, knowsRules, fileLookup }) => !knowsRules || !findsFileOnEveryPlatform(this.#resolveAliasRules(specifier, rules, fileLookup, false)))
      .flatMap(({ customConditionSets }) => customConditionSets);
    return sets.length === 0 ? [NO_CUSTOM_CONDITIONS] : [...new Map(sets.map((set) => [conditionsKey(set), set])).values()];
  }

  /** Files of one directory with the same key get the same aliases. */
  projectKeyOf(sourceFile: string): string {
    return this.#projectsOf(path.resolve(sourceFile)).map(({ configPath }) => configPath).join("\0");
  }

  #aliasRulesOf(report: ConfigIssueReporter, chain: readonly LoadedConfig[]): readonly AliasRule[] {
    // `compilerOptions.paths` is one option: a child declaration replaces
    // the complete parent object.
    const { declaration } = optionDeclaration(chain, "paths");
    if (declaration === undefined) return NO_ALIAS_RULES;
    const { rules, reasons } = aliasRulesIn(chain, declaration);
    for (const reason of reasons) report(declaration.reportPath, reason);
    const key = JSON.stringify(rules);
    const shared = this.#aliasRules.get(key) ?? rules;
    this.#aliasRules.set(key, shared);
    return shared;
  }

  #baseUrlLookupsOf(chain: readonly LoadedConfig[]): Array<readonly AliasRule[]> {
    const { declaration } = optionDeclaration(chain, "baseUrl");
    if (declaration === undefined) return [];
    const { baseUrl } = compilerOptionsOf(declaration);
    if (typeof baseUrl !== "string") return [];
    this.#baseUrlIssues.set(`${declaration.reportPath}\0${declaration.configPath}`, { path: declaration.reportPath, reason: reasonOf(declaration, BASE_URL_MESSAGE) });
    return baseUrlLookupsIn(chain, declaration, baseUrl);
  }

  /** The file that an `extends` entry of a config names, or why it is not read. */
  #parentConfigPath(configPath: string, parent: string): ExtendedConfig {
    const portableParent = portableRelativePath(parent);
    if (portableParent === null) return { reason: "absolute config extends was not loaded in safe mode" };
    if (!portableParent.startsWith(".")) return this.#packageConfigPath(owningPackage(this.#workspace, configPath), portableParent);
    const named = resolvePortableRepositoryPath(repositoryPath(this.#root, path.dirname(configPath)), portableParent);
    if (named === null) return { reason: "extended config escapes the repository" };
    // As in TypeScript, `./tsconfig.base` names `tsconfig.base.json`.
    return this.#extendedFile([named, `${named}.json`]);
  }

  /** The one member of the workspace that has the name, unless the owner declares a published one. Package managers do not link the workspace root. */
  #workspacePackageOf(owner: PackageRecord, name: string): PackageRecord | null {
    const isRenamed = owner.dependencies.get(name)?.range.startsWith("npm:") === true;
    const { workspacePackages } = selectPackageInstallCandidates(this.#workspace, owner, name);
    const candidates = workspacePackages.filter((record) => (
      record.name === name && record.workspaceRoot === owner.workspaceRoot && record.relativePath !== owner.workspaceRoot
    ));
    return candidates.length === 1 && !isRenamed ? candidates[0]! : null;
  }

  /** Only a package of the same workspace is read, not an installed one. */
  #packageConfigPath(owner: PackageRecord, parent: string): ExtendedConfig {
    const name = packageNameOf(parent);
    const record = this.#workspacePackageOf(owner, name);
    if (record === null) return { reason: "package-based config extends was not loaded in safe mode" };
    const names = packageConfigNames(record.manifest, parent.slice(name.length + 1));
    if (names.length === 0) return { reason: "extended config is not a static path in the package exports" };
    return this.#extendedFile(names.map((file) => resolvePortableRepositoryPath(record.relativePath, file)));
  }

  #extendedFile(candidates: readonly (string | null)[]): ExtendedConfig {
    const file = candidates
      .flatMap((relativePath) => relativePath === null ? [] : path.join(this.#root, ...relativePath.split("/")))
      .find((candidate) => this.#fileSet.has(candidate));
    return file === undefined ? { reason: "extended config is missing or a symlink" } : { file };
  }

  /** `reportPath` names the config that a problem in this one is reported against. */
  async #loadConfigChain(reportIssue: ConfigIssueReporter, configPath: string, seen: ReadonlySet<string>, extendedBy?: string): Promise<LoadedConfig[]> {
    const absolute = path.resolve(configPath);
    const relative = normalizeRelative(path.relative(this.#root, absolute));
    // An analysis unit owns metadata by file name, so a problem in a parent
    // with another name is reported against the config that extends it.
    const reportPath = extendedBy === undefined || isTypeScriptConfigPath(relative) ? relative : extendedBy;
    const report = (reason: string): void => {
      reportIssue(reportPath, reasonOf({ configPath: relative, reportPath }, reason));
    };
    if (seen.has(absolute)) {
      report("cyclic tsconfig/jsconfig extends chain");
      return [];
    }
    let configPromise = this.#parsedJsoncConfigs.get(absolute);
    if (configPromise === undefined) {
      configPromise = readUtf8(this.#root, absolute).then((source) => (source === null ? null : parseStaticJsonc(source)));
      this.#parsedJsoncConfigs.set(absolute, configPromise);
    }
    const config = await configPromise;
    if (config === null) {
      report("config is not valid static JSONC");
      return [];
    }
    this.#staticConfigFiles.add(relative);
    const directory = repositoryPath(this.#root, path.dirname(absolute));
    const parents: LoadedConfig[] = [];
    const unread: LoadedConfig = { directory, configPath: relative, config: {}, reportPath, isUnread: true };
    const extended = typeof config.extends === "string"
      ? [config.extends]
      : Array.isArray(config.extends) ? config.extends.filter((item): item is string => typeof item === "string") : [];
    for (const parent of extended) {
      const parentPath = this.#parentConfigPath(absolute, parent);
      if (parentPath.reason !== undefined) report(`${parentPath.reason}: ${parent}`);
      const parentChain = parentPath.file === undefined
        ? []
        : await this.#loadConfigChain(reportIssue, parentPath.file, new Set([...seen, absolute]), reportPath);
      parents.push(...(parentChain.length === 0 ? [unread] : parentChain));
    }
    return [...parents, { directory, configPath: relative, config, reportPath, isUnread: false }];
  }

  /** Unlike `configIssues`, these leave no import with an unknown target. */
  baseUrlIssues(): Iterable<ResolverIssue> {
    return this.#baseUrlIssues.values();
  }

  configIssues(): Iterable<ResolverIssue> {
    return this.#configIssues.values();
  }

  /** Whether some option of a TypeScript config that the package or its sources use was not applied. */
  hasUnresolvedConfig(record: PackageRecord): boolean {
    return this.#unresolvedConfigReaders.has(record);
  }

  /** As in TypeScript, every suffix is tried for one extension before the next one. */
  #firstFile(candidates: readonly string[], moduleSuffixes: readonly string[]): string[] {
    const file = candidates
      .flatMap((candidate) => moduleSuffixes.map((moduleSuffix) => withModuleSuffix(candidate, moduleSuffix)))
      .find((name) => isWithinRoot(this.#root, name) && this.#fileSet.has(name));
    return file === undefined ? [] : [file];
  }

  /** A file comes first, then the entry that the package.json of a directory names, and then its index. */
  #resolveFileBase(base: string, isRuntime = true, moduleSuffixes: readonly string[] = DEFAULT_FILE_LOOKUP.moduleSuffixes, seen: ReadonlySet<string> = new Set()): string[] {
    const absolute = path.resolve(base);
    if (seen.size > 16 || seen.has(absolute) || !isWithinRoot(this.#root, absolute)) return [];
    const candidates = fileBaseCandidates(absolute, false, isRuntime, !isRuntime);
    const indexes = fileBaseCandidates(absolute, true, isRuntime, !isRuntime).slice(candidates.length);
    const searches = [
      () => this.#firstFile(candidates, moduleSuffixes),
      ...this.#directoryManifestTargets(absolute).map((target) => () => (
        this.#resolveFileBase(target, isRuntime, moduleSuffixes, new Set([...seen, absolute]))
      )),
      () => this.#firstFile(indexes, moduleSuffixes),
    ];
    return firstNonEmpty(searches);
  }

  /**
   * What the first base with a file leads to in a build for each module suffix,
   * which falls back to the names without one. So every file that some platform
   * reads is there.
   */
  #filesOfFirstBase(bases: readonly string[], { moduleSuffixes }: FileLookupOptions, isRuntime: boolean): SuffixedFiles {
    const filesFor = (suffixes: readonly string[]): string[] => firstNonEmpty(bases.map((base) => () => this.#resolveFileBase(base, isRuntime, suffixes)));
    const plain = filesFor(DEFAULT_FILE_LOOKUP.moduleSuffixes);
    const suffixed = moduleSuffixes.filter((moduleSuffix) => moduleSuffix !== "").flatMap((moduleSuffix) => filesFor([moduleSuffix, ""]));
    return { files: [...new Set([...suffixed, ...plain])].sort(compareUtf8), needsModuleSuffix: suffixed.some((file) => !plain.includes(file)), hasOnlySuffixedFiles: plain.length === 0 && suffixed.length > 0 };
  }

  /** The base itself, and then the same path in every other directory of `rootDirs`. */
  #basesInRootDirs(base: string, { rootDirs }: FileLookupOptions): string[] {
    const directories = rootDirs.map((directory) => path.join(this.#root, directory));
    const containing = directories.filter((directory) => isWithinRoot(directory, base)).sort((left, right) => right.length - left.length)[0];
    if (containing === undefined) return [base];
    return [...new Set([base, ...directories.map((directory) => path.join(directory, path.relative(containing, base)))])];
  }

  #resolveRelative(specifier: string, sourceFile: string, useTypesCondition: boolean): Resolution {
    const base = path.resolve(path.dirname(sourceFile), specifier);
    const options = new Set(this.#projectsOf(path.resolve(sourceFile)).map(({ fileLookup }) => fileLookup));
    const lookups = [...options].map((fileLookup) => this.#filesOfFirstBase(this.#basesInRootDirs(base, fileLookup), fileLookup, !useTypesCondition));
    const files = [...new Set(lookups.flatMap((lookup) => lookup.files))].sort(compareUtf8);
    if (files.length === 0) return MISSING_FILE;
    const isFoundInEveryProject = lookups.every((lookup) => lookup.files.length > 0);
    return {
      ...resolutionOfFiles(files, isFoundInEveryProject && files.length === 1 ? null : SEVERAL_FILES_REASON),
      mayHaveOtherTargets: !isFoundInEveryProject,
      needsModuleSuffix: lookups.some(({ needsModuleSuffix }) => needsModuleSuffix),
    };
  }

  /** Tells a file that TypeScript does not load, such as an image, from one that is missing. */
  #resolvePath(specifier: string, sourceFile: string, useTypesCondition: boolean): Resolution {
    const resolution = this.#lookUpPath(specifier, sourceFile, useTypesCondition);
    if (resolution.targets.length > 0 || !useTypesCondition) return resolution;
    return this.#lookUpPath(specifier, sourceFile, false).targets.length > 0 ? UNTYPED_ASSET : resolution;
  }

  #lookUpPath(specifier: string, sourceFile: string, useTypesCondition: boolean): Resolution {
    // Runtime profiles intentionally support bundler resource suffixes.
    // Semantic/type promotion must mirror TS Bundler, which does not strip
    // an uncorroborated query/hash before probing the filesystem.
    if (specifier.startsWith(".")) return this.#resolveRelative(specifier, sourceFile, useTypesCondition);
    const base = useTypesCondition ? path.resolve(specifier) : this.#projectRootImportBase(specifier, sourceFile);
    const files = this.#resolveFileBase(base, !useTypesCondition);
    return files.length === 0 ? MISSING_FILE : resolutionOfFiles(files, null);
  }

  /** Every project of the file counts, because each one decides what the import means in it. */
  #resolveAlias(specifier: string, sourceFile: string, stripSpecifierSuffix: boolean): ProjectAliasLookup | null {
    const projects = this.#projectsOf(path.resolve(sourceFile));
    const lookups = projects
      .map(({ rules, fileLookup }) => this.#resolveAliasRules(specifier, rules, fileLookup, stripSpecifierSuffix))
      .filter((lookup) => lookup !== null);
    if (lookups.length === 0) return null;
    const files = [...new Set(lookups.flatMap((lookup) => lookup.files))].sort(compareUtf8);
    const coversEveryProject = lookups.filter((lookup) => lookup.files.length > 0).length === projects.length;
    return {
      files,
      needsModuleSuffix: lookups.some(({ needsModuleSuffix }) => needsModuleSuffix),
      hasOnlySuffixedFiles: lookups.some(({ hasOnlySuffixedFiles }) => hasOnlySuffixedFiles),
      missedBases: [...new Set(lookups.flatMap((lookup) => lookup.missedBases))],
      coversEveryProject,
      isNamedInEveryProject: projects.every(({ knowsRules }) => knowsRules) && lookups.filter(namesTarget).length === projects.length,
      uncertainty: aliasUncertainty(projects, lookups, coversEveryProject && files.length === 1),
    };
  }

  /** Whether the alias leads to a file, such as an image, that only TypeScript does not load. */
  #hasUntypedAliasFile(specifier: string, sourceFile: string, useTypesCondition: boolean): boolean {
    if (!useTypesCondition) return false;
    const atRuntime = this.#resolveAlias(specifier, sourceFile, true);
    return atRuntime !== null && atRuntime.files.length > 0;
  }

  #resolveAliasRules(specifier: string, rules: readonly AliasRule[], fileLookup: FileLookupOptions, stripSpecifierSuffix: boolean): AliasLookup | null {
    const matches: Array<{ rule: AliasRule; capture: string; exact: boolean; prefixLength: number }> = [];
    for (const rule of rules) {
      const star = rule.pattern.indexOf("*");
      let capture = "";
      if (star < 0) {
        if (specifier !== rule.pattern) continue;
      } else {
        const prefix = rule.pattern.slice(0, star);
        const suffix = rule.pattern.slice(star + 1);
        if (
          specifier.length < prefix.length + suffix.length
          || !specifier.startsWith(prefix)
          || !specifier.endsWith(suffix)
        ) continue;
        capture = specifier.slice(prefix.length, specifier.length - suffix.length);
      }
      matches.push({ rule, capture, exact: star < 0, prefixLength: star < 0 ? rule.pattern.length : star });
    }
    let selected = matches.find((match) => match.exact);
    for (const match of matches) {
      if (match.exact) continue;
      if (selected === undefined || (!selected.exact && match.prefixLength > selected.prefixLength)) selected = match;
    }
    if (selected === undefined) return null;
    const bases = selected.rule.replacements.map((replacement) => (
      path.join(this.#root, replacement.replaceAll("*", () => selected.capture))
    ));
    // `compilerOptions.paths` replacements are ordered fallbacks. Once a
    // replacement resolves, later entries are not alternative targets.
    const found = this.#filesOfFirstBase(bases, fileLookup, stripSpecifierSuffix);
    return { ...found, missedBases: found.files.length > 0 || selected.rule.pattern === "*" ? [] : bases };
  }

  async #workspacePackageTargets(
    specifier: string,
    record: PackageRecord,
    typeOnly: boolean,
    moduleKind: ModuleResolutionKind,
    environments: readonly string[],
    customConditions: ReadonlySet<string>,
  ): Promise<LocatedPackage> {
    const subpath = subpathOf(specifier);
    const lookups = new Map<string, FileLookup>();
    const findFiles = (target: string): string[] => (
      memoize(lookups, target, () => this.#packageFiles(record, target, typeOnly)).files
    );
    const selection = await packageEntrySelection(
      record.manifest,
      subpath,
      typeOnly,
      moduleKind,
      customConditions,
      (target) => findFiles(target).length > 0,
      environments,
    );
    // A dropped target gets no edge; this only adds what is known about it.
    for (const target of selection.droppedTargets ?? []) findFiles(target.value);
    const filesOf = (target: string): string[] => findFiles(target).filter((file) => isWithinRoot(record.absolutePath, file));
    return {
      ...locateSelection(selection, filesOf),
      candidates: [...lookups.values()].flatMap((lookup) => lookup.candidates),
      searchComplete: selection.searchComplete,
    };
  }

  /**
   * A local dependency can declare a package of the repository that the scan does
   * not know, for example `link:../lib/dist` before a build. A name after
   * `workspace:` always does; a path can lead out of the repository or to an archive.
   */
  #declaresRepositoryPackage(owner: PackageRecord, declared: string): boolean {
    const target = declaredLocalPath(owner, declared);
    if (target === undefined) return declared.startsWith("workspace:");
    return isWithinRoot(this.#root, target) && !isPackageArchive(target);
  }

  /** Where the targets of a resolution lead when all of them are dropped. */
  #unlocatedTargetsOfDropped({ targets, unlocated }: Resolution): UnlocatedTargets[] {
    if (targets.length === 0) return [unlocated ?? UNKNOWN_TARGETS];
    const files = targets.flatMap((target) => target.kind === "file" ? [repositoryPath(this.#root, target.absolutePath)] : []);
    return [{ ...NO_UNLOCATED_TARGETS, files }, ...(unlocated === undefined ? [] : [unlocated])];
  }

  /** The base and, transitively, what the manifests of directories name, as `#resolveFileBase` follows them. */
  #lookupBases(base: string): string[] {
    const bases = new Set([base]);
    // The loop also visits the entries that it adds.
    for (const current of bases) {
      for (const entry of this.#directoryManifestTargets(current)) bases.add(entry);
    }
    return [...bases];
  }

  /** The files or directories that the manifest of a directory names. A base with a module suffix is never looked up as a directory. */
  #directoryManifestTargets(base: string): readonly string[] {
    if (MODULE_FILE_EXTENSIONS.has(path.extname(base).toLowerCase())) return [];
    return this.#directoryPackageEntries.get(base) ?? [];
  }

  /** The paths that `#resolveFileBase` tries. */
  #lookupCandidates(base: string, typeOnly: boolean): string[] {
    return this.#lookupBases(base).flatMap((item) => this.#candidatesAt(item, typeOnly));
  }

  #isNamedPackage(directory: string): boolean {
    const record = packageAt(this.#workspace, directory);
    return record !== undefined && hasPackageName(record);
  }

  #candidatesAt(base: string, typeOnly: boolean): string[] {
    const candidates = fileBaseCandidates(base, true, !typeOnly, typeOnly);
    // An entry that names the directory of a package does not mean the files beside it.
    if (this.#isNamedPackage(base)) return candidates.filter((file) => file !== base && isWithinRoot(base, file));
    // A type-only lookup skips a target that TypeScript cannot load, such as .astro or .css.
    return typeOnly && path.extname(base) !== "" ? [base, ...candidates] : candidates;
  }

  #packageFiles(record: PackageRecord, target: string, typeOnly: boolean): FileLookup {
    const base = path.resolve(record.absolutePath, target);
    const files = this.#resolveFileBase(base, !typeOnly);
    if (files.length > 0) return { files, candidates: files };
    return { files, candidates: this.#lookupCandidates(base, typeOnly) };
  }

  /** Where a reference leads when its lookups in the package get no edge. */
  #unlocatedTargetsOfLookup(record: PackageRecord, candidates: readonly string[], complete: boolean): UnlocatedTargets {
    // No rule selects a file outside the repository.
    const inRepository = candidates.filter((file) => isWithinRoot(this.#root, file));
    const missing = inRepository.filter((file) => !this.#fileSet.has(file));
    const found = inRepository.filter((file) => this.#fileSet.has(file));
    // Once a file is found and none is missing, the reference leads only to that file.
    const mayBeElsewhere = missing.length > 0 || found.length === 0;
    return {
      packages: mayBeElsewhere ? [{ package: record, missingPaths: missing.map((file) => repositoryPath(this.#root, file)) }] : [],
      files: found.map((file) => repositoryPath(this.#root, file)),
      complete,
    };
  }

  /** Where a reference to a package leads besides the files that it gets an edge to. */
  #unlocatedTargetsOfPackage(record: PackageRecord, { targets, reason, candidates, searchComplete }: LocatedPackage): UnlocatedTargets[] {
    if (targets.length > 0 && reason === null) return [];
    const lookup = this.#unlocatedTargetsOfLookup(record, candidates, searchComplete);
    const located = new Set(targets.map((target) => repositoryPath(this.#root, target.absolutePath)));
    return [{ ...lookup, files: lookup.files.filter((file) => !located.has(file)) }];
  }

  /**
   * Where a reference leads through a path alias without a file. A path in the
   * package of the importer is like a missing relative import, which names no
   * package, and a path in `node_modules` belongs to a published one.
   */
  #unlocatedTargetsOfAlias(owner: PackageRecord, missedBases: readonly string[], typeOnly: boolean): UnlocatedTargets {
    const candidates = missedBases
      .filter((base) => isWithinRoot(this.#root, base) && !base.split(path.sep).includes("node_modules"))
      .flatMap((base) => this.#lookupCandidates(base, typeOnly));
    const byPackage = Map.groupBy(candidates, (file) => packageCountingFile(this.#workspace, file));
    byPackage.delete(packageCountingFile(this.#workspace, path.join(owner.absolutePath, "package.json")));
    return mergeUnlocatedTargets([...byPackage].map(([record, files]) => this.#unlocatedTargetsOfLookup(record, files, true)));
  }

  async #isInstalled(owner: PackageRecord, specifier: string, lookupDirectory: string): Promise<boolean> {
    const packageName = packageNameOf(specifier);
    if (!canBeInstalled(packageName)) return false;
    const lookup = this.#externalPackageLookup(owner, packageName, lookupDirectory);
    return lookup !== null && (await this.#loadExternalPackages(packageName, lookup)).length > 0;
  }

  /** Why a package that `#isInstalled` did not find cannot be read, or `null` when `node_modules` has none. */
  #installationProblem(owner: PackageRecord, packageName: string, lookupDirectory: string): string | null {
    const lookup = this.#externalPackageLookup(owner, packageName, lookupDirectory);
    return lookup !== null && this.#externalPackageBoundaries.has(lookup.key) ? INVALID_MANIFEST_REASON : null;
  }

  /** The files that an import would lead to if `baseUrl` were applied, also ones that TypeScript does not load. */
  #targetsFromBaseUrl(specifier: string, sourceFile: string, typeOnly: boolean): UnlocatedTargets {
    const projects = this.#projectsOf(path.resolve(sourceFile));
    const files = projects.flatMap((project) => (
      [!typeOnly, true].map((isRuntime) => this.#filesFromBaseUrlOf(project, specifier, isRuntime)).find(({ length }) => length > 0) ?? []
    ));
    return {
      ...NO_UNLOCATED_TARGETS,
      files: [...new Set(files.map((file) => repositoryPath(this.#root, file)))].sort(compareUtf8),
      // An option that was not read may lead elsewhere.
      complete: !projects.some(({ hasIssue }) => hasIssue),
    };
  }

  /** A pattern that matches ends the search, whether or not it leads to a file. */
  #filesFromBaseUrlOf({ baseUrlLookups, fileLookup }: TypeScriptProject, specifier: string, isRuntime: boolean): readonly string[] {
    return baseUrlLookups.map((rules) => this.#resolveAliasRules(specifier, rules, fileLookup, isRuntime)).find((lookup) => lookup !== null)?.files ?? [];
  }

  async #resolveWorkspacePackages(
    specifier: string,
    workspaceMatches: PackageRecord[],
    typeOnly: boolean,
    moduleKind: ModuleResolutionKind,
    environments: readonly string[],
    customConditions: ReadonlySet<string>,
    declaredLocal = false,
  ): Promise<Resolution> {
    const resolved = await Promise.all(workspaceMatches.map((record) => (
      this.#workspacePackageTargets(specifier, record, typeOnly, moduleKind, environments, customConditions)
    )));
    const targets = resolved.flatMap((entry) => entry.targets);
    // A package without a name otherwise matches by its directory name, which no specifier means.
    const unlocated = mergeUnlocatedTargets(resolved.flatMap((entry, index) => (
      declaredLocal || hasPackageName(workspaceMatches[index]!) ? this.#unlocatedTargetsOfPackage(workspaceMatches[index]!, entry) : []
    )));
    if (targets.length === 0) {
      const reasons = [...new Set(resolved.map((entry) => entry.reason).filter((reason): reason is string => reason !== null))].sort(compareUtf8);
      return {
        status: "unresolved",
        precision: "heuristic",
        targets: [],
        reason: reasons.join(",") || "workspace_package_target_not_found",
        unlocated,
      };
    }
    const targetConditions = resolved.flatMap(targetConditionsOf);
    const conditions = resolved.map((entry) => entry.condition).filter((condition): condition is Condition => condition !== undefined);
    const conditionNames = [...new Set(resolved.flatMap((entry) => entry.conditionNames))].sort(compareUtf8);
    const targetReasons = [...new Set(resolved.map((entry) => entry.reason).filter((reason): reason is string => reason !== null))].sort(compareUtf8);
    const mayHaveOtherTargets = targetReasons.length > 0;
    const isSingle = targets.length === 1 && workspaceMatches.length === 1;
    return {
      status: isSingle && !mayHaveOtherTargets ? "resolved" : "candidates",
      ...(mayHaveOtherTargets ? { mayHaveOtherTargets } : {}),
      precision: mayHaveOtherTargets ? "heuristic" : isSingle ? "exact" : "overapprox",
      targets,
      targetConditions,
      reason: mayHaveOtherTargets
        ? targetReasons.join(",")
        : conditionNames.length > 0
          ? `package_exports_conditions=${conditionNames.join(",")}`
          : targets.length === 1 ? null : "multiple_workspace_package_targets",
      unlocated,
      ...(conditions.length > 0 ? { condition: canonicalizeCondition({ op: "any", conditions }) } : {}),
    };
  }

  #externalPackageLookup(
    owner: PackageRecord,
    packageName: string,
    lookupDirectory: string,
  ): { key: string; startDirectory: string } | null {
    const startDirectory = path.resolve(lookupDirectory);
    if (!isWithinRoot(this.#root, startDirectory)) return null;
    const relativeStart = normalizeRelative(path.relative(this.#root, startDirectory));
    return {
      key: JSON.stringify([owner.id, relativeStart, packageName]),
      startDirectory,
    };
  }

  #hasNodeModulesDirectory(directory: string): Promise<boolean> {
    let cached = this.#nodeModulesDirExists.get(directory);
    if (cached === undefined) {
      recordProbe(path.join(directory, "node_modules"));
      cached = lstat(path.join(directory, "node_modules")).then(
        () => true,
        (error: NodeJS.ErrnoException) => error.code !== "ENOENT" && error.code !== "ENOTDIR",
      );
      this.#nodeModulesDirExists.set(directory, cached);
    }
    return cached;
  }

  #probeNodeModulesPackage(
    directory: string,
    packageName: string,
  ): Promise<{ lexicalBoundary: boolean; record: ExternalPackageManifest | null }> {
    const cacheKey = `${directory}\0${packageName}`;
    let cached = this.#nodeModulesPackageProbe.get(cacheKey);
    if (cached === undefined) {
      cached = this.#hasNodeModulesDirectory(directory).then((hasDir) => (
        probePackageAtNodeModules(this.#root, hasDir, directory, packageName)
      ));
      this.#nodeModulesPackageProbe.set(cacheKey, cached);
    }
    return cached;
  }

  #resolveConfinedFile(candidate: string): Promise<string | null> {
    let cached = this.#confinedFileCache.get(candidate);
    if (cached === undefined) {
      cached = resolveWithinRoot(this.#root, candidate).then(async (resolved) => {
        if (resolved === null) return null;
        return await stat(resolved).then((entry) => (entry.isFile() ? resolved : null), (error: unknown) => { noteFailure(error); return null; });
      });
      this.#confinedFileCache.set(candidate, cached);
    }
    return cached;
  }

  async #loadExternalPackages(
    packageName: string,
    lookup: { key: string; startDirectory: string },
  ): Promise<ExternalPackageManifest[]> {
    const { key } = lookup;
    const existing = this.#externalPackages.get(key);
    if (existing) return existing;
    const loading = (async (): Promise<ExternalPackageManifest[]> => {
      const records: ExternalPackageManifest[] = [];
      let directory = lookup.startDirectory;
      for (;;) {
        if (!isWithinRoot(this.#root, directory)) break;
        const probed = await this.#probeNodeModulesPackage(directory, packageName);
        if (probed.lexicalBoundary) this.#externalPackageBoundaries.add(key);
        if (probed.record !== null) {
          records.push(probed.record);
          // Bare package lookup is bound to the nearest package boundary. A
          // blocked/missing export there must never fall through to a second
          // installation of the same name higher in the ancestor chain.
          break;
        }
        if (probed.lexicalBoundary) break;
        if (directory === this.#root) break;
        const parent = path.dirname(directory);
        if (parent === directory) break;
        directory = parent;
      }
      return records;
    })();
    this.#externalPackages.set(key, loading);
    return loading;
  }

  async #externalPackageFiles(
    record: ExternalPackageManifest,
    subpath: string,
    typeOnly: boolean,
    moduleKind: ModuleResolutionKind,
    environments: readonly string[] = WEB_ENVIRONMENTS,
  ): Promise<PackageFileTargets> {
    const cacheKey = `${record.root}\0${subpath}\0${typeOnly ? "1" : "0"}\0${moduleKind}\0${environments.join(",")}`;
    let cached = this.#externalPackageFilesCache.get(cacheKey);
    if (cached === undefined) {
      cached = this.#computeExternalPackageFiles(record, subpath, typeOnly, moduleKind, environments);
      this.#externalPackageFilesCache.set(cacheKey, cached);
    }
    return cached;
  }

  async #computeExternalPackageFiles(
    record: ExternalPackageManifest,
    subpath: string,
    typeOnly: boolean,
    moduleKind: ModuleResolutionKind,
    environments: readonly string[],
  ): Promise<PackageFileTargets> {
    const targetCache = new Map<string, Promise<string | null>>();
    const resolveTarget = async (
      target: string,
      seen: ReadonlySet<string> = new Set(),
      depth = 0,
    ): Promise<string | null> => {
      const base = path.resolve(record.root, target);
      if (depth > 16 || seen.has(base) || !isWithinRoot(record.root, base)) return null;
      const nextSeen = new Set(seen);
      nextSeen.add(base);
      for (const candidate of fileBaseCandidates(base, false, !typeOnly, typeOnly)) {
        if (!isWithinRoot(record.root, candidate)) continue;
        const resolved = await this.#resolveConfinedFile(candidate);
        if (resolved !== null && isWithinRoot(record.root, resolved)) return resolved;
      }
      if (path.extname(base) !== "") return null;
      const manifestPath = await resolveWithinRoot(this.#root, path.join(base, "package.json"));
      if (manifestPath !== null && isWithinRoot(record.root, manifestPath)) {
        const manifest = await readJson(this.#root, manifestPath);
        if (manifest !== null) {
          for (const field of ["typings", "types", "main"] as const) {
            const value = manifest[field];
            if (typeof value !== "string" || portableRelativePath(value) === null) continue;
            const resolved = await resolveTarget(path.resolve(base, value), nextSeen, depth + 1);
            if (resolved !== null) return resolved;
          }
        }
      }
      const directCount = fileBaseCandidates(base, false, !typeOnly, typeOnly).length;
      for (const candidate of fileBaseCandidates(base, true, !typeOnly, typeOnly).slice(directCount)) {
        if (!isWithinRoot(record.root, candidate)) continue;
        const resolved = await this.#resolveConfinedFile(candidate);
        if (resolved !== null && isWithinRoot(record.root, resolved)) return resolved;
      }
      return null;
    };
    const resolveRootTarget = (target: string): Promise<string | null> => (
      memoize(targetCache, target, () => resolveTarget(target))
    );
    const selection = await packageEntrySelection(
      record.manifest,
      subpath,
      typeOnly,
      moduleKind,
      NO_CUSTOM_CONDITIONS,
      async (target) => await resolveRootTarget(target) !== null,
      environments,
    );
    return resolveSelectedExternalTargets(selection, resolveRootTarget);
  }

  #declarationOwner(specifier: string, sourceFile: string): PackageRecord | null {
    if (!isDeclarationPackageSpecifier(specifier)) return null;
    const owner = owningPackage(this.#workspace, sourceFile);
    // Repository aliases and workspace sources already have their own confined inventory.
    return this.#resolveAlias(specifier, sourceFile, true) === null ? owner : null;
  }

  async #installedDeclarationRecord(specifier: string, sourceFile: string, owner: PackageRecord): Promise<ExternalPackageManifest | null> {
    const lookup = this.#externalPackageLookup(owner, packageNameOf(specifier), path.dirname(sourceFile));
    if (lookup === null) return null;
    const installed = await this.#loadExternalPackages(packageNameOf(specifier), lookup);
    return installed.length === 1 ? installed[0]! : null;
  }

  async #sharedDeclarationEntry(specifier: string, record: ExternalPackageManifest): Promise<string | null> {
    const subpath = subpathOf(specifier);
    const imported = await this.#externalPackageFiles(record, subpath, true, "import");
    const required = await this.#externalPackageFiles(record, subpath, true, "require");
    if (!singlePackageFileSelection(imported) || !singlePackageFileSelection(required)) return null;
    return imported.files[0] === required.files[0] ? imported.files[0]! : null;
  }

  #declarationLocator(specifier: string, sourceFile: string, owner: PackageRecord, record: ExternalPackageManifest): string | null {
    if (record.version === null) return null;
    const packageName = packageNameOf(specifier);
    const declared = this.#fileSet.has(path.resolve(sourceFile)) ? owner.dependencies.get(packageName)?.range ?? null : null;
    const selection = selectPackageInstallCandidates(this.#workspace, owner, packageName, declared);
    return externalDeclarationLocator(selection, record.version, owner.manager, packageName);
  }

  /** Confined declaration entry, admitted only when both neutral resolver modes agree. */
  async externalDeclaration(specifier: string, sourceFile: string): Promise<{
    file: string; packageRoot: string; locator: string;
  } | null> {
    const owner = this.#declarationOwner(specifier, sourceFile);
    if (owner === null) return null;
    const record = await this.#installedDeclarationRecord(specifier, sourceFile, owner);
    if (record === null) return null;
    const entry = await this.#declarationEntry(specifier, sourceFile, owner, record);
    if (entry === null) this.#recordDeclarationIssue(sourceFile, specifier);
    return entry;
  }

  #recordDeclarationIssue(sourceFile: string, specifier: string): void {
    const relative = normalizeRelative(path.relative(this.#root, sourceFile));
    if (this.#declarationIssues.size > MAX_EXTERNAL_DECLARATION_ISSUES) return;
    const recorded = specifier.slice(0, MAX_ISSUE_SPECIFIER_LENGTH).toWellFormed();
    // One issue per file; its specifier is the last one recorded.
    this.#declarationIssues.set(relative, { path: relative, reason: "external_declaration_missing_or_ambiguous", specifier: recorded });
  }

  externalDeclarationIssues(): readonly ResolverIssue[] {
    return [...this.#declarationIssues.values()];
  }

  async #declarationEntry(specifier: string, sourceFile: string, owner: PackageRecord, record: ExternalPackageManifest): Promise<{
    file: string; packageRoot: string; locator: string;
  } | null> {
    const locator = this.#declarationLocator(specifier, sourceFile, owner, record);
    if (locator === null) return null;
    const file = await this.#sharedDeclarationEntry(specifier, record);
    if (file === null) return null;
    if (/\.d\.[cm]?ts$/u.test(file)) return { file, packageRoot: record.root, locator };
    return await this.#fallbackDeclarationEntry(specifier, sourceFile, owner, locator);
  }

  async #fallbackDeclarationEntry(specifier: string, sourceFile: string, owner: PackageRecord, locator: string): Promise<{
    file: string; packageRoot: string; locator: string;
  } | null> {
    const typesSpecifier = declarationTypesSpecifier(specifier);
    if (typesSpecifier === null) return null;
    const record = await this.#installedDeclarationRecord(typesSpecifier, sourceFile, owner);
    if (record === null) return null;
    const file = await this.#sharedDeclarationEntry(typesSpecifier, record);
    return declarationEntryForFile(file, record.root, locator);
  }

  async #confinedDeclarationFile(candidate: string, packageRoot: string): Promise<string | null> {
    if (!/\.d\.[cm]?ts$/u.test(candidate)) return null;
    const resolved = await resolveWithinRoot(this.#root, candidate);
    if (resolved === null) return null;
    return await this.#declarationFileInPackage(resolved, packageRoot);
  }

  async #declarationFileInPackage(file: string, packageRoot: string): Promise<string | null> {
    if (!isWithinRoot(packageRoot, file)) return null;
    return await isFile(this.#root, file) ? file : null;
  }

  async relativeDeclaration(specifier: string, sourceFile: string, packageRoot: string): Promise<string | null> {
    const base = path.resolve(path.dirname(sourceFile), specifier);
    if (!isWithinRoot(packageRoot, base)) return null;
    for (const candidate of fileBaseCandidates(base, true, false, true)) {
      const file = await this.#confinedDeclarationFile(candidate, packageRoot);
      if (file !== null) return file;
    }
    return null;
  }

  async #resolveExternalPackage(
    specifier: string,
    packageName: string,
    owner: PackageRecord,
    lookupDirectory: string,
    selectedInstances: readonly LockInstance[] | null,
    typeOnly: boolean,
    moduleKind: ModuleResolutionKind,
    environments: readonly string[],
  ): Promise<Resolution> {
    const lookup = this.#externalPackageLookup(owner, packageName, lookupDirectory);
    if (lookup === null) {
      return { status: "unresolved", precision: "heuristic", targets: [], reason: "external_package_lookup_outside_repository" };
    }
    const installed = await this.#loadExternalPackages(packageName, lookup);
    const subpath = subpathOf(specifier);
    const scoped = this.#workspace.scopes.find((scope) => scope.root === owner.workspaceRoot);
    const candidateInstances = selectedInstances
      ?? (scoped === undefined
        ? this.#workspace.lockInstances.get(packageName) ?? []
        : scoped.lockInstances.get(packageName) ?? []);
    if (installed.length > 0) {
      const inspected = await Promise.all(installed.map(async (record) => ({
        record,
        files: await this.#externalPackageFiles(record, subpath, typeOnly, moduleKind, environments),
      })));
      const relevant = inspected;
      const valid = relevant.filter((entry) => entry.files.files.length > 0);
      const byLocator = new Map<string, { target: ResolvedTarget; condition: Condition; reason: string | null; conditionNames: string[] }>();
      for (const entry of valid) {
        const locked = entry.record.version === null
          ? candidateInstances
          : candidateInstances.filter((instance) => instance.version === entry.record.version);
        const instances = locked.length > 0
          ? locked
          : entry.record.version !== null
            ? [{ version: entry.record.version, locator: `${owner.manager}:${packageName}@${entry.record.version}` }]
            : [{
              version: owner.dependencies.get(packageName)?.range ?? "unknown",
              locator: `${owner.manager}:${packageName}@${owner.dependencies.get(packageName)?.range ?? "unknown"}`,
            }];
        for (const instance of instances) {
          byLocator.set(instance.locator, {
            target: { kind: "external_package", name: instance.name ?? packageName, version: instance.version, locator: instance.locator },
            condition: entry.files.condition ?? WEB_CONDITION,
            reason: entry.files.reason ?? (entry.record.version === null ? "external_package_version_unproven" : null),
            conditionNames: entry.files.conditionNames,
          });
        }
      }
      const resolutions = [...byLocator.values()].sort((left, right) => (
        compareUtf8(
          left.target.kind === "external_package" ? left.target.locator : "",
          right.target.kind === "external_package" ? right.target.locator : "",
        )
      ));
      const inspectedReasons = relevant
        .filter((entry) => entry.files.files.length === 0)
        .map((entry) => entry.files.reason)
        .filter((reason): reason is string => reason !== null);
      if (resolutions.length === 0) {
        const reasons = [...new Set(inspectedReasons)].sort(compareUtf8);
        return { status: "unresolved", precision: "heuristic", targets: [], reason: reasons.join(",") || "external_package_target_not_found" };
      }
      const conditionNames = [...new Set(resolutions.flatMap((entry) => entry.conditionNames))].sort(compareUtf8);
      const partialReasons = [...new Set([
        ...resolutions.map((entry) => entry.reason),
        ...inspectedReasons,
      ].filter((reason): reason is string => reason !== null))].sort(compareUtf8);
      const conditions = [...new Map(resolutions.map((entry) => [JSON.stringify(entry.condition), entry.condition])).values()];
      const hasMultipleCandidates = resolutions.length > 1;
      return {
        status: hasMultipleCandidates ? "candidates" : "external",
        precision: hasMultipleCandidates ? "overapprox" : partialReasons.length === 0 ? "exact" : "heuristic",
        targets: resolutions.map((entry) => entry.target),
        targetConditions: resolutions.map((entry) => entry.condition),
        reason: partialReasons.length > 0
          ? partialReasons.join(",")
          : conditionNames.length > 0 ? `package_exports_conditions=${conditionNames.join(",")}` : hasMultipleCandidates ? "multiple_installed_package_instances" : null,
        ...(conditions.length > 0 ? { condition: canonicalizeCondition({ op: "any", conditions }) } : {}),
      };
    }

    if (this.#externalPackageBoundaries.has(lookup.key)) {
      return {
        status: "unresolved",
        precision: "heuristic",
        targets: [],
        reason: INVALID_MANIFEST_REASON,
      };
    }

    const declared = owner.dependencies.get(packageName)?.range ?? "unknown";
    const locked = candidateInstances;
    const instances = locked.length > 0
      ? locked
      : [{ version: declared, locator: `${owner.manager}:${packageName}@${declared}` }];
    return {
      status: instances.length === 1 ? "external" : "candidates",
      precision: instances.length === 1 ? "heuristic" : "overapprox",
      targets: instances.map((instance) => ({
        kind: "external_package" as const,
        name: instance.name ?? packageName,
        version: instance.version,
        locator: instance.locator,
      })),
      reason: instances.length > 1
        ? "multiple_locked_package_instances"
        : subpath === "." ? "external_package_files_unavailable" : "external_package_exports_unavailable",
    };
  }

  async #resolvePackageImport(
    dependency: ConditionedDependency,
    sourceFile: string,
    owner: PackageRecord,
    moduleKind: ModuleResolutionKind,
    seen: ReadonlySet<string>,
    depth: number,
    /** The path alias that matches the specifier and leads to no file in some project. */
    missedAlias: ProjectAliasLookup | null,
  ): Promise<Resolution> {
    const effectiveTypes = usesTypes(dependency);
    const prefixReasons = (...reasons: Array<string | null | undefined>): string => (
      unresolvedReasons(missedAlias, reasons) || "package_import_target_not_found"
    );
    const resolveOwnFile = (target: string): Resolution => {
      const { files, candidates } = this.#packageFiles(owner, target, effectiveTypes);
      return files.length === 0
        ? {
          status: "unresolved",
          precision: "heuristic",
          targets: [],
          reason: "package_import_target_not_found",
          unlocated: this.#unlocatedTargetsOfLookup(owner, candidates, true),
        }
        : {
          status: "resolved",
          precision: "exact",
          targets: files.map((absolutePath) => ({ kind: "file" as const, absolutePath })),
          reason: null,
        };
    };
    const targetCache = new Map<string, Promise<Resolution>>();
    const resolveTarget = (target: string): Promise<Resolution> => memoize(targetCache, target, async () => (
      target.startsWith("./")
        ? resolveOwnFile(target)
        : await this.#resolve(
          { ...dependency, specifier: target },
          sourceFile,
          owner,
          seen,
          depth + 1,
          null,
          owner.absolutePath,
        )
    ));
    const probe = async (target: string): Promise<boolean> => (await resolveTarget(target)).targets.length > 0;
    const selection = await packageImportSelection(
      owner.manifest,
      dependency.specifier,
      effectiveTypes,
      moduleKind,
      dependency.customConditions,
      probe,
      environmentsOf(dependency),
    );
    const byTarget = new Map<string, { target: ResolvedTarget; conditions: Condition[]; precision: Precision }>();
    const nestedResolutions: Resolution[] = [];
    let nestedFailed = false;
    for (const declaration of selection.targets) {
      const declarationCondition = conditionForTargets([declaration]) ?? WEB_CONDITION;
      const nested = await resolveTarget(declaration.value);
      nestedResolutions.push(nested);
      if (nested.targets.length === 0) nestedFailed = true;
      let compatibleTargets = 0;
      for (const { target, condition: nestedCondition } of conditionedTargetsOf(nested)) {
        const condition = combineConditions(declarationCondition, nestedCondition);
        if (!conditionIsSatisfiable(condition)) continue;
        compatibleTargets += 1;
        const key = resolvedTargetKey(target);
        const current = byTarget.get(key);
        if (current === undefined) {
          byTarget.set(key, { target, conditions: [condition], precision: nested.precision });
        } else {
          current.conditions.push(condition);
          if (nested.precision === "heuristic") current.precision = "heuristic";
          else if (nested.precision === "overapprox" && current.precision === "exact") current.precision = "overapprox";
        }
      }
      if (nested.targets.length > 0 && compatibleTargets === 0) nestedFailed = true;
    }
    const entries = [...byTarget.values()].sort((left, right) => (
      compareUtf8(resolvedTargetKey(left.target), resolvedTargetKey(right.target))
    ));
    const nestedReasons = nestedResolutions.flatMap(({ reason }) => reason ?? []);
    if (entries.length === 0 || nestedFailed) {
      const dropped = (selection.droppedTargets ?? []).map(({ value }) => value);
      // Following these too would double the work at each level of a chain.
      const skipsImport = dropped.some((value) => value.startsWith("#") && !targetCache.has(value));
      await Promise.all(dropped.filter((value) => !value.startsWith("#")).map(resolveTarget));
      const tried = await Promise.all(targetCache.values());
      return {
        status: "unresolved",
        precision: "heuristic",
        targets: [],
        reason: prefixReasons(
          selection.reason,
          ...nestedReasons,
          nestedFailed && entries.length > 0 ? "package_import_target_partially_unavailable" : null,
        ),
        unlocated: mergeUnlocatedTargets([
          { ...NO_UNLOCATED_TARGETS, complete: selection.searchComplete && !skipsImport },
          ...tried.flatMap((resolution) => this.#unlocatedTargetsOfDropped(resolution)),
        ]),
      };
    }
    const targetConditions = entries.map((entry) => canonicalizeCondition({ op: "any", conditions: entry.conditions }));
    const condition = canonicalizeCondition({ op: "any", conditions: targetConditions });
    const conditionNames = [...new Set(selection.targets.flatMap((target) => target.conditions))].sort(compareUtf8);
    const hasHeuristic = entries.some((entry) => entry.precision === "heuristic");
    const mayHaveOtherTargets = nestedResolutions.some((resolution) => resolution.mayHaveOtherTargets);
    const reasons = [...new Set([
      ...(conditionNames.length > 0 ? [`package_import_conditions=${conditionNames.join(",")}`] : []),
      ...nestedReasons,
    ])].sort(compareUtf8);
    return {
      status: entries.length === 1 && entries[0]!.target.kind === "external_package" ? "external"
        : entries.length > 1 || mayHaveOtherTargets ? "candidates" : "resolved",
      precision: hasHeuristic ? "heuristic" : entries.length === 1 ? entries[0]!.precision : "overapprox",
      targets: entries.map((entry) => entry.target),
      ...(mayHaveOtherTargets ? { mayHaveOtherTargets } : {}),
      targetConditions,
      condition,
      reason: reasons.length > 0 ? reasons.join(",") : entries.length === 1 ? null : "multiple_package_import_targets",
      unlocated: mergeUnlocatedTargets(nestedResolutions.flatMap((resolution) => resolution.unlocated ?? [])),
    };
  }

  /** TypeScript adds an extension only to a path that has none. */
  #resolveFilePath(file: string): Resolution {
    const candidates = path.extname(file) === "" ? [".ts", ".tsx", ".d.ts", ".js", ".jsx"].map((extension) => `${file}${extension}`) : [file];
    const target = candidates.find((candidate) => this.#fileSet.has(candidate));
    if (target === undefined) return { status: "unresolved", precision: "heuristic", targets: [], reason: "relative_target_not_found" };
    return { status: "resolved", precision: "exact", targets: [{ kind: "file", absolutePath: target }], reason: null };
  }

  async resolve(dependency: ResolutionRequest, sourceFile: string, owner: PackageRecord): Promise<Resolution> {
    return limitToEnvironment(await this.#resolveCached(dependency, sourceFile, owner), dependency);
  }

  /** The closest one is first. */
  #projectRootsOf(sourceFile: string): string[] {
    return [
      this.#nearestAstroProject(path.dirname(sourceFile)),
      packageCountingFile(this.#workspace, sourceFile).absolutePath,
    ].filter((root) => root !== undefined).sort((left, right) => right.length - left.length);
  }

  /**
   * A path from the project root starts at the directory of the Astro config or
   * at the package of the source, whichever is closer, or at the repository root.
   */
  #projectRootImportBase(specifier: string, sourceFile: string): string {
    return this.#projectRootsOf(sourceFile)
      .map((root) => path.resolve(root, `.${specifier}`))
      .find((base) => this.#resolveFileBase(base).length > 0)
      ?? path.resolve(this.#root, `.${specifier}`);
  }

  /**
   * The sites that a dependency makes, each with its resolution. Only a glob makes
   * more or less than one. `resolve` finds no target for a glob, which is enough to
   * choose the sources of the compiler: the types of a glob do not depend on its files.
   */
  async resolveSites(dependency: RawDependency, sourceFile: string, owner: PackageRecord): Promise<ResolvedSite[]> {
    if (dependency.globPatterns === undefined) return [{ dependency, resolution: await this.resolve(dependency, sourceFile, owner) }];
    const files = this.#filesOfGlob(dependency.globPatterns, sourceFile);
    if (typeof files === "string") {
      return [{ dependency, resolution: { status: "unresolved", precision: "heuristic", targets: [], reason: files } }];
    }
    return files.filter((file) => file !== sourceFile).map((file) => {
      const relative = normalizeRelative(path.relative(path.dirname(sourceFile), file));
      const specifier = relative.startsWith("../") ? relative : `./${relative}`;
      const resolution: Resolution = { status: "resolved", precision: "exact", targets: [{ kind: "file", absolutePath: file }], reason: null };
      return { dependency: { ...dependency, specifier, literal: true }, resolution: limitToEnvironment(resolution, dependency) };
    });
  }

  /** The files, or the reason why they are unknown. */
  #filesOfGlob(patterns: readonly string[], sourceFile: string): string[] | string {
    const located = locateGlob(patterns, {
      source: path.dirname(sourceFile),
      project: this.#projectRootsOf(sourceFile)[0]!,
    });
    if (typeof located === "string") return located;
    const key = JSON.stringify(located);
    const matched = this.#globbedFiles.get(key) ?? globbedFiles(this.#fileSet, located)?.sort(compareUtf8) ?? "glob_match_limit_exceeded";
    this.#globbedFiles.set(key, matched);
    return matched;
  }

  #resolveCached(dependency: ResolutionRequest, sourceFile: string, owner: PackageRecord): Promise<Resolution> {
    if (!dependency.literal) {
      return Promise.resolve({ status: "unresolved", precision: "heuristic", targets: [], reason: "computed_specifier" });
    }
    const sourceDir = path.dirname(path.resolve(sourceFile));
    if (dependency.isFilePath) return Promise.resolve(this.#resolveFilePath(path.resolve(sourceDir, dependency.specifier)));
    const cacheKey = buildResolveCacheKey(dependency, sourceDir, owner, this.projectKeyOf(sourceFile));
    const cached = this.#resolveCache.get(cacheKey);
    if (cached !== undefined) return cached;
    const pending = this.#resolveInEveryProject(dependency, sourceFile, owner, sourceDir);
    this.#resolveCache.set(cacheKey, pending);
    return pending;
  }

  /** The files that a compiler reads for a reference, which can differ between the runtime and the types. */
  async compilerTargetsOf(dependency: ResolutionRequest, sourceFile: string, owner: PackageRecord): Promise<ResolvedTarget[]> {
    const resolutions = await Promise.all([dependency, { ...dependency, useTypesCondition: true }].map((request) => this.resolve(request, sourceFile, owner)));
    return unionOfTargets(resolutions).targets;
  }

  /** Only types depend on `customConditions`: a runtime takes its conditions from elsewhere. */
  async #resolveInEveryProject(dependency: ResolutionRequest, sourceFile: string, owner: PackageRecord, sourceDir: string): Promise<Resolution> {
    const conditionSets = usesTypes(dependency) ? this.#customConditionSetsFor(dependency.specifier, sourceFile) : [NO_CUSTOM_CONDITIONS];
    const outcomes = await Promise.all(conditionSets.map((customConditions) => (
      this.#resolve({ ...dependency, customConditions }, sourceFile, owner, new Set(), 0, null, sourceDir)
    )));
    return outcomes.length === 1 ? outcomes[0]! : mergeConditionSets(outcomes);
  }

  async #resolve(
    dependency: ConditionedDependency,
    sourceFile: string,
    owner: PackageRecord,
    seen: ReadonlySet<string>,
    depth: number,
    /** The path alias that matches the specifier and leads to no file in some project. */
    missedAlias: ProjectAliasLookup | null,
    bareLookupDirectory: string,
  ): Promise<Resolution> {
    if (!dependency.literal) {
      return { status: "unresolved", precision: "heuristic", targets: [], reason: "computed_specifier" };
    }
    const specifier = dependency.specifier;
    const moduleKind = dependency.resolutionMode ?? moduleResolutionKind(dependency.kind);
    const useTypesCondition = usesTypes(dependency);
    const normalizedLookupDirectory = normalizeRelative(path.relative(this.#root, path.resolve(bareLookupDirectory)));
    const cycleKey = `${owner.id}\0${specifier}\0${useTypesCondition ? "types" : "runtime"}\0${moduleKind}\0${normalizedLookupDirectory}`;
    if (depth > 24 || seen.has(cycleKey)) {
      return {
        status: "unresolved",
        precision: "heuristic",
        targets: [],
        reason: "package_import_cycle_or_depth_limit",
        // A cycle leads nowhere that the search has not already been.
        unlocated: seen.has(cycleKey) ? NO_UNLOCATED_TARGETS : UNKNOWN_TARGETS,
      };
    }
    const nextSeen = new Set(seen);
    nextSeen.add(cycleKey);
    if (specifier.startsWith(".") || specifier.startsWith("/")) return this.#resolvePath(specifier, sourceFile, useTypesCondition);
    const builtin = nodeBuiltinLocator(specifier);
    if (builtin !== null) return builtinResolution(builtin);
    if (specifier.startsWith("node:")) {
      return {
        status: "unresolved",
        precision: "heuristic",
        targets: [],
        reason: "unknown_node_builtin",
        unlocated: NO_UNLOCATED_TARGETS,
      };
    }
    const aliases = missedAlias !== null ? null : this.#resolveAlias(specifier, sourceFile, !useTypesCondition);
    const resolveWithoutAliases = async (): Promise<OrdinaryResolution> => {
      const resolution = await this.#resolve(dependency, sourceFile, owner, seen, depth, aliases, bareLookupDirectory);
      const isLocated = leadsToFileOrBuiltin(resolution)
        || (resolution.targets.length > 0 && await this.#isInstalled(owner, specifier, bareLookupDirectory));
      return { resolution, isLocated };
    };
    // TypeScript falls back to ordinary resolution when a pattern finds no file.
    if (aliases?.files.length === 0) {
      const { resolution: fallback, isLocated } = await resolveWithoutAliases();
      if (isLocated) return fallback;
      const ofAlias = this.#unlocatedTargetsOfAlias(owner, aliases.missedBases, useTypesCondition);
      return {
        ...(!leadsToListedPackage(fallback) && this.#hasUntypedAliasFile(specifier, sourceFile, useTypesCondition) ? UNTYPED_ASSET : fallback),
        unlocated: mergeUnlocatedTargets([ofAlias, fallback.unlocated ?? UNKNOWN_TARGETS]),
      };
    }
    // A value import whose path alias names only declaration files is still
    // supplied by the runtime; a type-only import keeps the declaration file.
    if (isRuntimeProvidedModule(specifier) && (aliases === null
      || (!useTypesCondition && aliases.files.every((file) => /\.d\.[cm]?ts$/u.test(file))))) {
      return builtinResolution(specifier);
    }
    if (aliases !== null) {
      if (aliases.coversEveryProject && !aliases.hasOnlySuffixedFiles) return resolutionOfAlias(aliases);
      const { resolution, isLocated } = await resolveWithoutAliases();
      const isKnown = isLocated || owner.dependencies.has(packageNameOf(specifier));
      if (aliases.coversEveryProject) return withTargetsOfOtherPlatforms(aliases, resolution, isKnown || leadsToListedImport(specifier, resolution));
      const ofAlias = resolutionOfAlias(aliases);
      // As above, for the projects whose alias finds no file.
      const missed = isLocated ? NO_UNLOCATED_TARGETS : this.#unlocatedTargetsOfAlias(owner, aliases.missedBases, useTypesCondition);
      return {
        ...withOrdinaryTargets(aliases, ofAlias, resolution, isKnown),
        unlocated: mergeUnlocatedTargets([missed, ...[ofAlias, resolution].flatMap((outcome) => outcome.unlocated ?? [])]),
      };
    }
    const unresolvedReason = (...reasons: Array<string | null | undefined>): string => (
      unresolvedReasons(missedAlias, reasons) || "package_target_not_found"
    );
    if (specifier.startsWith("#")) {
      return await this.#resolvePackageImport(
        dependency,
        sourceFile,
        owner,
        moduleKind,
        nextSeen,
        depth,
        missedAlias,
      );
    }
    const packageName = packageNameOf(specifier);
    // As for relative specifiers, TypeScript looks for a file whose name has the query.
    const packageSpecifier = useTypesCondition ? specifier : withoutQuery(specifier);
    // An external package is the target itself, whatever a loader reads from its root.
    const externalSpecifier = withoutQuery(specifier) === packageName ? packageName : packageSpecifier;
    const selfReferenceEnabled = owner.name === packageName
      && packageExportsAreEnabled(owner.manifest, useTypesCondition);
    if (selfReferenceEnabled) {
      const self = await this.#resolveWorkspacePackages(packageSpecifier, [owner], useTypesCondition, moduleKind, environmentsOf(dependency), dependency.customConditions);
      return self.targets.length > 0 ? self : { ...self, reason: unresolvedReason(self.reason) };
    }
    const scopedPackages = this.#workspace.packageByScopeName.get(owner.workspaceRoot);
    const declared = owner.dependencies.get(packageName)?.range ?? null;
    const selection = selectPackageInstallCandidates(
      this.#workspace,
      owner,
      packageName,
      declared,
      owner.name === packageName
        ? new Set((scopedPackages === undefined
          ? this.#workspace.packageByName.get(packageName) ?? []
          : scopedPackages.get(packageName) ?? []).map((record) => record.id))
        : new Set(),
    );
    const isInstalledOnly = selection.reason === UNLISTED_PACKAGE_REASON
      && await this.#isInstalled(owner, specifier, bareLookupDirectory);
    // An installation shows that the package exists, although nothing lists it.
    const selectionReason = isInstalledOnly ? "package_declaration_not_found" : selection.reason;
    const isUnlisted = selectionReason === UNLISTED_PACKAGE_REASON;
    const fromBaseUrl = isUnlisted ? this.#targetsFromBaseUrl(specifier, sourceFile, useTypesCondition) : NO_UNLOCATED_TARGETS;
    if (fromBaseUrl.files.length > 0) return unresolvedWithoutBaseUrl(missedAlias, this.#installationProblem(owner, packageName, bareLookupDirectory), fromBaseUrl);
    if (isUnlisted && !canNamePackage(packageName) && !isAddress(specifier)) {
      return {
        status: "unresolved",
        precision: "heuristic",
        targets: [],
        reason: unresolvedReason(hasScheme(specifier) ? VIRTUAL_MODULE_REASON : INVALID_PACKAGE_NAME_REASON),
        // Unless an alias of the repository names its target, one that the scan did not read may.
        unlocated: missedAlias?.isNamedInEveryProject ? NO_UNLOCATED_TARGETS : UNKNOWN_TARGETS,
      };
    }
    if (selection.workspacePackages.length === 0 && selection.externalInstances.length === 0) {
      return {
        status: "unresolved",
        precision: "heuristic",
        targets: [],
        reason: unresolvedReason(selectionReason),
        unlocated: this.#declaresRepositoryPackage(owner, selection.lockedLink ?? declared ?? "") ? UNKNOWN_TARGETS : NO_UNLOCATED_TARGETS,
      };
    }
    const resolutions: Resolution[] = [];
    if (selection.workspacePackages.length > 0) {
      resolutions.push(await this.#resolveWorkspacePackages(
        packageSpecifier,
        selection.workspacePackages,
        useTypesCondition,
        moduleKind,
        environmentsOf(dependency),
        dependency.customConditions,
        selection.declaredLocal,
      ));
    }
    if (selection.externalInstances.length > 0) {
      resolutions.push(await this.#resolveExternalPackage(
        externalSpecifier,
        packageName,
        owner,
        bareLookupDirectory,
        selection.externalInstances,
        useTypesCondition,
        moduleKind,
        environmentsOf(dependency),
      ));
    }
    // A published package leads nowhere in the workspace.
    const unlocated = mergeUnlocatedTargets(resolutions.flatMap((resolution) => resolution.unlocated ?? []));
    if (resolutions.length === 1) {
      const resolution = resolutions[0]!;
      if (resolution.targets.length === 0) {
        return {
          ...resolution,
          unlocated,
          reason: unresolvedReason(resolution.reason, selectionReason),
        };
      }
      const inspectedExternalExact = selection.workspacePackages.length === 0
        && resolution.precision === "exact"
        && resolution.targets.every((target) => target.kind === "external_package");
      const precision = inspectedExternalExact
        ? "exact"
        : selection.precision === "overapprox" || resolution.precision === "overapprox"
        ? "overapprox"
        : selection.precision === "heuristic" || resolution.precision === "heuristic" ? "heuristic" : "exact";
      return {
        ...resolution,
        unlocated,
        precision,
        reason: LOCKFILE_IMPORTER_REASONS.has(selectionReason) || (isUnlisted && !inspectedExternalExact)
          ? [selectionReason, resolution.reason].filter(Boolean).join(",")
          : resolution.reason ?? (inspectedExternalExact ? null : selectionReason),
      };
    }

    const targets = resolutions.flatMap((resolution) => resolution.targets);
    const reasons = [...new Set([
      selectionReason,
      ...resolutions.map((resolution) => resolution.reason),
    ].filter((reason): reason is string => reason !== null))].sort(compareUtf8);
    if (targets.length === 0) {
      return { status: "unresolved", precision: "heuristic", targets: [], reason: unresolvedReason(...reasons), unlocated };
    }
    const targetConditions = resolutions.flatMap(targetConditionsOf);
    const conditions = resolutions
      .filter((resolution) => resolution.targets.length > 0)
      .map((resolution) => resolution.condition ?? canonicalizeCondition({
        op: "any",
        conditions: resolution.targetConditions ?? resolution.targets.map(() => WEB_CONDITION),
      }));
    return {
      status: "candidates",
      precision: "overapprox",
      mayHaveOtherTargets: resolutions.some(({ mayHaveOtherTargets }) => mayHaveOtherTargets),
      targets,
      targetConditions,
      reason: reasons.join(",") || "workspace_and_external_package_candidates",
      unlocated,
      ...(conditions.length > 0 ? { condition: canonicalizeCondition({ op: "any", conditions }) } : {}),
    };
  }
}

function leadsToFileOrBuiltin({ targets }: Resolution): boolean {
  return targets.some((target) => target.kind === "file" || (target.kind === "external_package" && target.version === "builtin"));
}

/** `uncertainty` says why the files are not certain to be the target. */
function resolutionOfFiles(files: readonly string[], uncertainty: string | null): Resolution {
  return {
    ...(uncertainty === null ? { status: "resolved", precision: "exact" } : { status: "candidates", precision: "overapprox" }),
    targets: files.map((absolutePath) => ({ kind: "file", absolutePath })),
    reason: uncertainty,
  };
}

function resolutionOfAlias({ files, uncertainty, needsModuleSuffix }: ProjectAliasLookup): Resolution {
  return {
    ...resolutionOfFiles(files, uncertainty),
    needsModuleSuffix,
    ...(uncertainty === UNKNOWN_CONFIG_REASON ? { mayHaveOtherTargets: true, unlocated: UNKNOWN_TARGETS } : {}),
  };
}

/** The outcome of an import where no path alias applies. */
interface OrdinaryResolution {
  resolution: Resolution;
  /** Whether it leads to a file, a builtin or an installed package, not to a guess from the name. */
  isLocated: boolean;
}

function conditionedTargetsOf({ targets, targetConditions, condition = WEB_CONDITION }: Resolution): Array<{ target: ResolvedTarget; condition: Condition }> {
  return targets.map((target, index) => ({ target, condition: targetConditions?.[index] ?? condition }));
}

/** Whether the projects agree when the alias and ordinary resolution lead to one target. */
function isExactInEveryProject({ uncertainty }: ProjectAliasLookup, ordinary: Resolution): boolean {
  return ordinary.precision === "exact" && uncertainty === DIFFERING_PROJECTS_REASON;
}

/**
 * Adds what the import means in the projects that find no file through the
 * alias. `isKnown` is `false` for a package that is only a guess from the name.
 */
function withOrdinaryTargets(aliases: ProjectAliasLookup, ofAlias: Resolution, resolution: Resolution, isKnown: boolean): Resolution {
  if (!isKnown || resolution.targets.length === 0) return { ...ofAlias, mayHaveOtherTargets: true };
  return mergedTargets(aliases, ofAlias, resolution);
}

/** Whether the `imports` of a package.json lead a `#` specifier to more than a guess from the name of a package. */
function leadsToListedImport(specifier: string, resolution: Resolution): boolean {
  return specifier.startsWith("#") && (resolution.targets.length === 0 || leadsToListedPackage(resolution));
}

/** Whether the resolution leads to an entry of a package that no file provides, for example before a build. */
function leadsToMissingFile({ unlocated }: Resolution): boolean {
  return unlocated !== undefined && unlocated.packages.length > 0;
}

/** Adds what the import means in a build that does not find the suffixed file of the alias, if it leads somewhere there. */
function withTargetsOfOtherPlatforms(aliases: ProjectAliasLookup, resolution: Resolution, isKnown: boolean): Resolution {
  const ofAlias = resolutionOfAlias(aliases);
  if (!isKnown) return ofAlias;
  const unlocated = [ofAlias, resolution].flatMap((outcome) => outcome.unlocated ?? []);
  const union = unionOfTargets([ofAlias, resolution]);
  const hasOtherTarget = union.targets.length > ofAlias.targets.length || leadsToMissingFile(resolution);
  if (!hasOtherTarget) return withUnlocated(ofAlias, unlocated);
  return withUnlocated({ ...mergedCandidates(aliases, union), mayHaveOtherTargets: [ofAlias, resolution].some(isOpen) }, unlocated);
}

function mergedCandidates(aliases: ProjectAliasLookup, union: Pick<Resolution, "targets" | "targetConditions" | "condition">): Resolution {
  return { ...resolutionOfAlias({ ...aliases, uncertainty: aliases.uncertainty ?? SEVERAL_FILES_REASON }), ...union };
}

/** Whether the resolution may lead to more than the files that it lists. */
function isOpen({ targets, precision, mayHaveOtherTargets }: Resolution): boolean {
  return precision === "heuristic" || mayHaveOtherTargets === true || targets.some(({ kind }) => kind !== "file");
}

/** Each target once in a canonical order, under any condition of the resolutions that lead to it. */
function unionOfTargets(resolutions: readonly Resolution[]): Required<Pick<Resolution, "targets" | "targetConditions" | "condition">> {
  const entries = [...Map.groupBy(resolutions.flatMap(conditionedTargetsOf), ({ target }) => resolvedTargetKey(target))]
    .sort(([left], [right]) => compareUtf8(left, right))
    .map(([, group]) => group);
  const targetConditions = entries.map((group) => aggregateConditions(group.map(({ condition }) => condition)));
  return { targets: entries.map(([entry]) => entry!.target), targetConditions, condition: aggregateConditions(targetConditions) };
}

function mergedTargets(aliases: ProjectAliasLookup, ofAlias: Resolution, resolution: Resolution): Resolution {
  const union = unionOfTargets([ofAlias, resolution]);
  if (union.targets.length === 1 && isExactInEveryProject(aliases, resolution)) return resolution;
  return {
    ...ofAlias,
    ...union,
    mayHaveOtherTargets: union.targets.length === 1 || [ofAlias, resolution].some(isOpen),
  };
}

/** The one file that all resolutions prove. */
function sharedExactFile(resolutions: readonly Resolution[]): string | null {
  const files = new Set(resolutions.map(({ status, targets: [target] }) => (
    status === "resolved" && target?.kind === "file" ? target.absolutePath : null
  )));
  return files.size === 1 ? [...files][0]! : null;
}

function withUnlocated(resolution: Resolution, unlocated: readonly UnlocatedTargets[]): Resolution {
  return unlocated.length === 0 ? resolution : { ...resolution, unlocated: mergeUnlocatedTargets(unlocated) };
}

/** Of outcomes with the same targets, one that says that there may be others. */
function mostOpen(outcomes: readonly Resolution[]): Resolution {
  return outcomes.find(({ mayHaveOtherTargets }) => mayHaveOtherTargets) ?? outcomes[0]!;
}

/** Combines what a reference means under each set of custom conditions that may apply. */
function mergeConditionSets(outcomes: readonly Resolution[]): Resolution {
  const keys = outcomes.map(({ targets }) => JSON.stringify(targets.map(resolvedTargetKey)));
  const unlocated = outcomes.flatMap((outcome) => outcome.unlocated ?? []);
  if (new Set(keys).size === 1) return withUnlocated(mostOpen(outcomes), unlocated);
  const found = outcomes.filter(({ targets }) => targets.length > 0);
  const reasons = found.flatMap(({ precision, reason }) => precision === "exact" ? [] : reason ?? []);
  const guessesFile = found.some(({ precision, targets }) => precision === "heuristic" && targets.some(({ kind }) => kind === "file"));
  return {
    ...unionOfTargets(found),
    status: "candidates",
    precision: guessesFile ? "heuristic" : "overapprox",
    reason: [...new Set(["custom_conditions_uncertain", ...reasons])].sort(compareUtf8).join(","),
    mayHaveOtherTargets: found.length < outcomes.length || found.some(isOpen),
    needsModuleSuffix: found.some(({ needsModuleSuffix }) => needsModuleSuffix),
    unlocated: mergeUnlocatedTargets(unlocated),
  };
}

/** One entry per package, in a canonical order. */
function mergeUnlocatedTargets(searches: readonly UnlocatedTargets[]): UnlocatedTargets {
  return {
    packages: [...Map.groupBy(searches.flatMap((search) => search.packages), (entry) => entry.package)]
      .sort(([left], [right]) => compareById(left, right))
      .map(([record, group]) => ({
        package: record,
        missingPaths: [...new Set(group.flatMap((entry) => entry.missingPaths))].sort(compareUtf8),
      })),
    files: [...new Set(searches.flatMap((search) => search.files))].sort(compareUtf8),
    complete: searches.every((search) => search.complete),
  };
}

/** A module the host runtime or Node.js supplies; the scanner keys it by locator. */
function builtinResolution(locator: string): Resolution {
  return { status: "external", precision: "exact", targets: [{ kind: "external_package", name: locator, version: "builtin", locator }], reason: null };
}

/**
 * Issues reported per list. A list records one more so a dropped issue is
 * reported as truncation.
 */
export const MAX_EXTERNAL_DECLARATION_ISSUES = 128;

/**
 * Issue specifiers are cut to this length to keep diagnostic lines bounded;
 * a surrogate pair split by the cut becomes U+FFFD.
 */
export const MAX_ISSUE_SPECIFIER_LENGTH = 512;

function repositoryPath(root: string, file: string): string {
  return normalizeRelative(path.relative(root, file));
}
