import path from "node:path";
import {
  type Checker,
  SymbolFlags,
  type Symbol as CompilerSymbol,
} from "typescript/unstable/async";
import {
  type CallExpression,
  type Expression,
  type Identifier,
  type ImportAttributes,
  type ImportDeclaration,
  type ImportEqualsDeclaration,
  type MetaProperty,
  type NewExpression,
  type Node,
  type SourceFile,
  SyntaxKind,
  type TaggedTemplateExpression,
} from "typescript/unstable/ast";
import type {
  TypeScriptRawDefinitionEndpoint,
  TypeScriptSemanticIssue,
} from "./typescript-semantic";
import { contentHash } from "./ids";
import { IMPORT_CALL_PHASES } from "./imports";
import type { Condition } from "./types";

export const MAX_AST_NODES = 1_000_000;
export const MAX_AST_DEPTH = 512;
export const MAX_SITES = 250_000;
export const MAX_MODULE_EXPORT_BINDINGS = 250_000;
export const MAX_EXPORTS_PER_MODULE = 4_096;
export const MAX_SYMBOL_DECLARATIONS = 4_096;
const MAX_TYPECHECKER_QUERIES = 1_000_000;
export const MAX_SPECIFIER_CHARS = 2_048;
export const MAX_CONDITION_DEPTH = 64;
export const MAX_CONDITION_NODES = 65_536;
export const MAX_CONDITION_VALUES = 4_096;
export const MAX_EXPORT_PATH_DEPTH = 64;
/** UTF-16 code units of an imported or local binding name. */
export const MAX_BINDING_NAME_CHARS = 512;

export const TYPESCRIPT_CLOSED_LOCAL_CALL_FLOW_ALGORITHM = "typescript-closed-local-call-flow-v1";
export const TYPESCRIPT_CLOSED_LOCAL_FRESH_INSTANCE_FLOW_ALGORITHM = "typescript-closed-local-fresh-instance-flow-v1";

export type TypeScriptRawDependencySiteKind = "web_import" | "web_reexport" | "type_use";
export type TypeScriptRawDependencyEdgeKind = "imports" | "reexports" | "type_uses";
export type TypeScriptRawDependencyStatus = "resolved" | "candidates" | "external" | "unresolved";
export type TypeScriptRawDependencyPrecision = "exact" | "overapprox" | "heuristic";
export type TypeScriptResolutionMode = "import" | "require";
export type TypeScriptBindingKind = "default" | "named" | "namespace" | "import_equals";
export type TypeScriptRawCallKind = "function" | "method" | "constructor" | "tagged_template";
export type TypeScriptRawCallDispatch =
  | "direct"
  | "static"
  | "private"
  | "fresh_instance"
  | "super"
  | "external"
  | "dynamic"
  | "open";

export type TypeScriptRawDependencyTarget =
  | { kind: "definition"; key: string }
  | { kind: "file"; relativePath: string }
  | { kind: "external"; locator: string; displayName: string }
  | { kind: "unknown" };

export type TypeScriptRawCallSource = Extract<TypeScriptRawDefinitionEndpoint, { kind: "definition" }>
  | { kind: "module_initializer"; relativePath: string };

export interface TypeScriptRawDependencyEvidence {
  relativePath: string;
  startOffset: number;
  endOffset: number;
  detail: string;
  occurrenceKind: string;
  targetBasis: "canonical_definition" | "repository_module" | "external_boundary" | "unresolved";
}

export interface TypeScriptRawDependencySite {
  key: string;
  kind: TypeScriptRawDependencySiteKind;
  edgeKind: TypeScriptRawDependencyEdgeKind;
  source: TypeScriptRawDefinitionEndpoint;
  specifier: string;
  moduleSpecifier: string | null;
  importedName: string | null;
  /**
   * Local binding introduced by a direct import binding occurrence
   * (`default_import`, `named_import`, `namespace_import`, `import_equals`);
   * null for every other occurrence.
   */
  localName: string | null;
  /** Canonical module export path used only for scanner-side proof correlation. */
  exportPath: string[] | null;
  /** Explicit TypeScript `resolution-mode`, if the occurrence declared one. */
  resolutionMode: TypeScriptResolutionMode | null;
  /** Internal source-span proof for an explicit resolution-mode attribute. */
  resolutionModeProof: {
    keyStartOffset: number;
    keyEndOffset: number;
    valueStartOffset: number;
    valueEndOffset: number;
  } | null;
  /** Internal provenance marker; never emitted as public protocol evidence. */
  bindingKind: TypeScriptBindingKind | null;
  /**
   * Internal import-binding correlation proof. The declaration span identifies
   * the canonical import site while the reference span identifies the
   * left-most alias used by this occurrence. Import-equals uses this proof to
   * retain its implicit `require` phase. It is never public protocol evidence.
   */
  bindingOrigin: {
    siteKey: string;
    declarationStartOffset: number;
    declarationEndOffset: number;
    scopeStartOffset: number;
    scopeEndOffset: number;
    referenceStartOffset: number;
    referenceEndOffset: number;
  } | null;
  /** Lexical SourceFile/ModuleBlock scope for a direct import binding site. */
  bindingScope: { startOffset: number; endOffset: number } | null;
  typeOnly: boolean;
  status: TypeScriptRawDependencyStatus;
  precision: TypeScriptRawDependencyPrecision;
  reason: string | null;
  condition: Condition;
  targets: TypeScriptRawDependencyTarget[];
  /** Per-target conditions, aligned with the canonical target order. */
  targetConditions: Condition[];
  evidence: TypeScriptRawDependencyEvidence;
}

export interface TypeScriptRawCallSite {
  key: string;
  source: TypeScriptRawCallSource;
  specifier: string;
  callKind: TypeScriptRawCallKind;
  dispatch: TypeScriptRawCallDispatch;
  moduleSpecifier: string | null;
  status: TypeScriptRawDependencyStatus;
  precision: TypeScriptRawDependencyPrecision;
  reason: string | null;
  /** Required for closed candidate calls; never emitted for exact/fallback calls. */
  algorithm: string | null;
  condition: Condition;
  targets: TypeScriptRawDependencyTarget[];
  targetConditions: Condition[];
  evidence: TypeScriptRawDependencyEvidence;
}

export interface TypeScriptRawDependencyDelta {
  sites: TypeScriptRawDependencySite[];
  calls: TypeScriptRawCallSite[];
  moduleExports: TypeScriptRawModuleExport[];
  /** The specifiers that a declaration such as `declare module "*.txt"` gives a type. */
  ambientSpecifiers?: ReadonlySet<string>;
  issues: TypeScriptSemanticIssue[];
  typeCheckerQueries: number;
}

/** Internal TypeChecker proof used only to constrain scanner-side module resolution. */
export interface TypeScriptRawModuleExport {
  relativePath: string;
  /** Empty only for the canonical root assigned by `export =`. */
  exportPath: string[];
  definitionKeys: string[];
}

export interface TypeCheckerQuerySession {
  readonly verifyCorrelation: boolean;
  readonly symbolByNode: WeakMap<Node, CompilerSymbol | undefined>;
  readonly unknownSymbolById: Map<number, boolean>;
  readonly validatedAliasBindings: WeakSet<Node>;
}

export interface QueryCounter {
  value: number;
  prior: number;
  session?: TypeCheckerQuerySession;
  /** Filled while dependencies are read. */
  ambientSpecifiers?: Set<string>;
}

export function createTypeCheckerQuerySession(verifyCorrelation: boolean): TypeCheckerQuerySession {
  return {
    verifyCorrelation,
    symbolByNode: new WeakMap(),
    unknownSymbolById: new Map(),
    validatedAliasBindings: new WeakSet(),
  };
}

export interface ResolutionModeDirective {
  mode: TypeScriptResolutionMode | null;
  error: string | null;
  proof?: NonNullable<TypeScriptRawDependencySite["resolutionModeProof"]>;
}

export const NO_RESOLUTION_MODE: ResolutionModeDirective = Object.freeze({ mode: null, error: null });

export class DependencyContractError extends Error {}

export function compareStrings(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function hasUnpairedSurrogate(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) return true;
  }
  return false;
}

/** Cuts a text to a limit. Half of a surrogate pair left at the cut becomes U+FFFD. */
export function boundedSpecifier(text: string, maxChars = MAX_SPECIFIER_CHARS): string {
  return text.slice(0, maxChars).toWellFormed();
}

/**
 * The form of a name that the graph records. A name over the limit ends in a digest of the whole name instead,
 * so that names that start alike, such as two `data:` URLs or `[…].join` and `[…].map`, stay apart.
 * The raw delta keeps whole names, because only those lead to a module.
 */
export function recordedName(text: string): string {
  if (text.length <= MAX_SPECIFIER_CHARS) return text.toWellFormed();
  const digest = `…${contentHash(text)}`;
  return `${boundedSpecifier(text, MAX_SPECIFIER_CHARS - digest.length)}${digest}`;
}

export function isCanonicalRelativePath(value: string): boolean {
  return value.length > 0
    && !hasUnpairedSurrogate(value)
    && !value.startsWith("/")
    && !/^[A-Za-z]:/u.test(value)
    && !value.includes("\\")
    && !value.includes("\0")
    && !value.split("/").some((part) => part === "" || part === "." || part === "..");
}

export function compilerPathKey(value: string): string {
  const normalized = path.normalize(path.resolve(value));
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

export function nodeStart(node: Node, sourceFile: SourceFile): number {
  const value = node.getStart(sourceFile);
  if (!Number.isSafeInteger(value) || value < 0 || value > sourceFile.text.length) {
    throw new DependencyContractError("dependency AST start offset is outside its confined source");
  }
  return value;
}

export function nodeEnd(node: Node, sourceFile: SourceFile): number {
  const value = node.getEnd();
  if (!Number.isSafeInteger(value) || value < 0 || value > sourceFile.text.length) {
    throw new DependencyContractError("dependency AST end offset is outside its confined source");
  }
  return value;
}

export function nodeSpan(
  node: Node,
  sourceFile: SourceFile,
  allowEmpty = false,
): { startOffset: number; endOffset: number } {
  const startOffset = nodeStart(node, sourceFile);
  const endOffset = nodeEnd(node, sourceFile);
  if (endOffset < startOffset || (!allowEmpty && endOffset === startOffset)) {
    throw new DependencyContractError("dependency AST span is empty or reversed");
  }
  return { startOffset, endOffset };
}

export function bindingScopeSpan(binding: Node): { startOffset: number; endOffset: number } {
  const sourceFile = binding.getSourceFile();
  let scope: Node = sourceFile;
  for (let current = binding.parent; current !== undefined; current = current.parent) {
    if (current.kind === SyntaxKind.SourceFile || current.kind === SyntaxKind.ModuleBlock) {
      scope = current;
      break;
    }
  }
  return scope.kind === SyntaxKind.SourceFile
    ? { startOffset: 0, endOffset: sourceFile.text.length }
    : nodeSpan(scope, sourceFile, true);
}

export function childTraversalKey(node: Node, sourceFile: SourceFile): string {
  const { startOffset, endOffset } = nodeSpan(node, sourceFile, true);
  return `${node.kind}\0${startOffset}\0${endOffset}`;
}

export function beginQuery(counter: QueryCounter): void {
  if (counter.prior + counter.value >= MAX_TYPECHECKER_QUERIES) {
    throw new DependencyContractError("TypeChecker scan-wide query limit exceeded");
  }
  counter.value += 1;
}

const BINDING_PARENT_KINDS = new Set<SyntaxKind>([
  SyntaxKind.ImportSpecifier,
  SyntaxKind.ImportClause,
  SyntaxKind.NamespaceImport,
  SyntaxKind.ImportEqualsDeclaration,
  SyntaxKind.ExportSpecifier,
  SyntaxKind.NamespaceExport,
]);

export async function isUnknownSymbolCached(
  checker: Checker,
  symbol: CompilerSymbol,
  counter: QueryCounter,
): Promise<boolean> {
  const cache = counter.session?.unknownSymbolById;
  const cached = cache?.get(symbol.id);
  if (cached !== undefined) return cached;
  beginQuery(counter);
  const unknown = await checker.isUnknownSymbol(symbol);
  cache?.set(symbol.id, unknown);
  return unknown;
}

async function fetchSymbolUnchecked(
  checker: Checker,
  node: Node,
  counter: QueryCounter,
  session: TypeCheckerQuerySession,
): Promise<CompilerSymbol | undefined> {
  if (session.symbolByNode.has(node)) return session.symbolByNode.get(node);
  beginQuery(counter);
  const raw = await checker.getSymbolAtLocation(node);
  const resolved = raw !== undefined && await isUnknownSymbolCached(checker, raw, counter) ? undefined : raw;
  session.symbolByNode.set(node, resolved);
  return resolved;
}

export async function querySymbol(
  checker: Checker,
  node: Node,
  counter: QueryCounter,
  purpose: string,
  allowReferencedAliasBinding = false,
): Promise<CompilerSymbol | undefined> {
  const session = counter.session;
  let symbol: CompilerSymbol | undefined;
  if (session !== undefined && !session.verifyCorrelation) {
    symbol = await fetchSymbolUnchecked(checker, node, counter, session);
  } else {
    beginQuery(counter);
    const batch = await checker.getSymbolAtLocation([node]);
    if (!Array.isArray(batch) || batch.length !== 1) {
      throw new DependencyContractError(`${purpose} symbol batch cardinality mismatch`);
    }
    beginQuery(counter);
    const singleton = await checker.getSymbolAtLocation(node);
    if (batch[0]?.id !== singleton?.id) {
      throw new DependencyContractError(`${purpose} symbol response correlation mismatch`);
    }
    symbol = batch[0];
    if (symbol !== undefined) {
      beginQuery(counter);
      if (await checker.isUnknownSymbol(symbol)) return undefined;
    }
  }
  if (symbol !== undefined && node.kind === SyntaxKind.Identifier) {
    const requested = (node as Identifier).text;
    // The default export of JSON, and of a module with `export =`, is the module itself.
    if (symbol.name !== requested && !(requested === "default" && symbol.name === "export=")) {
      throw new DependencyContractError(`${purpose} symbol name did not match its requested identifier`);
    }
    const bindingParent = BINDING_PARENT_KINDS.has(node.parent.kind);
    if (
      (symbol.flags & SymbolFlags.Alias) !== 0
      && bindingParent
      && !allowReferencedAliasBinding
      && !session?.validatedAliasBindings.has(node)
    ) {
      const source = node.getSourceFile();
      const { startOffset: start, endOffset: end } = nodeSpan(node, source);
      let declaredAtRequest = false;
      for (const declaration of symbol.declarations.slice(0, MAX_SYMBOL_DECLARATIONS)) {
        if (compilerPathKey(String(declaration.path)) !== compilerPathKey(String(source.path))) continue;
        beginQuery(counter);
        const resolved = await declaration.resolve();
        if (resolved === undefined) continue;
        const { startOffset: resolvedStart, endOffset: resolvedEnd } = nodeSpan(resolved, source);
        if (resolvedStart <= start && resolvedEnd >= end) declaredAtRequest = true;
      }
      if (!declaredAtRequest) {
        throw new DependencyContractError(`${purpose} alias symbol did not declare its requested binding`);
      }
      session?.validatedAliasBindings.add(node);
    }
  }
  return symbol;
}

export function terminalIdentifier(node: Node): Identifier | null {
  if (node.kind === SyntaxKind.Identifier) return node as Identifier;
  if (node.kind === SyntaxKind.QualifiedName) {
    return (node as Node & { readonly right: Identifier }).right;
  }
  if (node.kind === SyntaxKind.PropertyAccessExpression) {
    return (node as Node & { readonly name: Identifier }).name;
  }
  return null;
}

function bindingNameMatches(node: Node | undefined, name: string): boolean {
  if (node === undefined) return false;
  if (node.kind === SyntaxKind.Identifier) return (node as Identifier).text === name;
  if (node.kind !== SyntaxKind.ObjectBindingPattern && node.kind !== SyntaxKind.ArrayBindingPattern) return false;
  let matched = false;
  node.forEachChild((child) => {
    if (bindingNameMatches(child, name)) matched = true;
    return undefined;
  });
  return matched;
}

const VALUE_SCOPE_DECLARATIONS = new Set<SyntaxKind>([
  SyntaxKind.FunctionDeclaration,
  SyntaxKind.ClassDeclaration,
  SyntaxKind.EnumDeclaration,
  SyntaxKind.ModuleDeclaration,
]);

const TYPE_ONLY_SCOPE_DECLARATIONS = new Set<SyntaxKind>([
  SyntaxKind.InterfaceDeclaration,
  SyntaxKind.TypeAliasDeclaration,
]);

interface ScopeDeclarations {
  value: Set<string>;
  anyNamespace: Set<string>;
}

const scopeDeclarationsCache = new WeakMap<Node, ScopeDeclarations>();

function isBindingPatternKind(kind: SyntaxKind): boolean {
  return kind === SyntaxKind.ObjectBindingPattern || kind === SyntaxKind.ArrayBindingPattern;
}

function collectBindingNames(node: Node | undefined, target: Set<string>, alsoTarget?: Set<string>): void {
  if (node === undefined) return;
  if (node.kind === SyntaxKind.Identifier) {
    const text = (node as Identifier).text;
    target.add(text);
    alsoTarget?.add(text);
    return;
  }
  if (!isBindingPatternKind(node.kind)) return;
  node.forEachChild((child) => {
    collectBindingNames(child, target, alsoTarget);
    return undefined;
  });
}

function addNamedImportValueNames(
  elements: readonly { readonly isTypeOnly: boolean; readonly name: Identifier }[],
  valueNames: Set<string>,
): void {
  for (const element of elements) {
    if (!element.isTypeOnly) valueNames.add(element.name.text);
  }
}

function recordNamedBindingScopeNames(
  namedBindings: NonNullable<ImportDeclaration["importClause"]>["namedBindings"],
  valueNames: Set<string>,
): void {
  if (namedBindings === undefined) return;
  if (namedBindings.kind === SyntaxKind.NamespaceImport) valueNames.add(namedBindings.name.text);
  else if (namedBindings.kind === SyntaxKind.NamedImports) addNamedImportValueNames(namedBindings.elements, valueNames);
}

function recordImportScopeNames(declaration: ImportDeclaration, valueNames: Set<string>): void {
  const clause = declaration.importClause;
  if (clause === undefined || clause.phaseModifier === SyntaxKind.TypeKeyword) return;
  if (clause.name !== undefined) valueNames.add(clause.name.text);
  recordNamedBindingScopeNames(clause.namedBindings, valueNames);
}

function recordImportEqualsScopeNames(declaration: ImportEqualsDeclaration, valueNames: Set<string>): void {
  if (!declaration.isTypeOnly) valueNames.add(declaration.name.text);
}

function recordVariableScopeNames(node: Node, scope: ScopeDeclarations): void {
  const declarations = (node as Node & {
    readonly declarationList: { readonly declarations: readonly { readonly name: Node }[] };
  }).declarationList.declarations;
  for (const declaration of declarations) {
    collectBindingNames(declaration.name, scope.value, scope.anyNamespace);
  }
}

function recordNamedDeclarationScopeNames(child: Node, scope: ScopeDeclarations): void {
  const name = (child as Node & { readonly name?: Node }).name;
  if (VALUE_SCOPE_DECLARATIONS.has(child.kind)) collectBindingNames(name, scope.value, scope.anyNamespace);
  else if (TYPE_ONLY_SCOPE_DECLARATIONS.has(child.kind)) collectBindingNames(name, scope.anyNamespace);
}

function recordDirectScopeDeclaration(child: Node, scope: ScopeDeclarations): void {
  if (child.kind === SyntaxKind.ImportDeclaration) {
    recordImportScopeNames(child as ImportDeclaration, scope.value);
  } else if (child.kind === SyntaxKind.ImportEqualsDeclaration) {
    recordImportEqualsScopeNames(child as ImportEqualsDeclaration, scope.value);
  } else if (child.kind === SyntaxKind.VariableStatement) {
    recordVariableScopeNames(child, scope);
  } else {
    recordNamedDeclarationScopeNames(child, scope);
  }
}

function scopeDeclarationsFor(container: Node): ScopeDeclarations {
  const cached = scopeDeclarationsCache.get(container);
  if (cached !== undefined) return cached;
  const scope: ScopeDeclarations = { value: new Set(), anyNamespace: new Set() };
  container.forEachChild((child) => {
    recordDirectScopeDeclaration(child, scope);
    return undefined;
  });
  scopeDeclarationsCache.set(container, scope);
  return scope;
}

export function isLexicallyShadowedBinding(node: Node, name: string, valueNamespaceOnly = false): boolean {
  let current: Node | undefined = node.parent;
  for (let depth = 0; current !== undefined && depth < MAX_AST_DEPTH; depth += 1, current = current.parent) {
    if (
      (current.kind === SyntaxKind.FunctionExpression || current.kind === SyntaxKind.ClassExpression)
      && bindingNameMatches((current as Node & { readonly name?: Node }).name, name)
    ) return true;
    const parameters = (current as Node & {
      readonly typeParameters?: readonly { readonly name: Identifier }[];
    }).typeParameters;
    if (!valueNamespaceOnly && parameters?.some((parameter) => parameter.name.text === name)) return true;
    const valueParameters = (current as Node & {
      readonly parameters?: readonly { readonly name: Node }[];
    }).parameters;
    if (valueParameters?.some((parameter) => bindingNameMatches(parameter.name, name))) return true;
    if (
      current.kind === SyntaxKind.Block
      || current.kind === SyntaxKind.ModuleBlock
      || current.kind === SyntaxKind.SourceFile
    ) {
      const scope = scopeDeclarationsFor(current);
      if ((valueNamespaceOnly ? scope.value : scope.anyNamespace).has(name)) return true;
    }
    if (current.kind === SyntaxKind.CatchClause) {
      const declaration = (current as Node & {
        readonly variableDeclaration?: { readonly name: Node };
      }).variableDeclaration;
      if (bindingNameMatches(declaration?.name, name)) return true;
    }
  }
  return false;
}

export async function isAmbientRequireSymbol(symbol: CompilerSymbol, counter: QueryCounter): Promise<boolean> {
  if ((symbol.flags & SymbolFlags.Alias) !== 0) return false;
  if (symbol.declarations.length === 0) return false;
  if (symbol.declarations.length > MAX_SYMBOL_DECLARATIONS) {
    throw new DependencyContractError("require callee declaration limit exceeded");
  }
  let sawDeclaration = false;
  for (const declaration of symbol.declarations) {
    beginQuery(counter);
    const resolved = await declaration.resolve();
    if (resolved === undefined) return false;
    sawDeclaration = true;
    const modifiers = (resolved as Node & { readonly modifiers?: readonly Node[] }).modifiers ?? [];
    if (
      !resolved.getSourceFile().isDeclarationFile
      && !modifiers.some((modifier) => modifier.kind === SyntaxKind.DeclareKeyword)
    ) return false;
  }
  return sawDeclaration;
}

export function stringLiteralText(node: Node | undefined): string | null {
  if (node?.kind !== SyntaxKind.StringLiteral && node?.kind !== SyntaxKind.NoSubstitutionTemplateLiteral) {
    return null;
  }
  return (node as Node & { readonly text: string }).text;
}

function importAttributeName(node: Node): string | null {
  if (node.kind !== SyntaxKind.Identifier && node.kind !== SyntaxKind.StringLiteral) return null;
  return (node as Node & { readonly text: string }).text;
}

/**
 * Read only the standardized static `resolution-mode` attribute. The native
 * parser may recover duplicate or non-literal attributes, so those shapes are
 * kept as explicit unresolved occurrences instead of silently defaulting to
 * ESM resolution.
 */
export function resolutionModeDirective(
  attributes: ImportAttributes | undefined,
  exclusivelyTypeOnly = false,
): ResolutionModeDirective {
  if (attributes === undefined) return NO_RESOLUTION_MODE;
  const matches = attributes.attributes.filter((attribute) => importAttributeName(attribute.name) === "resolution-mode");
  if (matches.length === 0) {
    return exclusivelyTypeOnly
      ? { mode: null, error: "resolution_mode_attribute_required" }
      : NO_RESOLUTION_MODE;
  }
  if (matches.length !== 1) return { mode: null, error: "duplicate_resolution_mode" };
  if (attributes.attributes.length !== 1) return { mode: null, error: "resolution_mode_requires_single_attribute" };
  const match = matches[0]!;
  const value = stringLiteralText(match.value);
  const sourceFile = match.getSourceFile();
  const keySpan = nodeSpan(match.name, sourceFile);
  const valueSpan = nodeSpan(match.value, sourceFile);
  return value === "import" || value === "require"
    ? {
      mode: value,
      error: null,
      proof: {
        keyStartOffset: keySpan.startOffset,
        keyEndOffset: keySpan.endOffset,
        valueStartOffset: valueSpan.startOffset,
        valueEndOffset: valueSpan.endOffset,
      },
    }
    : { mode: null, error: "invalid_resolution_mode" };
}

export function resolutionModeForOccurrence(
  directive: ResolutionModeDirective,
  typeOnly: boolean,
): ResolutionModeDirective {
  return directive.mode !== null && !typeOnly
    ? { mode: null, error: "resolution_mode_requires_type_only" }
    : directive;
}

export function siteKey(
  source: TypeScriptRawDefinitionEndpoint | TypeScriptRawCallSource,
  kind: TypeScriptRawDependencySiteKind | "call",
  relativePath: string,
  startOffset: number,
  endOffset: number,
): string {
  return `site:${JSON.stringify([source, kind, relativePath, startOffset, endOffset])}`;
}

export function targetSortKey(target: TypeScriptRawDependencyTarget): string {
  switch (target.kind) {
    case "definition": return `definition:${target.key}`;
    case "file": return `file:${target.relativePath}`;
    case "external": return `external:${target.locator}:${target.displayName}`;
    case "unknown": return "unknown";
  }
}

export function basisForTargets(
  targets: readonly TypeScriptRawDependencyTarget[],
): TypeScriptRawDependencyEvidence["targetBasis"] {
  if (targets.some((target) => target.kind === "definition")) return "canonical_definition";
  if (targets.some((target) => target.kind === "file")) return "repository_module";
  if (targets.some((target) => target.kind === "external")) return "external_boundary";
  return "unresolved";
}

export function transparentCallExpression(expression: Expression): Expression {
  let current = expression;
  for (let depth = 0; depth < MAX_AST_DEPTH; depth += 1) {
    if (![
      SyntaxKind.ParenthesizedExpression,
      SyntaxKind.NonNullExpression,
      SyntaxKind.AsExpression,
      SyntaxKind.TypeAssertionExpression,
      SyntaxKind.SatisfiesExpression,
    ].includes(current.kind)) return current;
    current = (current as Expression & { readonly expression: Expression }).expression;
  }
  throw new DependencyContractError("call callee wrapper depth limit exceeded");
}

export function callCallee(node: CallExpression | NewExpression | TaggedTemplateExpression): Expression {
  return node.kind === SyntaxKind.TaggedTemplateExpression
    ? (node as TaggedTemplateExpression).tag
    : (node as CallExpression | NewExpression).expression;
}

export function callOccurrenceKind(node: CallExpression | NewExpression | TaggedTemplateExpression): string {
  switch (node.kind) {
    case SyntaxKind.CallExpression: return "call_expression";
    case SyntaxKind.NewExpression: return "new_expression";
    case SyntaxKind.TaggedTemplateExpression: return "tagged_template";
    default: throw new DependencyContractError("unsupported call-like occurrence");
  }
}

export function calleeText(
  node: CallExpression | NewExpression | TaggedTemplateExpression,
  sourceFile: SourceFile,
): string {
  return callCallee(node).getText(sourceFile) || "<call>";
}

export function callSpecifier(
  node: CallExpression | NewExpression | TaggedTemplateExpression,
  sourceFile: SourceFile,
): string {
  return boundedSpecifier(calleeText(node, sourceFile));
}

export function hasModifier(node: Node, kind: SyntaxKind): boolean {
  const modifiers = (node as Node & { readonly modifiers?: readonly Node[] }).modifiers;
  return modifiers?.some((modifier) => modifier.kind === kind) ?? false;
}

/**
 * Whether a call loads a module through `import(...)`, `import.defer(...)`, or
 * `import.source(...)`. The compiler panics when it is asked for the symbol of
 * the last two callees, so callers must check this before any symbol query.
 */
export function isImportCallee(callee: Node): boolean {
  if (callee.kind === SyntaxKind.ImportKeyword) return true;
  if (callee.kind !== SyntaxKind.MetaProperty) return false;
  const { keywordToken, name } = callee as MetaProperty;
  return keywordToken === SyntaxKind.ImportKeyword && IMPORT_CALL_PHASES.has(name.text);
}

function isUnshadowedRequire(callee: Node): boolean {
  return callee.kind === SyntaxKind.Identifier
    && (callee as Identifier).text === "require"
    && !isLexicallyShadowedBinding(callee, "require", true);
}

/**
 * The loader that a callee names: `import`, including its phases, or a
 * `require` that no local binding shadows. `require` still needs a symbol
 * query to rule out an ambient lookalike.
 */
export function lexicalModuleLoader(callee: Node): "import" | "require" | null {
  if (isImportCallee(callee)) return "import";
  return isUnshadowedRequire(callee) ? "require" : null;
}

export async function isModuleLoaderCall(
  node: CallExpression,
  checker: Checker,
  counter: QueryCounter,
): Promise<boolean> {
  const loader = lexicalModuleLoader(node.expression);
  if (loader !== "require") return loader === "import";
  const symbol = await querySymbol(checker, node.expression, counter, "call-graph require callee");
  return symbol === undefined || await isAmbientRequireSymbol(symbol, counter);
}


/** Classes and enums have runtime values but use canonical type nodes. */
export function isTypeUseTargetKind(graphKind: string | undefined, semanticKind: unknown, occurrenceKind: string): boolean {
  if (occurrenceKind !== "type_query") return graphKind === "type";
  if (graphKind === "symbol") return true;
  return graphKind === "type" && ["class", "enum"].includes(String(semanticKind));
}
