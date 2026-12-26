import path from "node:path";
import { SyntaxKind } from "typescript/unstable/ast";
import {
  inAstroTemplate,
  isMemberName,
  isStringToken,
  limitToEnvironment,
  matchingParen,
  span,
  tokenizeAstroTemplate,
  tokenizeSource,
  type RawDependency,
  type Resolution,
  type TypeScriptSyntaxToken as Token,
} from "./imports";

/**
 * Expressions that name a module or a file without loading it. Their edges are
 * `lazy_imports`, and the site kind tells them from a dynamic import.
 */
type ModuleReferenceKind = "module_url" | "import_meta_resolve" | "require_resolve";

export function isModuleReference({ kind }: Pick<RawDependency, "kind">): boolean {
  return MODULE_REFERENCE_FORMS.some((form) => form.kind === kind);
}

interface ModuleReferenceForm {
  readonly kind: ModuleReferenceKind;
  /** The tokens up to the parenthesis that opens the arguments. */
  readonly callee: readonly string[];
  /** The arguments that name the target, or `null` when the call names no module or file. */
  readonly targetOf: (args: readonly Token[]) => readonly Token[] | null;
  /** Whether the string can lead to a module or a file of the repository. */
  readonly canName: (literal: string) => boolean;
}

const MODULE_LOCATION = [",", "import", ".", "meta", ".", "url"];

const MODULE_REFERENCE_FORMS: readonly ModuleReferenceForm[] = [
  { kind: "module_url", callee: ["new", "URL", "("], targetOf: moduleUrlTarget, canName: canBeFileUrl },
  { kind: "import_meta_resolve", callee: ["import", ".", "meta", ".", "resolve", "("], targetOf: (args) => args, canName: canBeModuleSpecifier },
  // A second argument changes where the search starts, so it is part of the target.
  { kind: "require_resolve", callee: ["require", ".", "resolve", "("], targetOf: (args) => args, canName: () => true },
];

function hasTextsAt(tokens: readonly Token[], index: number, texts: readonly string[]): boolean {
  return texts.every((text, offset) => tokens[index + offset]?.text === text);
}

/** `new URL(x)` with any base other than the module itself is no reference to a file beside it. */
function moduleUrlTarget(args: readonly Token[]): readonly Token[] | null {
  const base = args.length - MODULE_LOCATION.length;
  return hasTextsAt(args, base, MODULE_LOCATION) ? args.slice(0, base) : null;
}

function withoutTrailingComma(tokens: readonly Token[]): readonly Token[] {
  return tokens.at(-1)?.kind === SyntaxKind.CommaToken ? tokens.slice(0, -1) : tokens;
}

interface ModuleReference {
  readonly form: ModuleReferenceForm;
  readonly start: number;
  readonly end: number;
  readonly target: readonly Token[];
}

function moduleReferenceAt(tokens: readonly Token[], index: number): ModuleReference | null {
  const form = MODULE_REFERENCE_FORMS.find(({ callee }) => hasTextsAt(tokens, index, callee));
  return form === undefined || isMemberName(tokens, index) ? null : readModuleReference(form, tokens, index);
}

function readModuleReference(form: ModuleReferenceForm, tokens: readonly Token[], index: number): ModuleReference | null {
  const open = index + form.callee.length - 1;
  const close = matchingParen(tokens, open);
  if (close === null) return null;
  const target = form.targetOf(withoutTrailingComma(tokens.slice(open + 1, close))) ?? [];
  return target.length === 0 ? null : { form, start: tokens[index]!.start, end: tokens[close]!.end, target };
}

/** Whether a URL, or the start of a computed one, has a scheme or a leading `/` that leads away from the module. */
function leadsAway(url: string): boolean {
  return /^(?:[A-Za-z][A-Za-z0-9+.-]*:|[\\/])/u.test(url);
}

function withoutQuery(url: string): string {
  return url.replace(/[?#].*$/su, "");
}

/** `.`, `..` and a trailing `/` name a directory, which no edge can point to. `?x` leads to the module itself. */
function namesDirectory(pathname: string): boolean {
  return /(?:^|[\\/])\.{0,2}$/u.test(pathname);
}

function canBeFileUrl(url: string): boolean {
  return !leadsAway(url) && !namesDirectory(withoutQuery(url));
}

/** Node.js looks for an index file in a directory only for `require.resolve`. `pkg/assets/` still names the package. */
function canBeModuleSpecifier(specifier: string): boolean {
  if (/^(?:https?|data|file|blob):/iu.test(specifier)) return false;
  return /^[^./]/u.test(specifier) || !namesDirectory(withoutQuery(specifier));
}

/** The string that names the target, or `null` when only running the code gives it. */
function literalTarget({ target: [first, ...rest] }: ModuleReference): string | null {
  return isStringToken(first) && rest.length === 0 ? first.value : null;
}

const BRANCHES: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.QuestionToken, SyntaxKind.QuestionQuestionToken, SyntaxKind.BarBarToken, SyntaxKind.AmpersandAmpersandToken,
]);

const OPENINGS: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.OpenParenToken, SyntaxKind.OpenBracketToken, SyntaxKind.OpenBraceToken, SyntaxKind.TemplateHead,
]);
const CLOSINGS: ReadonlySet<SyntaxKind> = new Set([
  SyntaxKind.CloseParenToken, SyntaxKind.CloseBracketToken, SyntaxKind.CloseBraceToken, SyntaxKind.TemplateTail,
]);

/** Whether the expression chooses between values. A choice inside `${…}` or a call decides only a part of the value. */
function hasBranches(target: readonly Token[]): boolean {
  let depth = 0;
  return target.some(({ kind }) => {
    depth += Number(OPENINGS.has(kind)) - Number(CLOSINGS.has(kind));
    return depth === 0 && BRANCHES.has(kind);
  });
}

/** Whether a computed URL ends with a `/` that no query or fragment holds. */
function endsInDirectory(target: readonly Token[], expression: string): boolean {
  return /\/["'`]$/u.test(expression) && !target.some(({ text }) => /^["'`}].*[?#]/su.test(text));
}

/** Whether the text at the start or the end of a computed URL shows that it leads away or names a directory. */
function cannotComputeFileUrl(target: readonly Token[], expression: string): boolean {
  const cannotName = (/^["'`]/u.test(expression) && leadsAway(expression.slice(1))) || endsInDirectory(target, expression);
  return cannotName && !hasBranches(target);
}

function computedTarget({ form, target }: ModuleReference, source: string): string | null {
  const expression = source.slice(target[0]!.start, target.at(-1)!.end);
  return form.kind === "module_url" && cannotComputeFileUrl(target, expression) ? null : expression;
}

/** What the reference names, unless it cannot be a module or a file of the repository. */
function referencedTarget(reference: ModuleReference, source: string): Pick<RawDependency, "specifier" | "literal"> | null {
  const literal = literalTarget(reference);
  if (literal !== null) return reference.form.canName(literal) ? { specifier: literal, literal: true } : null;
  const specifier = computedTarget(reference, source);
  return specifier === null ? null : { specifier, literal: false };
}

/** The references of one source, for the resolver that `createModuleReferenceResolver` gives. */
export function extractModuleReferences(
  absoluteFile: string,
  relativePath: string,
  source: string,
  preScannedTokens?: readonly Token[],
): RawDependency[] {
  const { prepared, tokens } = tokenizeSource(absoluteFile, source, preScannedTokens);
  const referencesIn = (code: readonly Token[]): RawDependency[] => (
    code.flatMap((_, index) => moduleReferenceAt(code, index) ?? []).flatMap((reference) => {
      const target = referencedTarget(reference, source);
      return target === null ? [] : [{
        ...target,
        kind: reference.form.kind,
        edgeKind: "lazy_imports" as const,
        typeOnly: false,
        evidence: span(source, reference.start, reference.end, relativePath, prepared.extractor, prepared.extractorVersion),
        ...(prepared.precisionHint ? { precisionHint: prepared.precisionHint } : {}),
      }];
    })
  );
  const template = tokenizeAstroTemplate(source, prepared.astroRoot);
  return [
    ...referencesIn(tokens),
    ...template.code.flatMap((code) => referencesIn(code.tokens).map((reference) => inAstroTemplate(code.kind, reference))),
  ];
}

/** What a bundler adds to `./worker`. */
const ADDED_EXTENSIONS = [".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs"];

/** What TypeScript compiles to a file with the extension. */
const COMPILED_EXTENSIONS: ReadonlyMap<string, readonly string[]> = new Map([
  [".js", [".ts", ".tsx", ".jsx"]],
  [".jsx", [".tsx"]],
  [".mjs", [".mts"]],
  [".cjs", [".cts"]],
]);

function decodedPath(pathname: string): string {
  try {
    return decodeURIComponent(pathname);
  } catch {
    return pathname;
  }
}

function directoriesOf(files: ReadonlySet<string>): Set<string> {
  const directories = new Set<string>();
  for (const file of files) {
    for (let directory = path.dirname(file); !directories.has(directory); directory = path.dirname(directory)) {
      directories.add(directory);
    }
  }
  return directories;
}

/** The source that stands in for a file the repository does not have. `module_files` in depgraph-core tries the same extensions. */
function sourceOf(named: string, files: ReadonlySet<string>): string | undefined {
  const { dir, name, ext } = path.parse(named);
  return [
    ...(COMPILED_EXTENSIONS.get(ext) ?? []).map((extension) => path.join(dir, `${name}${extension}`)),
    // The suffix of `./image.worker` can belong to the name.
    ...ADDED_EXTENSIONS.map((extension) => `${named}${extension}`),
  ].find((file) => files.has(file));
}

function unresolved(reason: string): Resolution {
  return { status: "unresolved", precision: "heuristic", targets: [], reason };
}

function resolvedTo(absolutePath: string, precision: Resolution["precision"], reason: string | null): Resolution {
  return { status: "resolved", precision, targets: [{ kind: "file", absolutePath }], reason };
}

/** `require.resolve` takes a path, and a package or a `#` import is no URL. */
function takesUrl({ kind, specifier }: RawDependency): boolean {
  return kind === "module_url" || (kind === "import_meta_resolve" && specifier.startsWith("."));
}

function decodedSpecifier(reference: RawDependency): string {
  const { literal, specifier } = reference;
  return literal && takesUrl(reference) ? decodedPath(withoutQuery(specifier)) : specifier;
}

function isLiteralPath({ literal, specifier }: RawDependency): boolean {
  return literal && specifier.startsWith(".");
}

/** An import would take the `#` or `?` that `%23` or `%3F` stands for as the end of the path. */
function holdsDecodedMark(reference: RawDependency, decoded: string): boolean {
  return takesUrl(reference) && /[?#]/u.test(decoded);
}

/** An edge from a module to itself would look like a cycle, although naming itself loads nothing. */
function namesOnlyItself({ targets }: Resolution, sourceFile: string): boolean {
  return targets.length > 0
    && targets.every((target) => target.kind === "file" && target.absolutePath === path.resolve(sourceFile));
}

/**
 * Resolves a reference, with `resolveModule` for what follows the rules of an import.
 * `null` when it names a directory or something without an extension that may be one, or its own module.
 */
type ModuleReferenceResolver = (
  reference: RawDependency,
  sourceFile: string,
  resolveModule: (specifier: string) => Promise<Resolution>,
) => Promise<Resolution | null>;

export function createModuleReferenceResolver(allFiles: readonly string[]): ModuleReferenceResolver {
  const files = new Set(allFiles.map((file) => path.resolve(file)));
  let directories: ReadonlySet<string> | undefined;
  const mayNameDirectory = (named: string): boolean => {
    directories ??= directoriesOf(files);
    return path.extname(named) === "" || directories.has(named);
  };
  /** Unlike an import, a URL names one exact file: an `index` file does not stand in for its directory. */
  const resolveUrl = (named: string): Resolution | null => {
    if (files.has(named)) return resolvedTo(named, "exact", null);
    const source = sourceOf(named, files);
    if (source !== undefined) return resolvedTo(source, "heuristic", "module_url_names_source_of_file");
    return mayNameDirectory(named) ? null : unresolved("relative_target_not_found");
  };
  const resolveFile = (reference: RawDependency, named: string): Resolution | null => {
    const resolution = reference.literal ? resolveUrl(named) : unresolved("computed_specifier");
    return resolution === null ? null : limitToEnvironment(resolution, reference);
  };
  /** An import prefers `./tool.d.ts` to `./tool.js` for its types, but the other calls give the path of the file itself. */
  const namesFile = (reference: RawDependency, specifier: string, named: string): boolean => (
    reference.kind === "module_url" || (isLiteralPath(reference) && (files.has(named) || holdsDecodedMark(reference, specifier)))
  );
  return async (reference, sourceFile, resolveModule) => {
    const specifier = decodedSpecifier(reference);
    const named = path.resolve(path.dirname(sourceFile), specifier);
    const resolution = namesFile(reference, specifier, named)
      ? resolveFile(reference, named)
      : await resolveModule(specifier);
    return resolution !== null && !namesOnlyItself(resolution, sourceFile) ? resolution : null;
  };
}
