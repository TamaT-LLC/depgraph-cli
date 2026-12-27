import { open, realpath, type FileHandle } from "node:fs/promises";
import path from "node:path";
import { extractDependencies, MAX_EXTERNAL_DECLARATION_ISSUES, MAX_ISSUE_SPECIFIER_LENGTH, type ModuleResolver, type RawDependency, type ResolverIssue, type TypeScriptPathRequest } from "./imports";
import { normalizeRelative, noteFailure, recordRead, resolveWithinRoot } from "./fs";
import { compareUtf8 } from "./types";

export const EXTERNAL_DECLARATION_LIMITS = Object.freeze({ files: 1_024, bytes: 16 * 1024 * 1024, fileBytes: 1024 * 1024, requests: 8_192 });

export interface ExternalDeclarationFile {
  text: string;
  locator: string;
}

export interface ExternalDeclarations {
  files: ReadonlyMap<string, ExternalDeclarationFile>;
  paths: Readonly<Record<string, readonly string[]>>;
  issues: readonly ResolverIssue[];
  bytes: number;
}

type Entry = { file: string; packageRoot: string; locator: string };

function readableDeclarationSize(metadata: { isFile(): boolean; size: number }, maxBytes: number): boolean {
  return metadata.isFile() && metadata.size <= maxBytes;
}

async function readDeclarationBytes(file: string, handle: FileHandle, maxBytes: number): Promise<string | null> {
  const before = await handle.stat();
  if (!readableDeclarationSize(before, maxBytes)) return null;
  const buffer = Buffer.alloc(before.size + 1);
  const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
  const after = await handle.stat();
  if (!consistentDeclarationRead(bytesRead, before, after)) { noteFailure(new Error("declaration changed while read")); return null; }
  recordRead(file, buffer.subarray(0, bytesRead));
  try { return new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, bytesRead)); }
  catch { return null; }
}

function consistentDeclarationRead(bytesRead: number, before: { size: number; mtimeMs: number }, after: { size: number; mtimeMs: number }): boolean {
  return bytesRead === before.size && before.size === after.size && before.mtimeMs === after.mtimeMs;
}

async function readDeclaration(root: string, file: string, maxBytes: number): Promise<string | null> {
  const canonical = await resolveWithinRoot(root, file);
  if (canonical !== file) return null;
  const handle = await open(file, "r").catch((error: unknown) => { noteFailure(error); return null; });
  if (handle === null) return null;
  try { return await readDeclarationBytes(file, handle, maxBytes); }
  finally { await handle.close(); }
}

function referenceTargetFromMatch(match: RegExpMatchArray): string {
  const target = match[2]!;
  if (match[1] !== "path") return target;
  return target.startsWith(".") ? target : `./${target}`;
}

function declarationRequests(
  file: string,
  relative: string,
  text: string,
  preextracted?: { dependencies: readonly RawDependency[] },
): string[] {
  const extracted = preextracted ?? extractDependencies(file, relative, text);
  const dependencies = extracted.dependencies
    .filter((dependency) => dependency.literal)
    .map((dependency) => dependency.specifier);
  for (const match of text.matchAll(/^\s*\/\/\/\s*<reference\s+(path|types)=["']([^"']+)["'][^>]*>/gmu)) {
    dependencies.push(referenceTargetFromMatch(match));
  }
  return [...new Set(dependencies)].sort(compareUtf8);
}

/** Explicit module requests plus quoted JSDoc imports; ordinary string literals are not package probes. */
export function externalDeclarationRequests(
  root: string,
  sources: ReadonlyMap<string, string>,
  preextractedByPath?: ReadonlyMap<string, { dependencies: readonly RawDependency[] }>,
): TypeScriptPathRequest[] {
  return requestsWithComments(root, sources, preextractedByPath, (_relative, text) => text);
}

/** The module requests that the compiler resolves. It reads those of comments only in the JSDoc of JavaScript. */
export function compilerModuleRequests(
  root: string,
  sources: ReadonlyMap<string, string>,
  preextractedByPath?: ReadonlyMap<string, { dependencies: readonly RawDependency[] }>,
): TypeScriptPathRequest[] {
  return requestsWithComments(root, sources, preextractedByPath, (relative, text) => (
    /\.[cm]?jsx?$/iu.test(relative) ? jsdocOf(text) : ""
  ));
}

/**
 * Splits at the comment ends, so that comments without one do not make the search start over.
 * No tag reads past the `@` between two comments.
 */
function jsdocOf(text: string): string {
  return text.split("*/").slice(0, -1).flatMap((beforeEnd) => {
    const start = beforeEnd.indexOf("/**");
    return start < 0 ? [] : beforeEnd.slice(start);
  }).join("\n@\n");
}

function requestsWithComments(
  root: string,
  sources: ReadonlyMap<string, string>,
  preextractedByPath: ReadonlyMap<string, { dependencies: readonly RawDependency[] }> | undefined,
  commentsOf: (relative: string, text: string) => string,
): TypeScriptPathRequest[] {
  return [...sources].flatMap(([relative, text]) => {
    const sourceFile = path.join(root, relative);
    const specifiers = [
      ...declarationRequests(sourceFile, relative, text, preextractedByPath?.get(relative)),
      ...commentModuleRequests(commentsOf(relative, text)),
    ];
    return [...new Set(specifiers)].map((specifier) => ({ sourceFile, specifier }));
  });
}

/** The modules that JSDoc names with `import("…")` or `@import`, which can span lines. */
export function commentModuleRequests(text: string): string[] {
  const inline = [...text.matchAll(/\bimport\s*\(\s*["']([^"']+)["']\s*\)/gu)].map((match) => match[1]!);
  const tags = [...text.matchAll(/@import[^@]*?\bfrom\s*["']([^"']+)["']/gu)].map((match) => match[1]!);
  return [...inline, ...tags];
}

function bareProbeKey(specifier: string, sourceFile: string, projectKey: string, parent?: Entry): string {
  // The lookup directory determines the repository owner, and the projects of the file determine its
  // aliases; preserve an external parent's identity too.
  return JSON.stringify(["bare", parent?.locator ?? null, path.dirname(sourceFile), projectKey, specifier]);
}

type Limits = { files: number; bytes: number; fileBytes: number; requests: number };

class DeclarationLoader {
  readonly files = new Map<string, ExternalDeclarationFile>();
  readonly paths = new Map<string, string[]>();
  readonly blocked = new Set<string>();
  readonly issues = new Map<string, ResolverIssue>();
  readonly pending: Entry[] = [];
  readonly admitted = new Map<string, string>();
  readonly ambiguousFiles = new Set<string>();
  bytes = 0;
  requestCount = 0;
  readonly probes = new Map<string, Entry | null>();

  constructor(readonly root: string, readonly canonicalRoot: string, readonly resolver: ModuleResolver, readonly limits: Limits) {}

  issue(file: string, reason: string, request?: string): void {
    const relative = normalizeRelative(path.relative(this.canonicalRoot, file));
    const specifier = request?.slice(0, MAX_ISSUE_SPECIFIER_LENGTH).toWellFormed();
    if (this.issues.size <= MAX_EXTERNAL_DECLARATION_ISSUES) {
      // One issue per file and reason; its specifier is the last one recorded.
      this.issues.set(`${relative}\0${reason}`, { path: relative, reason, ...(specifier === undefined ? {} : { specifier }) });
    }
  }

  enqueue(entry: Entry): void {
    const prior = this.admitted.get(entry.file);
    if (prior !== undefined) { this.checkIdentity(entry, prior); return; }
    if (this.admitted.size >= this.limits.files) { this.issue(entry.file, "external_declaration_file_limit"); return; }
    this.admitted.set(entry.file, entry.locator);
    this.pending.push(entry);
  }

  checkIdentity(entry: Entry, prior: string): void {
    if (prior === entry.locator) return;
    this.issue(entry.file, "external_declaration_identity_ambiguous");
    this.ambiguousFiles.add(entry.file);
    this.files.delete(normalizeRelative(path.relative(this.canonicalRoot, entry.file)));
  }

  async request(specifier: string, sourceFile: string, parent?: Entry): Promise<void> {
    if (specifier.startsWith(".") && parent === undefined) return;
    if (specifier.startsWith(".")) await this.relativeRequest(specifier, sourceFile, parent);
    else await this.bareRequest(specifier, sourceFile, parent);
  }

  async relativeRequest(specifier: string, sourceFile: string, parent?: Entry): Promise<void> {
    if (parent === undefined) return;
    const key = JSON.stringify(["relative", parent.locator, parent.packageRoot, path.dirname(sourceFile), specifier]);
    const entry = await this.probe(key, sourceFile, async () => {
      const file = await this.resolver.relativeDeclaration(specifier, sourceFile, parent.packageRoot);
      return file === null ? null : { ...parent, file };
    });
    if (entry === undefined) return;
    if (entry === null) { this.issue(sourceFile, "external_declaration_reference_unavailable", specifier); return; }
    this.enqueue(entry);
  }

  async bareRequest(specifier: string, sourceFile: string, parent?: Entry): Promise<void> {
    const key = bareProbeKey(specifier, sourceFile, this.resolver.projectKeyOf(sourceFile), parent);
    const entry = await this.probe(key, sourceFile, () => this.resolver.externalDeclaration(specifier, sourceFile));
    if (entry === undefined) return;
    if (entry === null) {
      this.block(specifier);
      if (parent !== undefined) this.issue(sourceFile, "external_declaration_dependency_unavailable", specifier);
      return;
    }
    this.admitMapping(specifier, sourceFile, entry);
  }

  async probe(key: string, sourceFile: string, resolve: () => Promise<Entry | null>): Promise<Entry | null | undefined> {
    if (this.probes.has(key)) return this.probes.get(key)!;
    if (this.requestCount >= this.limits.requests) { this.issue(sourceFile, "external_declaration_request_limit"); return undefined; }
    this.requestCount++;
    const entry = await resolve();
    this.probes.set(key, entry);
    return entry;
  }

  block(specifier: string): void {
    this.blocked.add(specifier);
    this.paths.delete(specifier);
  }

  conflictingMapping(specifier: string, relative: string): boolean {
    const prior = this.paths.get(specifier)?.[0];
    return this.blocked.has(specifier) || (prior !== undefined && prior !== relative);
  }

  admitMapping(specifier: string, sourceFile: string, entry: Entry): void {
    const relative = normalizeRelative(path.relative(this.canonicalRoot, entry.file));
    if (this.conflictingMapping(specifier, relative)) {
      this.block(specifier);
      this.issue(sourceFile, "external_declaration_resolution_ambiguous", specifier);
      return;
    }
    this.paths.set(specifier, [relative]);
    this.enqueue(entry);
  }

  async loadRequests(requests: readonly TypeScriptPathRequest[]): Promise<void> {
    const sorted = [...requests].sort((left, right) => compareUtf8(left.sourceFile, right.sourceFile) || compareUtf8(left.specifier, right.specifier));
    for (const item of sorted) await this.request(item.specifier, item.sourceFile);
  }

  async resolveEntryText(entry: Entry, remaining: number, prefetchedText?: string | null): Promise<string | null> {
    if (prefetchedText === undefined) return await readDeclaration(this.canonicalRoot, entry.file, remaining);
    if (prefetchedText === null) return null;
    return Buffer.byteLength(prefetchedText, "utf8") <= remaining ? prefetchedText : null;
  }

  async loadEntry(entry: Entry, prefetchedText?: string | null): Promise<void> {
    if (this.ambiguousFiles.has(entry.file)) return;
    const relative = normalizeRelative(path.relative(this.canonicalRoot, entry.file));
    const remaining = Math.min(this.limits.fileBytes, this.limits.bytes - this.bytes);
    const text = await this.resolveEntryText(entry, remaining, prefetchedText);
    if (text === null) { this.issue(entry.file, "external_declaration_unreadable_or_byte_limit"); return; }
    this.bytes += Buffer.byteLength(text, "utf8");
    this.files.set(relative, { text, locator: entry.locator });
    for (const specifier of [...declarationRequests(entry.file, relative, text), ...commentModuleRequests(text)]) await this.request(specifier, path.join(this.root, relative), entry);
  }

  allIssues(): ResolverIssue[] {
    // Each list keeps one issue past the cap only to show that one was
    // dropped, which may have been a limit or unreadable-file issue.
    const lists = [[...this.issues.values()], [...this.resolver.externalDeclarationIssues()]];
    const issues = lists.flatMap((list) => list.slice(0, MAX_EXTERNAL_DECLARATION_ISSUES));
    if (lists.some((list) => list.length > MAX_EXTERNAL_DECLARATION_ISSUES)) {
      issues.push({ path: ".", reason: "external_declaration_issues_truncated" });
    }
    return [...new Map(issues.map((issue) => [JSON.stringify(issue), issue])).values()];
  }

  async prefetchWave(wave: readonly Entry[]): Promise<(string | null)[]> {
    const maxReadBytes = Math.min(this.limits.fileBytes, Math.max(0, this.limits.bytes - this.bytes));
    return await Promise.all(wave.map((entry) => (
      this.ambiguousFiles.has(entry.file)
        ? Promise.resolve(null)
        : readDeclaration(this.canonicalRoot, entry.file, maxReadBytes)
    )));
  }

  async processWave(wave: Entry[]): Promise<void> {
    const prefetched = await this.prefetchWave(wave);
    for (let index = 0; index < wave.length; index += 1) {
      await this.loadEntry(wave[index]!, prefetched[index]);
    }
  }

  pruneMissingPaths(): void {
    // Missing entries must not redirect the compiler to a partial file.
    for (const [specifier, targets] of this.paths) {
      if (!this.files.has(targets[0]!)) this.paths.delete(specifier);
    }
  }

  async finish(): Promise<ExternalDeclarations> {
    const waveSize = 32;
    while (this.pending.length > 0) {
      await this.processWave(this.pending.splice(0, waveSize));
    }
    this.pruneMissingPaths();
    return { files: this.files, paths: Object.fromEntries(this.paths), issues: this.allIssues(), bytes: this.bytes };
  }
}

/** Copy only bounded, resolved declaration bytes. The compiler never reads the repository. */
export async function loadExternalDeclarations(
  root: string,
  resolver: ModuleResolver,
  requests: readonly TypeScriptPathRequest[],
  limits: Limits = EXTERNAL_DECLARATION_LIMITS,
): Promise<ExternalDeclarations> {
  const loader = new DeclarationLoader(root, await realpath(root), resolver, limits);
  await loader.loadRequests(requests);
  return await loader.finish();
}
