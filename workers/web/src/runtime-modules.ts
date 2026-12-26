/**
 * Modules a host runtime or a framework supplies instead of a package installation:
 * every `astro:` module that `astro` 7.5.3 declares, every `bun:` module that
 * `bun-types` 1.5.0 declares, every `cloudflare:` module that
 * `@cloudflare/workers-types` 5.20261223.1 declares, and the `cloudflare:test`
 * that `@cloudflare/vitest-pool-workers` 0.23.0 adds.
 * depgraph-core keeps the same list in `analysis_plan/web_imports.rs`; a test
 * there compares the two.
 */
const RUNTIME_PROVIDED_MODULES = [
  "astro:actions",
  "astro:assets",
  "astro:components",
  "astro:config/client",
  "astro:config/server",
  "astro:container",
  "astro:content",
  "astro:env/client",
  "astro:env/server",
  "astro:i18n",
  "astro:middleware",
  "astro:prefetch",
  "astro:schema",
  "astro:static-paths",
  "astro:transitions",
  "astro:transitions/client",
  "bun:bundle",
  "bun:ffi",
  "bun:jsc",
  "bun:sqlite",
  "bun:test",
  "cloudflare:durable-objects",
  "cloudflare:email",
  "cloudflare:node",
  "cloudflare:pipelines",
  "cloudflare:sockets",
  "cloudflare:test",
  "cloudflare:workers",
  "cloudflare:workflows",
] as const;

/**
 * Recognised by exact specifier only. The resolver leaves a misspelling, or a
 * module that a plugin makes, unresolved.
 */
export function isRuntimeProvidedModule(specifier: string): boolean {
  return (RUNTIME_PROVIDED_MODULES as readonly string[]).includes(specifier);
}

/** What supplies the module: `astro` is a package that the importer declares, and the others are the runtime itself. */
export function packageSupplyingModule(specifier: string): string | null {
  return specifier.startsWith("astro:") ? "astro" : null;
}

/** Only Deno and browsers read these schemes, and depgraph does not judge them. */
const ADDRESS_SCHEME = /^(?:blob|data|file|https?|jsr|npm):/iu;
const SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*:/u;

export function hasScheme(specifier: string): boolean {
  return SCHEME.test(specifier);
}

/** `virtual:x` names a module that a bundler plugin or a runtime makes. npm accepts no `:` in a name. */
export function isVirtualModule(specifier: string): boolean {
  return hasScheme(specifier) && !ADDRESS_SCHEME.test(specifier);
}
