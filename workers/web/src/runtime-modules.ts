/**
 * Modules a host runtime or a framework supplies instead of a package installation:
 * every `astro:` module that `astro` 7.5.3 declares, the `astro:db` that
 * `@astrojs/db` 0.21.3 adds, every `bun:` module that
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
  "astro:db",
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

export function hasScheme(specifier: string): boolean {
  return /^[A-Za-z][A-Za-z0-9+.-]*:/u.test(specifier);
}

/** `https://host/x` and `npm:x` name what a host or Deno loads, and depgraph does not judge them. */
export function isAddress(specifier: string): boolean {
  return /^(?:(?:blob|data|file|jsr|npm):|[a-z][a-z0-9+.-]*:\/\/)/iu.test(specifier);
}
