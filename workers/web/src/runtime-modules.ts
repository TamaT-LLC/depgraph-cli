/**
 * Modules a host runtime supplies instead of a package installation: every
 * `cloudflare:` module that `@cloudflare/workers-types` 5.20261223.1 declares,
 * and the `cloudflare:test` that `@cloudflare/vitest-pool-workers` 0.23.0 adds.
 * depgraph-core keeps the same list in `analysis_plan/web_imports.rs`; a test
 * there compares the two.
 */
export const RUNTIME_PROVIDED_MODULES = [
  "cloudflare:durable-objects",
  "cloudflare:email",
  "cloudflare:node",
  "cloudflare:pipelines",
  "cloudflare:sockets",
  "cloudflare:test",
  "cloudflare:workers",
  "cloudflare:workflows",
] as const;

const runtimeProvidedModules: ReadonlySet<string> = new Set(RUNTIME_PROVIDED_MODULES);

/**
 * Recognised by exact specifier only. A misspelling or another scheme keeps
 * the ordinary bare-specifier behaviour.
 */
export function isRuntimeProvidedModule(specifier: string): boolean {
  return runtimeProvidedModules.has(specifier);
}
