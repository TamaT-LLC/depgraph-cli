/**
 * Modules that a host runtime supplies instead of a package installation.
 *
 * Recognition is by exact specifier only. A misspelling such as
 * `cloudflare:worker` or an unrelated scheme such as `workerd:workers` keeps
 * the ordinary bare-specifier behaviour, so an unknown module is never
 * promoted to a runtime boundary.
 */
export const CLOUDFLARE_WORKERS_RUNTIME_MODULE = "cloudflare:workers";

/** Version recorded on runtime-provided targets; no package version exists. */
export const RUNTIME_MODULE_VERSION = "runtime";

/** Resolution reason for a runtime module imported without a path alias. */
export const RUNTIME_MODULE_REASON = "runtime_provided_module";

/**
 * Resolution reason for a value import whose path alias points only at
 * declaration files: the declarations describe the runtime module's types,
 * while the implementation is still supplied by the runtime.
 */
export const RUNTIME_MODULE_DECLARATION_ALIAS_REASON = "runtime_provided_module_declarations_from_path_alias";

export function isRuntimeProvidedModule(specifier: string): boolean {
  return specifier === CLOUDFLARE_WORKERS_RUNTIME_MODULE;
}

/** Locators of runtime modules are their exact specifier, like `node:` builtins. */
export function isRuntimeModuleLocator(locator: string): boolean {
  return isRuntimeProvidedModule(locator);
}

export function isDeclarationFilePath(file: string): boolean {
  return /\.d\.[cm]?ts$/u.test(file) || /\.d\.[^./\\]+\.[cm]?ts$/u.test(file);
}
