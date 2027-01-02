import path from "node:path";

const CONFIG_FILE_NAME = /^([^.]+)\.config\.(?:[cm]?[jt]s|[jt]sx)$/u;

/** Whether a file is the config module of one of the tools, such as `vite.config.mts`. The core has the same extensions in `web_config_stem`. */
export function isConfigOf(file: string, tools: readonly string[]): boolean {
  return tools.includes(CONFIG_FILE_NAME.exec(path.basename(file))?.[1] ?? "");
}

/** The config files that a tool looks for. It loads only the first one that exists. */
const CONFIG_EXTENSIONS: ReadonlyMap<string, readonly string[]> = new Map([
  ["vite", ["js", "mjs", "ts", "cjs", "mts", "cts"]],
  ["next", ["js", "mjs", "ts", "mts"]],
]);

/** Leaves out the configs of a directory that their tool does not load. */
export function loadedConfigs(files: readonly string[]): string[] {
  const names = new Set(files.map((file) => path.basename(file)));
  return [...CONFIG_EXTENSIONS].reduce((kept: readonly string[], [tool, extensions]) => {
    const loaded = extensions.map((extension) => `${tool}.config.${extension}`).find((name) => names.has(name));
    return kept.filter((file) => loaded === undefined || path.basename(file) === loaded || !isConfigOf(file, [tool]));
  }, files).slice();
}

/** The tools whose config is metadata of a package, and no source. */
const METADATA_TOOLS = ["next", "astro", "vite", "tanstack", "router", "webpack", "rollup"];

/** The settings of the TanStack Router generator. A plugin adds its own to them. */
export const TSR_CONFIG_FILE = "tsr.config.json";

export function isMetadataConfig(file: string): boolean {
  return isConfigOf(file, METADATA_TOOLS) || path.basename(file) === TSR_CONFIG_FILE;
}
