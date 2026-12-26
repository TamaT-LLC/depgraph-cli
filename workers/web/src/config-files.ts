import path from "node:path";

const CONFIG_FILE_NAME = /^([^.]+)\.config\.(?:[cm]?[jt]s|[jt]sx)$/u;

/** The tool of `vite.config.mts`, or null for a file that is no config module. */
function configuredTool(file: string): string | null {
  return CONFIG_FILE_NAME.exec(path.basename(file))?.[1] ?? null;
}

/** Whether a file is the config module of one of the tools. The core has the same extensions in `web_config_stem`. */
export function isConfigOf(file: string, tools: readonly string[]): boolean {
  const tool = configuredTool(file);
  return tool !== null && tools.includes(tool);
}

/** The tools whose config is metadata of a package, and no source. */
const METADATA_TOOLS = ["next", "astro", "vite", "tanstack", "router", "webpack", "rollup"];

/** The settings of the TanStack Router generator. A plugin adds its own to them. */
export const TSR_CONFIG_FILE = "tsr.config.json";

export function isMetadataConfig(file: string): boolean {
  return isConfigOf(file, METADATA_TOOLS) || path.basename(file) === TSR_CONFIG_FILE;
}
