import path from "node:path";
import { compareUtf8 } from "./types";

const CONFIG_FILE_NAME = /^([^.]+)\.config\.(?:[cm]?[jt]s|[jt]sx)$/u;

/** Whether a file is the config module of one of the tools, such as `vite.config.mts`. The core has the same extensions in `web_config_stem`. */
export function isConfigOf(file: string, tools: readonly string[]): boolean {
  return tools.includes(CONFIG_FILE_NAME.exec(path.basename(file))?.[1] ?? "");
}

/** Vite loads the first of these that a package has. */
const EXTENSION_ORDER = [".js", ".mjs", ".ts", ".cjs", ".mts", ".cts", ".jsx", ".tsx"];

/** Orders configs by tool, with the one that the tool loads behind the others of that tool, because the last one counts. */
export function compareConfigs(left: string, right: string): number {
  const [leftFile, rightFile] = [path.parse(left), path.parse(right)];
  return compareUtf8(leftFile.name, rightFile.name) || EXTENSION_ORDER.indexOf(rightFile.ext) - EXTENSION_ORDER.indexOf(leftFile.ext);
}

/** The tools whose config is metadata of a package, and no source. */
const METADATA_TOOLS = ["next", "astro", "vite", "tanstack", "router", "webpack", "rollup"];

/** The settings of the TanStack Router generator. A plugin adds its own to them. */
export const TSR_CONFIG_FILE = "tsr.config.json";

export function isMetadataConfig(file: string): boolean {
  return isConfigOf(file, METADATA_TOOLS) || path.basename(file) === TSR_CONFIG_FILE;
}
