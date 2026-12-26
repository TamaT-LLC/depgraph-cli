import path from "node:path";
import { readUtf8Within } from "./fs";

const MAX_STYLE_BYTES = 4 * 1024 * 1024;
const STYLE_EXTENSIONS = new Set([".css", ".less", ".sass", ".scss"]);

// A string without its closing quote ends with the line.
const STRING = String.raw`"(?:\\[^]|[^"\\\r\n])*(?:"|(?=[\r\n])|$)|'(?:\\[^]|[^'\\\r\n])*(?:'|(?=[\r\n])|$)`;
// A list can go on after a comma, as in `@import "a",\n  "b"`. A variable of Less, such as `@config: 1px`, is not a rule.
const REFERENCE_RULE = String.raw`@(?:import|use|forward|reference|plugin|config)(?![\w-]|\s*:)\s*((?:${STRING}|url\([^)"']*|,\s*|[^;{}"',\r\n])*)`;
// Comments, strings, and URLs come first, so that nothing inside them starts a rule.
const STYLE_TOKEN = new RegExp(String.raw`/\*[^]*?(?:\*/|$)|//[^\r\n]*|${STRING}|\burl\([^)]*|${REFERENCE_RULE}`, "giu");
const SPECIFIER = /["']([^"']+)["']|\burl\(\s*([^"')\s]+)/giu;
const OUTSIDE_REPOSITORY = /^(?:(?!pkg:)[a-z][a-z\d+.-]*:|\/\/)/iu;

export function isStyleFile(file: string): boolean {
  return STYLE_EXTENSIONS.has(path.extname(file).toLowerCase());
}

/** Whether a style names another file or a package, such as with `@import "./theme.css"`. A URL and a module of Sass itself do not count. */
export function namesOtherFiles(style: string): boolean {
  const lists = [...style.matchAll(STYLE_TOKEN)].flatMap(([, list]) => list ?? []);
  const specifiers = lists.flatMap((list) => [...list.matchAll(SPECIFIER)].map(([, quoted, url]) => quoted ?? url!));
  return specifiers.some((specifier) => !OUTSIDE_REPOSITORY.test(specifier));
}

/** The styles whose references the graph does not show. One that cannot be read, or is too large, may have some. */
export async function stylesNamingOtherFiles(root: string, files: readonly string[]): Promise<string[]> {
  const styles: string[] = [];
  for (const file of files) {
    const text = await readUtf8Within(root, file, MAX_STYLE_BYTES);
    if (text === null || namesOtherFiles(text)) styles.push(file);
  }
  return styles;
}
