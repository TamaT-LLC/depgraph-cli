import path from "node:path";
import { readUtf8Within } from "./fs";

const MAX_STYLE_BYTES = 4 * 1024 * 1024;
const STYLE_EXTENSIONS = new Set([".css", ".less", ".sass", ".scss"]);

// A string without its closing quote ends with the line.
const STRING = String.raw`"(?:\\[^]|[^"\\\r\n])*(?:"|(?=[\r\n])|$)|'(?:\\[^]|[^'\\\r\n])*(?:'|(?=[\r\n])|$)`;
const URL_CALL = String.raw`\burl\(\s*(?:"(?:\\[^]|[^"\\\r\n])*"|'(?:\\[^]|[^'\\\r\n])*'|[^)]*)`;
// Strings and URLs come first, so that a comment does not start inside them.
const COMMENT = new RegExp(String.raw`${STRING}|${URL_CALL}|(/\*[^]*?(?:\*/|$)|//[^\r\n]*)`, "giu");
// A rule starts a statement, unlike a variable of Less such as `@config`. Its list can go on over a line that ends or starts with a comma.
const REFERENCE_RULE = String.raw`(?:^|[;{}\r\n])\s*(?:@(?:import|use|forward|reference|plugin|config)(?![\w-]|\s*:)\s*((?:${STRING}|${URL_CALL}|(?:[\r\n]\s*)?,\s*|[^;{}"',\r\n])*))?`;
const STYLE_TOKEN = new RegExp(`${STRING}|${URL_CALL}|${REFERENCE_RULE}`, "giu");
const SPECIFIER = /["']([^"']+)["']|\burl\(\s*([^"')\s]+)/giu;
const OUTSIDE_REPOSITORY = /^(?:(?:https?|data|sass):|\/\/)/iu;

export function isStyleFile(file: string): boolean {
  return STYLE_EXTENSIONS.has(path.extname(file).toLowerCase());
}

/** Whether a style names another file or a package, such as with `@import "./theme.css"`. A URL and a module of Sass itself do not count. */
export function namesOtherFiles(style: string): boolean {
  const code = style.replace(COMMENT, (token: string, comment?: string) => comment === undefined ? token : " ");
  const lists = [...code.matchAll(STYLE_TOKEN)].flatMap(([, list]) => list ?? []);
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
