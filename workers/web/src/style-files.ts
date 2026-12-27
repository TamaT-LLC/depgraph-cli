import path from "node:path";
import { readUtf8Within } from "./fs";

const MAX_STYLE_BYTES = 4 * 1024 * 1024;
const INDENTED_EXTENSION = ".sass";
const STYLE_EXTENSIONS = new Set([".css", ".less", INDENTED_EXTENSION, ".scss"]);

// A string without its closing quote ends with the line.
const STRING = String.raw`"(?:\\[^]|[^"\\\r\n])*(?:"|(?=[\r\n])|\\?$)|'(?:\\[^]|[^'\\\r\n])*(?:'|(?=[\r\n])|\\?$)`;
const URL_CALL = String.raw`\burl\(\s*(?:"(?:\\[^]|[^"\\\r\n])*"|'(?:\\[^]|[^'\\\r\n])*'|[^)]*)`;
const LITERAL = `${STRING}|${URL_CALL}`;
const PLAIN_COMMENT = String.raw`/\*[^]*?(?:\*/|$)|//[^\r\n]*`;
// Literals come first, so that a comment does not start inside them.
const COMMENT = new RegExp(`${LITERAL}|(${PLAIN_COMMENT})`, "giu");
// In the indented syntax, a comment that starts a line goes on over the blank lines and the deeper lines below it.
const INDENTED_COMMENT = /(?<![^\r\n])(?<indent>[ \t]*)\/\/[^\r\n]*(?:[ \t\r\n]*[\r\n]\k<indent>[ \t]+[^\r\n]*)*/u.source;
const SASS_COMMENT = new RegExp(`${LITERAL}|(${INDENTED_COMMENT}|${PLAIN_COMMENT})`, "giu");
// A rule starts a statement, unlike a variable of Less such as `@config`. Its list can go on over a line that ends or starts with a comma.
const REFERENCE_RULE = String.raw`(?:^|[;{}\r\n])\s*(?:@(?:import|use|forward|reference|plugin|config)(?![\w-]|\s*:)\s*((?:${LITERAL}|(?:[\r\n]\s*)?,\s*|[^;{}"',\r\n])*))?`;
const STYLE_TOKEN = new RegExp(`${LITERAL}|${REFERENCE_RULE}`, "giu");
const SPECIFIER = new RegExp(LITERAL, "giu");
// An empty specifier names no file either.
const OUTSIDE_REPOSITORY = /^(?:url\(\s*)?(?:["']\s*)?(?:["']?$|(?:https?|data|sass):|\/\/)/iu;

function styleExtension(file: string): string {
  return path.extname(file).toLowerCase();
}

export function isStyleFile(file: string): boolean {
  return STYLE_EXTENSIONS.has(styleExtension(file));
}

/** Whether a style names another file or a package, such as with `@import "./theme.css"`. A URL and a module of Sass itself do not count. */
export function namesOtherFiles(style: string, extension: string): boolean {
  const comments = extension === INDENTED_EXTENSION ? SASS_COMMENT : COMMENT;
  const code = style.replace(comments, (token: string, comment?: string) => comment === undefined ? token : " ");
  const lists = [...code.matchAll(STYLE_TOKEN)].flatMap(([, list]) => list ?? []);
  return lists.some((list) => [...list.matchAll(SPECIFIER)].some(([specifier]) => !OUTSIDE_REPOSITORY.test(specifier)));
}

/** The styles whose references the graph does not show. One that cannot be read, or is too large, may have some. */
export async function stylesNamingOtherFiles(root: string, files: readonly string[]): Promise<string[]> {
  const styles: string[] = [];
  for (const file of files) {
    const text = await readUtf8Within(root, file, MAX_STYLE_BYTES);
    if (text === null || namesOtherFiles(text, styleExtension(file))) styles.push(file);
  }
  return styles;
}
