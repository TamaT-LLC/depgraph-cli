import path from "node:path";

const STYLE_EXTENSIONS = new Set([".css", ".less", ".sass", ".scss"]);

// Comments and strings come first, so that nothing inside them starts a rule.
const COMMENT_OR_STRING = String.raw`/\*[^]*?(?:\*/|$)|//[^\r\n]*|"(?:\\[^]|[^"\\\r\n])*"|'(?:\\[^]|[^'\\\r\n])*'|\burl\([^)]*`;
const REFERENCE_RULE = String.raw`@(?:import|use|forward|reference|plugin|config)\s*(?:\([^()"'@]*\)\s*)?(?:url\(\s*["']?|["'])\s*([^"')\s]+)`;
const STYLE_TOKEN = new RegExp(`${COMMENT_OR_STRING}|${REFERENCE_RULE}`, "giu");
const OUTSIDE_REPOSITORY = /^(?:(?!pkg:)[a-z][a-z\d+.-]*:|\/\/)/iu;

export function isStyleFile(file: string): boolean {
  return STYLE_EXTENSIONS.has(path.extname(file).toLowerCase());
}

/** Whether a style names another file or a package, such as with `@import "./theme.css"`. A URL and a module of Sass itself do not count. */
export function namesOtherFiles(style: string): boolean {
  return [...style.matchAll(STYLE_TOKEN)].some(([, specifier]) => specifier !== undefined && !OUTSIDE_REPOSITORY.test(specifier));
}
