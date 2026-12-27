import { SyntaxKind } from "typescript/unstable/ast";
import { canContainJsx, scanTypeScriptSyntaxTokensWithTrivia } from "./imports";

/** The tags whose braces hold a type. In others, such as `@example`, an import is only text. */
const TYPE_TAGS: ReadonlySet<string> = new Set([
  "arg", "argument", "augments", "enum", "exception", "extends", "implements", "param", "prop", "property",
  "return", "returns", "satisfies", "template", "this", "throws", "type", "typedef",
]);

/** The modules that the JSDoc of a JavaScript file imports for types. */
export function jsdocModules(file: string, text: string): string[] {
  if (!text.includes("/**") || !text.includes("import")) return [];
  return scanTypeScriptSyntaxTokensWithTrivia(text, canContainJsx(file))
    .filter((token) => token.kind === SyntaxKind.MultiLineCommentTrivia && token.text.startsWith("/**"))
    .flatMap((token) => token.text.slice(0, -"*/".length).split(/(?<=[\s*])@(?=[a-z])/iu).slice(1).flatMap(modulesOfTag));
}

function modulesOfTag(tag: string): string[] {
  const name = /^\w+/u.exec(tag)![0];
  const body = tag.slice(name.length);
  if (name === "import") return [...body.matchAll(/\bfrom[\s*]*["']([^"'\r\n]+)["']/gu)].slice(0, 1).map((match) => match[1]!);
  if (!TYPE_TAGS.has(name)) return [];
  return [...typeOfTag(name, body).matchAll(/\bimport\s*\(\s*["']([^"'\r\n]+)["']/gu)].map((match) => match[1]!);
}

/** The type in braces, which may follow the name of a parameter. `@type` also takes one without braces. */
function typeOfTag(name: string, body: string): string {
  const opening = /^[\s*]*(?:[^\s*{]+[\s*]+)?\{/u.exec(body);
  if (opening !== null) return bracedText(body.slice(opening[0].length));
  return name === "type" ? body : "";
}

/** The text up to the brace that closes the one before it. */
function bracedText(text: string): string {
  let depth = 1;
  for (const { 0: brace, index } of text.matchAll(/[{}]/gu)) {
    depth += brace === "{" ? 1 : -1;
    if (depth === 0) return text.slice(0, index);
  }
  return text;
}
