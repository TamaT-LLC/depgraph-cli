import { SyntaxKind } from "typescript/unstable/ast";
import { canContainJsx, scanTypeScriptSyntaxTokensWithTrivia } from "./imports";

/**
 * The tags that hold a type. In others, such as `@example`, an import is only
 * text. One in the prose after a type counts too, because a missed import would
 * give the file the types of another condition.
 */
const TYPE_TAGS: ReadonlySet<string> = new Set([
  "arg", "argument", "augments", "exception", "extends", "implements", "param", "prop", "property",
  "return", "returns", "satisfies", "template", "this", "throws", "type", "typedef",
]);

const BACKTICK_SPANS = /```[\s\S]*?```|`[^`\r\n]*`/gu;

/** The modules that JSDoc imports for types. The compiler reads it only in a JavaScript file. */
export function jsdocModules(file: string, text: string): string[] {
  if (!/\.[cm]?jsx?$/iu.test(file) || !text.includes("/**") || !text.includes("import")) return [];
  return scanTypeScriptSyntaxTokensWithTrivia(text, canContainJsx(file))
    .filter((token) => token.kind === SyntaxKind.MultiLineCommentTrivia && token.text.startsWith("/**"))
    .flatMap((token) => tagsOf(token.text.slice(0, -"*/".length)).flatMap(modulesOfTag));
}

const TAG_START = /(?<=[\s*}])@(?=[A-Za-z])/gu;

/** Each tag of a comment without its `@`. A line with a placeholder in backticks is a template literal type, not a code sample. */
function tagsOf(comment: string): string[] {
  return comment
    .replace(BACKTICK_SPANS, (span) => /^`[^`]*\$\{/u.test(span) ? span.replace(TAG_START, "") : "")
    .split(TAG_START)
    .slice(1);
}

function modulesOfTag(tag: string): string[] {
  const name = /^\w+/u.exec(tag)![0];
  const body = tag.slice(name.length);
  if (name === "import") return [...body.matchAll(/\bfrom[\s*]*["']([^"'\r\n]+)["']/gu)].slice(0, 1).map((match) => match[1]!);
  if (!TYPE_TAGS.has(name)) return [];
  return [...body.matchAll(/\bimport\s*\(\s*["']([^"'\r\n]+)["']/gu)].map((match) => match[1]!);
}
