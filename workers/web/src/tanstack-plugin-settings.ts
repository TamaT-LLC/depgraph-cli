import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens } from "./imports";
import { kindAt, literalOf, type Kinds, type Tokens } from "./tanstack-route-source";

/** What the TanStack plugin in a config module gets. */
export interface PluginSettings {
  isStart: boolean;
  /** Null for a value that is no string literal, and undefined for one that the plugin does not get. */
  stringOf: (name: string) => string | null | undefined;
  has: (name: string) => boolean;
}

const OPENERS: Kinds = new Set([SyntaxKind.OpenBraceToken, SyntaxKind.OpenParenToken, SyntaxKind.OpenBracketToken]);
const CLOSERS: Kinds = new Set([SyntaxKind.CloseBraceToken, SyntaxKind.CloseParenToken, SyntaxKind.CloseBracketToken]);
/** A string before another token is a part of an expression. */
const STRING_ENDS: Kinds = new Set([SyntaxKind.CommaToken, SyntaxKind.CloseBraceToken, SyntaxKind.AsKeyword, SyntaxKind.SatisfiesKeyword]);
/** `tanstackStart`, `tanstackRouter`, and names of earlier versions such as `TanStackRouterVite`. */
const PLUGIN_NAME = /^tanstack(?:start|router)/iu;

/** The tokens between the parentheses of a call. */
function argumentTokens(tokens: Tokens, openIndex: number): Tokens {
  const inner = tokens.slice(openIndex + 1);
  let depth = 0;
  const end = inner.findIndex(({ kind }) => {
    if (OPENERS.has(kind)) depth += 1;
    else if (CLOSERS.has(kind)) depth -= 1;
    return depth < 0;
  });
  return inner.slice(0, end < 0 ? inner.length : end);
}

function pluginCalls(tokens: Tokens): Array<{ name: string; options: Tokens }> {
  return tokens.flatMap(({ text }, index) => (
    PLUGIN_NAME.test(text) && kindAt(tokens, index + 1) === SyntaxKind.OpenParenToken ? [{ name: text, options: argumentTokens(tokens, index + 1) }] : []
  ));
}

/** Whether a call states all its options in place. `tanstackRouter(options)` and `{ ...options }` name an object of the file. */
function isInPlace({ options }: { options: Tokens }): boolean {
  return options.length === 0 || (kindAt(options, 0) === SyntaxKind.OpenBraceToken && !options.some(({ kind }) => kind === SyntaxKind.DotDotDotToken));
}

const isNamed = (tokens: Tokens, index: number, name: string): boolean => [name, `"${name}"`, `'${name}'`].includes(tokens[index]!.text);

/** The indexes behind the colons of a property. */
function valueIndexes(tokens: Tokens, name: string): number[] {
  return tokens.flatMap((_, index) => (isNamed(tokens, index, name) && kindAt(tokens, index + 1) === SyntaxKind.ColonToken ? [index + 2] : []));
}

function stringAt(tokens: Tokens, index: number): string | null {
  const string = literalOf(tokens[index]);
  return string && STRING_ENDS.has(kindAt(tokens, index + 1)) ? string.value : null;
}

/** Whether `{ name }` states a property. */
function hasShorthand(tokens: Tokens, name: string): boolean {
  return tokens.some(({ text }, index) => (
    text === name && STRING_ENDS.has(kindAt(tokens, index + 1)) && [SyntaxKind.OpenBraceToken, SyntaxKind.CommaToken].includes(kindAt(tokens, index - 1)!)
  ));
}

/**
 * Reads the settings of the plugin from the tokens of a config module. Without a call that states its options in place,
 * a property anywhere in the file counts, but a mere name does not, because it can be a parameter or a variable.
 */
export function readPluginSettings(source: string): PluginSettings {
  const tokens = scanTypeScriptSyntaxTokens(source);
  const calls = pluginCalls(tokens);
  const isScoped = calls.length > 0 && calls.every(isInPlace);
  const options = isScoped ? calls.flatMap((call) => call.options) : tokens;
  return {
    isStart: calls.some(({ name }) => /start/iu.test(name)),
    has: (name) => valueIndexes(options, name).length > 0,
    stringOf: (name) => {
      const values = valueIndexes(options, name).map((index) => stringAt(options, index));
      const [value = isScoped && hasShorthand(options, name) ? null : undefined] = values;
      // A type or another object can have the name too.
      return values.find((string) => string !== null) ?? value;
    },
  };
}
