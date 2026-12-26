import { SyntaxKind } from "typescript/unstable/ast";
import { scanTypeScriptSyntaxTokens } from "./imports";
import { importClauses, kindAt, literalOf, type Kinds, type Tokens } from "./tanstack-route-source";

/** What the TanStack plugin in a config module gets. */
export interface PluginSettings {
  isStart: boolean;
  /** Null for a value that is no string literal, and undefined for one that the plugin does not get. */
  stringOf: (name: string) => string | null | undefined;
  /** Whether the call of the plugin itself has the property. */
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

/** The names behind `import { tanstackStart as start }`. */
function importAliases(tokens: Tokens): ReadonlyMap<string, string> {
  return new Map(tokens.flatMap(({ text }, index) => (
    PLUGIN_NAME.test(text) && kindAt(tokens, index + 1) === SyntaxKind.AsKeyword ? [[tokens[index + 2]!.text, text] as const] : []
  )));
}

interface PluginCall {
  name: string;
  options: Tokens;
}

function pluginCalls(tokens: Tokens): PluginCall[] {
  const aliases = importAliases(tokens);
  return tokens
    .map(({ text }, index) => ({ name: aliases.get(text) ?? text, index }))
    .filter(({ name, index }) => PLUGIN_NAME.test(name) && kindAt(tokens, index + 1) === SyntaxKind.OpenParenToken)
    .map(({ name, index }) => ({ name, options: argumentTokens(tokens, index + 1) }));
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

function usesImport(tokens: Tokens, { options }: PluginCall): boolean {
  const imported = new Set(importClauses(tokens).flatMap(({ start, end }) => tokens.slice(start, end - 1).map(({ text }) => text)));
  return options.some(({ kind, text }) => kind === SyntaxKind.Identifier && imported.has(text));
}

/** Whether `{ router }` or `{ router: options }` names an object of the file. */
function hasNamedObject(tokens: Tokens, name: string): boolean {
  return hasShorthand(tokens, name) || valueIndexes(tokens, name).some((index) => kindAt(tokens, index) !== SyntaxKind.OpenBraceToken);
}

/** Whether a call states all its options in place, unlike `tanstackRouter(options)` and `tanstackRouter({ ...options })`. */
function isInPlace({ options }: PluginCall): boolean {
  if (options.length === 0) return true;
  return kindAt(options, 0) === SyntaxKind.OpenBraceToken
    && !options.some(({ kind }) => kind === SyntaxKind.DotDotDotToken)
    && !["router", "tsr"].some((name) => hasNamedObject(options, name));
}

/**
 * Reads the settings of the plugin from the tokens of a config module. Unless each call states its options in place, a
 * property anywhere in the file counts.
 */
export function readPluginSettings(source: string): PluginSettings {
  const tokens = scanTypeScriptSyntaxTokens(source);
  const calls = pluginCalls(tokens);
  const isScoped = calls.length > 0 && calls.every(isInPlace);
  // The options can then state any setting in the other module.
  const isHidden = !isScoped && calls.some((call) => usesImport(tokens, call));
  const options = isScoped ? calls.flatMap((call) => call.options) : tokens;
  return {
    isStart: calls.some(({ name }) => /start/iu.test(name)),
    has: (name) => calls.some((call) => valueIndexes(call.options, name).length > 0),
    stringOf: (name) => {
      const values = valueIndexes(options, name).map((index) => stringAt(options, index));
      const [value = isHidden || (calls.length > 0 && hasShorthand(options, name)) ? null : undefined] = values;
      // A type or another object can have the name too.
      return values.find((string) => string !== null) ?? value;
    },
  };
}
