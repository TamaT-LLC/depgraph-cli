const MAX_PNPM_PATTERN_BYTES = 4_096;

function hasValidPnpmScalarSuffix(text: string, consumed: number): boolean {
  const suffix = text.slice(consumed).trim();
  return suffix.length === 0 || suffix.startsWith("#");
}

function parsePnpmJsonString(text: string): string | null {
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "string" ? value : null;
  } catch {
    return null;
  }
}

function parsePnpmDoubleQuotedPattern(text: string): string | null {
  const match = text.match(/^"(?:\\[\s\S]|[^"\\])*"/u);
  if (match === null) return null;
  if (!hasValidPnpmScalarSuffix(text, match[0].length)) return null;
  return parsePnpmJsonString(match[0]);
}

function parsePnpmSingleQuotedPattern(text: string): string | null {
  const match = text.match(/^'((?:''|[^'])*)'/u);
  if (match === null) return null;
  if (!hasValidPnpmScalarSuffix(text, match[0].length)) return null;
  return match[1]!.replaceAll("''", "'");
}

function parsePnpmPlainPattern(text: string): string | null {
  const value = text.split(" #", 1)[0]!.trim();
  return value.length > 0 ? value : null;
}

function isPnpmControlCharacter(character: string): boolean {
  const code = character.charCodeAt(0);
  return code < 0x20 || (code >= 0x7f && code <= 0x9f);
}

function hasPnpmControlCharacter(value: string): boolean {
  return [...value].some(isPnpmControlCharacter);
}

function decodePnpmPattern(trimmed: string): string | null {
  if (trimmed.startsWith('"')) return parsePnpmDoubleQuotedPattern(trimmed);
  if (trimmed.startsWith("'")) return parsePnpmSingleQuotedPattern(trimmed);
  return parsePnpmPlainPattern(trimmed);
}

/** Of any length, because `workspaceGlobs` reports a pattern that is too long and keeps the others. */
export function isPnpmPatternText(value: string): boolean {
  return value.length > 0 && !hasPnpmControlCharacter(value);
}

function isPnpmPatternPrefixAllowed(value: string, trimmed: string): boolean {
  return !/^[&*[{]/u.test(value) || /^['"]/u.test(trimmed);
}

/**
 * Decode one plain or quoted scalar of a pnpm file, which a comment may
 * follow. Aliases and collections are `null`.
 */
export function parsePnpmScalar(text: string): string | null {
  const trimmed = text.trim();
  const value = decodePnpmPattern(trimmed);
  if (value === null || !isPnpmPatternText(value)) return null;
  return isPnpmPatternPrefixAllowed(value, trimmed) ? value : null;
}

/** The same for a key or a value of the lockfile, which has a size limit. */
export function parsePnpmPattern(text: string): string | null {
  const value = parsePnpmScalar(text);
  return value !== null && Buffer.byteLength(value, "utf8") <= MAX_PNPM_PATTERN_BYTES ? value : null;
}
