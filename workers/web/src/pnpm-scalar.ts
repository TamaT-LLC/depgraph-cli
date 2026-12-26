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
  const value = text.split(/\s#/u, 1)[0]!.trim();
  return value.length > 0 ? value : null;
}

function isPnpmControlCharacter(character: string): boolean {
  const code = character.charCodeAt(0);
  return code < 0x20 || (code >= 0x7f && code <= 0x9f);
}

function hasPnpmControlCharacter(value: string): boolean {
  return [...value].some(isPnpmControlCharacter);
}

/**
 * Parse one static pnpm workspace scalar without evaluating YAML features.
 * This mirrors the planner's conservative parser: quoted strings are
 * decoded, plain scalars retain `#` unless it starts a comment, and aliases,
 * tags, and flow collections are rejected instead of widening the workspace.
 */
function decodePnpmPattern(trimmed: string): string | null {
  if (trimmed.startsWith('"')) return parsePnpmDoubleQuotedPattern(trimmed);
  if (trimmed.startsWith("'")) return parsePnpmSingleQuotedPattern(trimmed);
  return parsePnpmPlainPattern(trimmed);
}

function hasPnpmPatternBounds(value: string): boolean {
  return value.length > 0
    && Buffer.byteLength(value, "utf8") <= MAX_PNPM_PATTERN_BYTES
    && !hasPnpmControlCharacter(value);
}

function isPnpmPatternPrefixAllowed(value: string, trimmed: string): boolean {
  return !/^[&*[{]/u.test(value) || /^['"]/u.test(trimmed);
}

export function parsePnpmPattern(text: string): string | null {
  const trimmed = text.trim();
  const value = decodePnpmPattern(trimmed);
  if (value === null || !hasPnpmPatternBounds(value)) return null;
  return isPnpmPatternPrefixAllowed(value, trimmed) ? value : null;
}
