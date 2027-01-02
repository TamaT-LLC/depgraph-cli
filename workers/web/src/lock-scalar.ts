/** The text of a scalar in a lockfile that is written line by line. */
export function unquoteLockScalar(value: string): string {
  const trimmed = value.trim();
  return trimmed.match(/^(["'])(.*)\1$/su)?.[2] ?? trimmed;
}
