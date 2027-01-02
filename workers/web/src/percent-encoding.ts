/** The decoded text, or the text itself when an escape in it is broken. */
export function percentDecoded(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
