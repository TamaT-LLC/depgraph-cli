import type { JsonValue } from "./types";

export function objectValue(value: JsonValue | undefined, field: string): Record<string, JsonValue> {
  if (value === null || value === undefined || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${field} must be an object`);
  }
  return value;
}

export function stringValue(value: JsonValue | undefined, field: string): string {
  if (typeof value !== "string" || value.length === 0) throw new Error(`${field} must be a non-empty string`);
  return value;
}

/** `push(...items)` fails on a list as long as a large file can make it. */
export function appendAll<T>(target: T[], items: readonly T[]): void {
  for (const item of items) target.push(item);
}

export function appendGroupedItem<K, V>(groups: Map<K, V[]>, key: K, value: V): void {
  const list = groups.get(key);
  if (list === undefined) groups.set(key, [value]);
  else list.push(value);
}

export function mergeConsistentRecord<T extends { readonly id: string }>(
  target: Map<string, T>,
  record: T,
  conflictMessage: string,
): void {
  const existing = target.get(record.id);
  if (existing && JSON.stringify(existing) !== JSON.stringify(record)) throw new Error(conflictMessage);
  target.set(record.id, existing ?? record);
}
