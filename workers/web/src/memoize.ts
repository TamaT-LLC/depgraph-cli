import type { SourceFile } from "typescript/unstable/ast";

export function memoize<K, T extends NonNullable<unknown>>(
  cache: { get(key: K): T | undefined; set(key: K, value: T): unknown },
  key: K,
  compute: () => T,
): T {
  const existing = cache.get(key);
  if (existing !== undefined) return existing;
  const computed = compute();
  cache.set(key, computed);
  return computed;
}

/**
 * Remember what `compute` derives from a syntax tree for as long as the tree
 * itself is in use. A tree never changes, and a kept compiler hands the same
 * tree of an unchanged file to every analysis unit.
 */
export function perSourceFile<T extends object>(compute: (sourceFile: SourceFile) => T): (sourceFile: SourceFile) => T {
  const known = new WeakMap<SourceFile, T>();
  return (sourceFile) => memoize(known, sourceFile, () => compute(sourceFile));
}
