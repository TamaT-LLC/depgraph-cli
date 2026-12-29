const UNUSABLE_PATH = /[\0\\]|^\/|^[A-Z]:|%(?:2f|5c)/iu;
const FORBIDDEN_SEGMENT = /^(?:\.{0,2}|node_modules)$/iu;

/** Whether `exports` or `imports` may name the target. One of `exports` is a path inside the package. */
export function packageTargetIsSyntacticallyValid(value: string, targetKind: "exports" | "imports"): boolean {
  if (UNUSABLE_PATH.test(value)) return false;
  if (value.startsWith("./")) {
    return !value.slice(2).split("/").some((segment) => FORBIDDEN_SEGMENT.test(segment.replaceAll(/%2e/giu, ".")));
  }
  return targetKind === "imports" && !/^\.\.?(?:\/|$)/u.test(value);
}
