import { existsSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";

// Node は通常、モジュールの URL だけシンボリックリンクを解決する。
export function isEntryPoint(url) {
  const path = process.argv[1];
  if (!path) return false;
  if (url === pathToFileURL(path).href) return true;
  return existsSync(path) && url === pathToFileURL(realpathSync(path)).href;
}
