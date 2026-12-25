/**
 * Node.js builtin modules, fixed here so that a scan does not depend on the
 * Node.js version that runs the worker. The union covers Node.js 24 and 26.
 * depgraph-core keeps the same unprefixed list in
 * `analysis_plan/web_imports.rs`; a test there compares the two.
 */
const UNPREFIXED_NODE_BUILTINS = [
  "_http_agent",
  "_http_client",
  "_http_common",
  "_http_incoming",
  "_http_outgoing",
  "_http_server",
  "_stream_duplex",
  "_stream_passthrough",
  "_stream_readable",
  "_stream_transform",
  "_stream_wrap",
  "_stream_writable",
  "_tls_common",
  "_tls_wrap",
  "assert",
  "assert/strict",
  "async_hooks",
  "buffer",
  "child_process",
  "cluster",
  "console",
  "constants",
  "crypto",
  "dgram",
  "diagnostics_channel",
  "dns",
  "dns/promises",
  "domain",
  "events",
  "fs",
  "fs/promises",
  "http",
  "http2",
  "https",
  "inspector",
  "inspector/promises",
  "module",
  "net",
  "os",
  "path",
  "path/posix",
  "path/win32",
  "perf_hooks",
  "process",
  "punycode",
  "querystring",
  "readline",
  "readline/promises",
  "repl",
  "stream",
  "stream/consumers",
  "stream/promises",
  "stream/web",
  "string_decoder",
  "sys",
  "timers",
  "timers/promises",
  "tls",
  "trace_events",
  "tty",
  "url",
  "util",
  "util/types",
  "v8",
  "vm",
  "wasi",
  "worker_threads",
  "zlib",
] as const;

/**
 * Builtins listed only with the `node:` prefix; the bare name is an ordinary
 * package. The value is the CLI flag without which Node.js 26 cannot load the
 * module, or null when it needs none. With their flag set, Node.js also reads
 * the bare `stream/iter` and `zlib/iter` as builtins, but a scan cannot know
 * that the flag is set.
 */
const PREFIX_ONLY_NODE_BUILTINS: ReadonlyMap<string, string | null> = new Map([
  ["node:bench", "--experimental-bench"],
  ["node:bench/reporters", "--experimental-bench"],
  ["node:dtls", "--experimental-dtls"],
  ["node:ffi", null],
  ["node:quic", "--experimental-quic"],
  ["node:sea", null],
  ["node:sqlite", null],
  ["node:stream/iter", "--experimental-stream-iter"],
  ["node:test", null],
  ["node:test/reporters", null],
  ["node:vfs", "--experimental-vfs"],
  ["node:zlib/iter", "--experimental-stream-iter"],
]);

const NODE_BUILTIN_LOCATORS: ReadonlyMap<string, string> = new Map([
  ...UNPREFIXED_NODE_BUILTINS.flatMap((name) => [[name, `node:${name}`], [`node:${name}`, `node:${name}`]] as const),
  ...[...PREFIX_ONLY_NODE_BUILTINS.keys()].map((specifier) => [specifier, specifier] as const),
]);

/** Every specifier that Node.js 24 or 26 resolves to a builtin. */
export const NODE_BUILTIN_SPECIFIERS: readonly string[] = [...NODE_BUILTIN_LOCATORS.keys()];

/** The canonical `node:` identity of a builtin specifier, or null for any other specifier. */
export function nodeBuiltinLocator(specifier: string): string | null {
  return NODE_BUILTIN_LOCATORS.get(specifier) ?? null;
}

/** The Node.js CLI flag without which the builtin cannot be loaded, if any. */
export function nodeBuiltinCliFlag(locator: string): string | null {
  return PREFIX_ONLY_NODE_BUILTINS.get(locator) ?? null;
}
