# MCP Agent host operations

This runbook is for an Agent host that launches the packaged `depgraph-mcp`
stdio server. Start with the [read-only default profile](#read-only-default-profile)
below. Copy one privileged profile only when its effects are required; do not
register several profiles for the same repository as an accidental privilege
fallback.

The examples target the published `v0.8.0` Release, which uses Store schema `20`
and retains the v0.6.0 code-health contract/API.
The published `v0.5.4` package is an immutable historical schema-17 baseline.
Keep binaries, workers, and compiler packs from the same release; a schema-20
Store must never be opened by the v0.5.4 or v0.6.x–v0.7.6 binaries.

## Scoped Agent host onboarding

The lifecycle command supports Codex, Claude Code, Cursor, Grok, and
Antigravity. Run it from inside the target Git repository:

```sh
depgraph mcp setup --host codex
```

`--host` accepts `codex`, `claude` (alias `claude-code`), `cursor`, `grok`, and
`antigravity` (alias `agy`). The default
`--scope project` writes the host's repository configuration. `--scope user`
writes its user configuration.

| Host | Project scope | User scope |
|---|---|---|
| Codex | `.codex/config.toml` | `~/.codex/config.toml` |
| Claude Code | `.mcp.json` | `~/.claude.json` |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` |
| Grok | `.grok/config.toml` | `~/.grok/config.toml` |
| Antigravity | `.agents/mcp_config.json` | `~/.gemini/config/mcp_config.json` |

This lifecycle is the only workflow in this runbook that owns a host-file
mutation. It must complete the following sequence before atomically replacing
the selected configuration:

1. Resolve the nearest canonical Git root and reject an invalid worktree
   marker, ambiguous symlink, home directory, or filesystem root before any
   download, scan, or host write.
2. Resolve the exact stable tag `v<invoking CLI version>` and native target
   through the official GitHub release API. Verify the API-provided SHA-256 and
   canonical URL for the release archive/checksum, compiler-pack
   archive/checksum/requirement, and post-publish evidence.
3. 6つの配布物を OS のローカルデータ領域
   (`ProjectDirs::data_local_dir()/mcp/artifacts/<version>/<target>`) で共有する。
   検証済みのファイルは再利用し、ダウンロードしたファイルは検証後にアトミックに配置する。
   展開時には件数とサイズを制限し、絶対パス、親ディレクトリへの移動、リンク、
   特殊ファイル、重複、別パッケージのパスを拒否する。
4. Run the existing package preflight against the extracted `depgraph` before
   scanning. The manifest, evidence, sibling MCP/runner/schema/workers, and
   compiler-pack tree must form one authenticated release closure.
5. Derive the repository-specific Store from canonical root identity outside
   the checkout, run only the default safe scan, and require
   `project_code_executed: false` plus a current completed root-bound snapshot.
6. Run the package preflight again through `initialize`, `tools/list`, and
   `get_context`, then merge the exact read-only entry. Project scope names the
   server `depgraph`. User scope uses a deterministic
   `depgraph-<repository-id>` name so repository bindings do not replace each
   other. No shell expansion, ambient executable lookup, mutation capability,
   or project-exec capability is installed.

Setup is idempotent. A process-held cache file lock serializes setup/update,
does not become stale after termination, and leaves incomplete download and
extraction staging invisible. Repeating setup revalidates the public identity
and cached bytes, reuses a valid snapshot, and leaves an exact existing host
entry unchanged. A path-keyed host configuration lock under the canonical user
home's `.depgraph-mcp-locks` directory is shared across repositories and CLI
versions. It covers each read/merge/write or read/remove/write sequence, so
concurrent user-scope commands cannot overwrite another repository's entry. Two
repositories otherwise share only the verified version/target runtime and
compiler pack; their root, Store, journal, and scoped entries stay separate.

Operate the binding with:

```sh
depgraph mcp status --host codex
depgraph mcp update --host codex
depgraph mcp uninstall --host codex
```

For a user-scoped binding, repeat `--scope user` on `status`, `update`, and
`uninstall`. Omitting it selects project scope and therefore a different entry.

`status` は修復を行わない。公式メタデータの取得前に選択した登録を調べ、
CLI とのバージョン不一致、旧キャッシュへの参照、`depgraph-mcp` または
`--compiler-pack-requirement` のファイル欠損を報告する。問題がなければ、
公式メタデータ、配布物と証跡、展開済みパッケージ、Store と現在のスナップショット、
MCP 接続、検証済みの設定との一致を確認する。

Windows で `status` が示す修復コマンドは PowerShell で実行する。
`--root` と、指定した場合の `--store` は、パス中の `$HOME` などを
そのまま渡せるように単一引用符で囲んである。

`setup` と `update` は、旧キャッシュのファイルが消えていても、登録が対象の
リポジトリ、Store、ホスト向けに生成した読み取り専用の設定と一致すれば、
検証と接続確認を終えてから現行 CLI 版のローカルデータ領域に登録を切り替える。
`update` は毎回、安全なスキャンでスナップショットを更新する。

Setup, update, and uninstall hold the same repository lifecycle lock in the
validated Git metadata directory through the host configuration mutation, so
setup cannot publish a binding after concurrent cleanup. Configuration mutation
also requires the shared path-keyed lock described above.

`uninstall` は、登録がある場合、新旧どちらの配置でも生成した読み取り専用の
起動設定と完全に一致することを確認する。その後、常に永続操作のランナー、
Store の書き込み処理の順で排他ロックを取得する。

It fails before
changing the host file while another lifecycle command, conflicting host-file
mutation, runner, scan, daemon, or Store writer is active. The operation runner
acquires its exclusion before its first journal open. Missing state directories
and persistent lock sentinels are created first, closing the race before initial
Store or journal creation. With both state guards held, it removes only that
host/scope entry. State remains when another entry has the complete owned
launch tuple for the same root and Store and the invoking CLI version and host
target, or conservatively (with a stderr warning) when another host's
configuration path cannot be safely inspected (for example, a symlinked
directory or malformed file); fixing that configuration and rerunning the same
`uninstall` command removes the retained state. A readable past-release or
same-named unrelated entry does not count. Removing
the last current owned entry deletes the exact Store/journal/SQLite/daemon
sidecar family. Empty writer and runner lock sentinels remain in place so
cleanup never unlinks a coordination inode; the shared artifact cache is
retained. A custom global `--store` must be absolute, outside the repository,
and repeated before `mcp` for setup, status, update, and uninstall.

The stable release workflow exercises every supported host in project and user
scope in clean temporary homes on macOS arm64, Linux arm64/x86_64, and
Windows x86_64 after the public post-publish evidence is available. It also
runs repeated setup, status, update, shared-state retention, and final cleanup.

## Low-level host configuration generation

`agent-config` remains the low-level workflow for custom capability profiles or
operators who manage host files themselves. It prints
a verified entry to stdout and never edits a host file or creates/migrates the
Store. Replace the path placeholders below with canonical absolute paths and
`TARGET_TRIPLE` with the release host target; Agent hosts must not rely on shell
or environment expansion.

The command authenticates the supplied inputs against
the official release's closed post-publish evidence, verifies the archive and
exact checksum sidecar, binds the extracted manifest to that archive, checks
every MCP/runner/schema/worker sibling, validates the compiler pack and fixed
root/Store snapshot, and performs `initialize`, `tools/list`, and `get_context`
before printing a host entry. The default profile is `read`; stdout contains
only the requested configuration and no host file is edited. Diagnostics and
the exact capability closure and effect summary go to stderr.

Download `release-post-publish-evidence-RELEASE_TAG.json` from the same
[official GitHub Release](https://github.com/TamaT-LLC/depgraph-cli/releases),
then obtain that asset's SHA-256 independently from GitHub's release-asset API
over HTTPS. Strip the `sha256:` prefix and pass the remaining 64 lowercase hex
characters below. Do not calculate this trusted value from the downloaded
evidence file or any local archive/sidecar: that would make a forged local set
self-authenticating. For example, the API field can be read with

```sh
gh api "repos/TamaT-LLC/depgraph-cli/releases/tags/RELEASE_TAG" \
  --jq '.assets[] | select(.name == "release-post-publish-evidence-RELEASE_TAG.json") | .digest | sub("^sha256:"; "")'
```

```sh
/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph agent-config \
  --root /absolute/path/to/repository \
  --store /absolute/path/to/state/depgraph.sqlite \
  --release-archive /absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE.tar.gz \
  --release-checksum /absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE.tar.gz.sha256 \
  --release-evidence /absolute/path/to/release-post-publish-evidence-RELEASE_TAG.json \
  --trusted-release-evidence-sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --release-manifest /absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/release-manifest.json \
  --compiler-pack-requirement /absolute/path/to/depgraph-compiler-pack-0.8.0-TARGET_TRIPLE.requirement.json \
  --host codex
```

Use the matching `.zip` and `.zip.sha256` paths on Windows. `--host` accepts
`codex`, `claude-desktop`, or `vscode`. A missing current snapshot fails before
server launch and reports an exact argv array for a separate safe scan; the
onboarding command itself never creates or migrates the Store. Non-read
profiles are selected explicitly with `--profile store-write`,
`repository-write`, `daemon-control`, `project-exec`, or `full` and require
`--acknowledge-privileged-effects`. `project-exec`/`full` also require
`--acknowledge-project-exec-human-confirmation`.

## Read-only default profile

This is the default read-only launch command. `agent-config` generates this
profile unless another one is requested, and `mcp setup` installs the same
read-only capability. Start every Agent host with this profile.

<!-- depgraph-mcp-package-smoke:command -->
```sh
/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph-mcp \
  --root /absolute/path/to/repository \
  --store /absolute/path/to/state/depgraph.sqlite \
  --capability read \
  --compiler-pack-requirement /absolute/path/to/compiler-pack-requirement.json \
  --log-level warn
```

The equivalent Claude Desktop entry is read-only. This is also the generic JSON
form to copy unless an operator has approved a narrower privileged use case.

<!-- depgraph-mcp-package-smoke:read -->
```json
{
  "mcpServers": {
    "depgraph": {
      "command": "/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph-mcp",
      "args": [
        "--root", "/absolute/path/to/repository",
        "--store", "/absolute/path/to/state/depgraph.sqlite",
        "--capability", "read",
        "--compiler-pack-requirement", "/absolute/path/to/compiler-pack-requirement.json",
        "--log-level", "warn"
      ]
    }
  }
}
```

The fixed root and store form a trust boundary: use a separate private store per
repository, keep it outside the repository when possible, and launch the MCP
server, sibling operation runner, schema, manifest, and workers from one
official-evidence-bound release archive. stdout is reserved for
newline-delimited MCP JSON-RPC; bounded diagnostics go to stderr.

Privileged profiles are explicit replacements for the read-only entry, not a
runtime elevation mechanism. Complete Agent host examples for `store-write`,
`repository-write`, `daemon-control`, `project-exec`, and `full`, together with
human-confirmation rules, durable polling/reconnect/cancel, timeout and TTL
values, upgrade/rollback steps, and troubleshooting, are in the
sections below.
In particular, `acknowledgement: true` on `resolve_build_submit` only records an
independent host decision; it does not grant `project-exec` or replace human
confirmation. Only enforced isolation plus a successful source postflight can
claim source non-mutation; best-effort isolation cannot.

The [packaged MCP Agent dogfood benchmark](agent-dogfood-benchmark.md)
compares the same fixed code-investigation corpus with and without this MCP
server. The checked-in `v0.5.0-rc.7` evidence records all three samples per arm,
91.67% MCP accuracy, 100% major-claim recall, zero false exact claims, and a
side-effect-free read-only run.

## Protocol budgets and message limits

Modern protocol `2026-07-28` can negotiate MCP Tasks. Its `taskId` is the same
durable ID exposed by `operation_get`, `operation_result`, and
`operation_cancel`; legacy `2025-11-25` and Tasks-unaware hosts use those
portable tools directly. stdio disconnect does not cancel work. Reconnect with
the same root, store, capability profile, and compiler-pack requirement, then
poll the saved ID. Read calls have a 30-second budget, durable submission has a
2-second handle-return budget, and an accepted operation has a one-hour
execution deadline. Follow the returned `pollIntervalMs`,
`execution_deadline_ms`, and `retain_until_ms` rather than guessing locally.

Inbound MCP JSON messages are limited to 1 MiB before JSON deserialization;
the server fails closed when that bound is exceeded. The requirement file must
be a regular non-symlink file no larger than 1 MiB; its manifest, closed tree,
host/target, checksum reference, and artifact integrity are verified by
`depgraph-core` before the server accepts MCP input.

## Fixed trust boundary

Treat the release directory, official post-publish evidence, repository root,
store path, and compiler-pack requirement as one operator-approved launch
tuple.

- Download `release-post-publish-evidence-<tag>.json` from the official
  `TamaT-LLC/depgraph-cli` GitHub Release. Obtain its asset digest independently
  from GitHub's release-asset API over HTTPS and pass the bare 64-character
  digest with `--trusted-release-evidence-sha256`. Never derive that trusted
  digest from the local evidence file, archive, checksum, or manifest.
- Pass the evidence file with `--release-evidence`. `agent-config` requires the
  exact official repository, product version/canonical tag, allowed signed-tag
  result, all-green eleven-job Full CI and release workflow identities, and the
  sorted 51-asset public closure. It binds the selected archive, checksum, and
  target compiler-pack requirement by exact filename, size, and SHA-256.
- Verify the release checksum and `release-manifest.json`, then use
  `bin/depgraph-mcp` from that evidence-bound extracted release. The sibling
  operation runner, schema, workers, and manifest must remain from the same
  archive.
- Replace every `/absolute/path/to/...` placeholder below with a canonical
  absolute path and `TARGET_TRIPLE` with the release host target before saving
  host configuration. These are documentation placeholders, not environment
  variables for the host to expand.
- `--root` is an existing repository directory. The server seals that root for
  its lifetime; repository-relative input and output cannot switch roots.
- `--store` is one fixed absolute SQLite file for that root. Keep it outside the
  repository when possible, grant it only to the OS account running the Agent
  host, and never share it between unrelated roots. The durable journal is the
  sibling `<store>.operations.sqlite`; WAL/SHM and the runner purge lock are
  part of the same private state boundary.
- The compiler-pack requirement must be a regular, non-symlink file no larger
  than 1 MiB. Its host, target, release checksum reference, manifest, and closed
  pack tree are verified before the server accepts MCP input.
- Server authorization is static. Changing a host allow option requires a new
  server process; an MCP tool request cannot grant a capability to itself.

The read-only entry in [Read-only default profile](#read-only-default-profile)
is the default. The following examples are complete
replacement entries, not arguments to append to that running entry.

## Generated host quickstarts

Run the packaged `depgraph agent-config` command from
[Low-level host configuration generation](#low-level-host-configuration-generation)
with one of
the following `--host` values and redirect stdout only after reviewing stderr.
The command never discovers or writes a host configuration path. A successful
diagnostic names the authenticated official release tag and evidence digest.
Merge the single generated `depgraph` entry into an existing host file
yourself; do not replace unrelated host settings.

For Codex, use `--host codex` and merge the output into user
`~/.codex/config.toml` or a trusted project's `.codex/config.toml`. The
read-only profile may be approved statically because its server catalog has no
mutation or project-execution tool; privileged profiles render `prompt`
instead.

<!-- depgraph-agent-config:codex -->
```toml
[mcp_servers.depgraph]
command = "/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph-mcp"
args = ["--root", "/absolute/path/to/repository", "--store", "/absolute/path/to/state/depgraph.sqlite", "--capability", "read", "--compiler-pack-requirement", "/absolute/path/to/compiler-pack-requirement.json", "--log-level", "warn"]
enabled = true
required = true
default_tools_approval_mode = "approve"
```

For Claude Desktop, use `--host claude-desktop`; the exact read-only output is
the read-only `mcpServers` JSON above.

For GitHub Copilot in VS Code, use `--host vscode` and merge the following entry
into the `mcpServers` object of user `~/.copilot/mcp-config.json`
(`$COPILOT_HOME/mcp-config.json` when `COPILOT_HOME` is set) or `.mcp.json` at
the workspace root. Do not add it to `.vscode/mcp.json` or the profile
`mcp.json`. They use a top-level `servers` object and belong to the Local
harness, which the
[VS Code MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)
schedules for removal in February 2027. To move an entry that an earlier
`agent-config` generated for those files, generate it again and merge it into
one of the files above.

Claude Code reads the same workspace `.mcp.json`, and
`depgraph mcp setup --host claude` manages the `depgraph` entry in it. That
command recognizes only an entry with exactly `command` and `args`, so it
refuses to replace this one, and `mcp status`, `update`, and `uninstall` refuse
it too. In a repository that uses that command, merge this entry into the user
file instead.

<!-- depgraph-agent-config:vscode -->
```json
{
  "mcpServers": {
    "depgraph": {
      "type": "stdio",
      "command": "/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph-mcp",
      "args": [
        "--root",
        "/absolute/path/to/repository",
        "--store",
        "/absolute/path/to/state/depgraph.sqlite",
        "--capability",
        "read",
        "--compiler-pack-requirement",
        "/absolute/path/to/compiler-pack-requirement.json",
        "--log-level",
        "warn"
      ]
    }
  }
}
```

All three formats carry the same absolute launch tuple and exact capability
closure. They do not contain shell expansion, ambient `PATH` lookup, checkout
worker overrides, or a host-file destination.

## Dogfood setup classification

The fixed v0.5.0-rc.7 dogfood evidence recorded zero `setup_blocker`,
`tool_or_schema_missing`, `agent_misuse`, `excessive_context`, and
`host_failure` results across all three MCP samples. The remaining onboarding
risks were therefore classified before implementation rather than inferred
from selected failures:

| Priority | Observed or residual risk | Resolution |
| --- | --- | --- |
| P0 | No observed blocking setup failure | Keep the checked-in 3/3 setup-success gate and do not invent a fallback package path |
| P1 | Manual archive, manifest, target, binary, root, Store, and requirement path mixing | `agent-config` authenticates the official public asset closure through an independently obtained evidence digest and binds the complete tuple before starting the server |
| P1 | Accidental privileged profile or treating acknowledgement as authorization | Read-only remains the default; effect acknowledgement and a separate project-exec human-confirmation responsibility are mandatory |
| P2 | Excessive tool/result context or misuse | The observed 207,684-byte median remained below the 327,680-byte gate with zero typed misuse; hosts may further allow-list task-specific read tools without changing server authority |
| P2 | Empty Store or no current snapshot discovered only after host startup | Preflight stops before launch and returns the packaged safe-scan argv as a distinct Store-write preparation step |

The compiler-pack requirement remains mandatory for read-only startup. The
dogfood evidence achieved 3/3 setup success with the existing requirement and
showed no blocker that would justify weakening the single verified startup
tuple. Consequently this onboarding task makes no capability-authority change
and needs no additional ADR. ADR-011 separately defines the v0.6 release
boundary.

## Store-write profile

Use this profile only for safe scan submission and validated runtime-trace
import. It grants `read` plus `store-write`; it does not permit repository file
writes, daemon control, or project-code execution.

<!-- depgraph-mcp-package-smoke:store-write -->
```json
{
  "mcpServers": {
    "depgraph": {
      "command": "/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph-mcp",
      "args": [
        "--root", "/absolute/path/to/repository",
        "--store", "/absolute/path/to/state/depgraph.sqlite",
        "--capability", "read",
        "--capability", "store-write",
        "--compiler-pack-requirement", "/absolute/path/to/compiler-pack-requirement.json",
        "--log-level", "warn"
      ]
    }
  }
}
```

## Repository-write profile

Use this profile only for fixed-root initialization and confined atomic graph
export. It grants `read` plus `repository-write`; protected store/journal paths,
symlinks, reparse points, and repository escapes remain denied.

<!-- depgraph-mcp-package-smoke:repository-write -->
```json
{
  "mcpServers": {
    "depgraph": {
      "command": "/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph-mcp",
      "args": [
        "--root", "/absolute/path/to/repository",
        "--store", "/absolute/path/to/state/depgraph.sqlite",
        "--capability", "read",
        "--capability", "repository-write",
        "--compiler-pack-requirement", "/absolute/path/to/compiler-pack-requirement.json",
        "--log-level", "warn"
      ]
    }
  }
}
```

## Daemon-control profile

Use this profile only when the Agent must start or stop the watcher daemon. The
valid closure is `read` plus `store-write` plus `daemon-control`; omitting
`store-write` fails server startup.

<!-- depgraph-mcp-package-smoke:daemon-control -->
```json
{
  "mcpServers": {
    "depgraph": {
      "command": "/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph-mcp",
      "args": [
        "--root", "/absolute/path/to/repository",
        "--store", "/absolute/path/to/state/depgraph.sqlite",
        "--capability", "read",
        "--capability", "store-write",
        "--capability", "daemon-control",
        "--compiler-pack-requirement", "/absolute/path/to/compiler-pack-requirement.json",
        "--log-level", "warn"
      ]
    }
  }
}
```

## Project-exec profile

Use this profile only when the host has a real human-confirmation gate for
project code. The valid closure is `read` plus `store-write` plus
`project-exec`; omitting `store-write` fails server startup.

<!-- depgraph-mcp-package-smoke:project-exec -->
```json
{
  "mcpServers": {
    "depgraph": {
      "command": "/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph-mcp",
      "args": [
        "--root", "/absolute/path/to/repository",
        "--store", "/absolute/path/to/state/depgraph.sqlite",
        "--capability", "read",
        "--capability", "store-write",
        "--capability", "project-exec",
        "--compiler-pack-requirement", "/absolute/path/to/compiler-pack-requirement.json",
        "--log-level", "warn"
      ]
    }
  }
}
```

## Full profile

This profile exposes every effect and should be exceptional. Prefer a smaller
single-purpose profile so a compromised Agent cannot fall through to unrelated
effects.

<!-- depgraph-mcp-package-smoke:full -->
```json
{
  "mcpServers": {
    "depgraph": {
      "command": "/absolute/path/to/depgraph-0.8.0-TARGET_TRIPLE/bin/depgraph-mcp",
      "args": [
        "--root", "/absolute/path/to/repository",
        "--store", "/absolute/path/to/state/depgraph.sqlite",
        "--capability", "read",
        "--capability", "store-write",
        "--capability", "repository-write",
        "--capability", "daemon-control",
        "--capability", "project-exec",
        "--compiler-pack-requirement", "/absolute/path/to/compiler-pack-requirement.json",
        "--log-level", "warn"
      ]
    }
  }
}
```

## Capability and confirmation policy

| Profile | Discoverable effects | Host policy |
| --- | --- | --- |
| `read` | bounded context, graph, query, validation, artifact, status, and operation recovery reads | Default; no mutation or project execution |
| `store-write` | safe scan and runtime-trace import | Confirm the selected fixed store/root; no project-code prompt is needed for a safe scan |
| `repository-write` | repository init and confined file export | Confirm destination and overwrite intent before the tool call |
| `daemon-control` | durable daemon start/stop | Confirm the fixed root and the persistent background-process effect |
| `project-exec` | supervised resolve-build submission | Require an independent human decision for every request that can execute project code |
| `full` | all of the above | Apply every relevant confirmation; do not treat this as a convenient default |

For `resolve_build_submit`, four gates have different jobs:

1. The host decides whether a human approved this repository and invocation.
2. Static `project-exec` capability makes the tool discoverable and lets the
   server authorize the recorded capability set.
3. `acknowledgement: true` records that the host already made that decision. It
   is neither authorization nor a substitute for human confirmation. A false or
   missing acknowledgement is rejected before store or child-process effects.
4. The verified compiler-pack requirement supplies release-bound execution
   authority; it is rechecked by the sibling runner.

Project execution always uses a staged, secrets-cleared supervised workspace,
bounded output, timeout, cancellation, and process-tree cleanup. Only
`enforced` Linux namespace isolation plus a successful source postflight can
claim source non-mutation. A `best-effort` result reports that it cannot prevent
source mutation even when the postflight happens to match; the host must not
upgrade that claim.

## Durable operation polling and reconnect

Modern clients negotiate protocol `2026-07-28` and declare the
`io.modelcontextprotocol/tasks` extension. A durable submit then returns a
`taskId`; it is exactly the portable `operation_id`. Clients without Tasks, or
clients using legacy protocol `2025-11-25`, receive the baseline operation
handle instead. Both views refer to the same journal record.

Use this sequence:

1. Generate one stable idempotency key for the logical request and retain the
   returned ID before doing other work. The same key with the same normalized
   root, tool, capabilities, and input recovers the same ID. Reusing it for
   different input returns `IDEMPOTENCY_CONFLICT` and starts no second job.
2. For Tasks, poll `tasks/get` at the advertised `pollIntervalMs` (currently
   1,000 ms). For the portable path, poll `operation_get`. Do not busy-loop.
3. `operation_result` before a terminal state returns typed
   `OPERATION_NOT_READY` with `poll_operation` remediation; keep the same ID and
   poll. Terminal status is `completed`, `failed`, or `cancelled`.
4. A stdio disconnect or server EOF does not cancel durable work. Launch a new
   packaged server with the exact same root, store, capability profile, and
   compiler-pack requirement, renegotiate Tasks if used, then call `tasks/get`
   or `operation_get` with the saved ID. If the submit response itself was
   lost, repeat the submit with the saved idempotency key.
5. Cancel through `tasks/cancel` only after Tasks negotiation, or through
   `operation_cancel` on every host. The reconnecting server must still possess
   every capability recorded by the operation. Read-only or reduced-profile
   cancellation returns `CAPABILITY_DENIED` without changing the journal.
   Cancellation is cooperative; continue polling until terminal. Cancelling an
   already terminal operation is an idempotent no-op.

On Windows, the server inspects the containing Job Object before launching the
detached operation runner. It requests explicit breakaway only when the Job
Object permits it, relies on silent breakaway when configured, and otherwise
keeps the runner inside the host Job Object. In that last case MCP stdio EOF
still does not cancel the runner, but terminating the containing host job does.
Hosts that require work to survive their own job lifetime must permit explicit
or silent breakaway.

The stdio request budgets are 30 seconds for reads and 2 seconds for durable
submission; the 2-second budget is for committing and returning the handle,
not for finishing the operation. A submitted operation has a one-hour execution
deadline. Always use `execution_deadline_ms` and `retain_until_ms` returned by
`operation_get` rather than a local clock guess. Terminal records remain
retrievable for at least seven days; after purge, the idempotency tombstone
reserves the identity for another 30 days. A deadline failure or cancellation
does not promote partial store or repository output.

## Upgrade and rollback policy

The compatibility tuple is the release version, MCP protocol revision, tool
schema `depgraph-mcp-tools-v1`, operation contract `depgraph-operation-v2`, the
store schema declared by that release manifest, and the journal schema owned by
its packaged operation runtime. `2025-11-25` remains a baseline-only legacy
transport; `2026-07-28` adds Tasks without replacing portable operation tools.
Unknown protocol, tool fields, operation records, schemas, or manifest metadata
fail closed.

Upgrade one fixed root/store at a time:

1. Stop the daemon and stop new submissions. Let accepted operations reach a
   terminal state or cancel and poll them to terminal; closing stdio alone is
   not quiescence.
2. Record the package checksum and manifest compatibility values. Back up the
   graph store, `<store>.operations.sqlite`, and their WAL/SHM companions as one
   byte-consistent set while no server, runner, daemon, or CLI process is using
   them.
3. Install the new archive beside the old one. Never mix its MCP server with an
   older sibling runner, schema, manifest, or worker tree.
4. Start the new package with the read-only profile first. Verify initialize,
   `tools/list`, `get_context`, and recovery of retained operation IDs before
   enabling the previously approved privileged profile.
5. For a compatible additive change, pin hosts to the tested package version
   and roll forward deliberately. A contract rename/removal, protocol removal,
   or non-migratable store change requires the release's explicit migration
   procedure; do not infer compatibility from SemVer alone.

The `v0.5.4` to `v0.6.4` upgrade is a schema migration, not an in-place patch.
The old package uses Store schema `17`; the v0.6.4 package uses schema `19`
and the code-health contract/API. Verify the v0.6.4 release evidence before
opening a migrated Store, and keep the complete pre-migration database/WAL/SHM
backup for rollback. The published v0.5.4 binary must never open that schema-19
Store.

To roll back, quiesce the new version, preserve its state separately for
diagnosis, restore the complete pre-upgrade store/journal/WAL/SHM set, and point
the host back to the matching old archive. Never open a migrated database with
an older package or copy individual SQLite tables between versions.

## Troubleshooting

| Symptom | Check and recovery |
| --- | --- |
| `mcp setup` rejects the root before downloading | Run inside a real Git worktree or pass `--root` to one. Do not use home/filesystem roots, symlinked `.git` markers, or malformed worktree pointers. Correct the root rather than bypassing validation. |
| The exact stable release or one of six setup assets is unavailable | Confirm that the invoking `depgraph --version` has a published non-prerelease GitHub Release with post-publish evidence and a compiler pack for this native target. Upgrade to a published stable CLI; do not substitute a nightly/local archive. |
| Setup was interrupted or the cache failed verification | Rerun the same setup command. Unlocked stale lock files are reusable; partial temporary downloads/extractions are ignored. A digest, evidence, or package-closure mismatch must be repaired with the official release, never by editing cached metadata. |
| `mcp status` reports drift or no current snapshot | Run `depgraph mcp update` with the same `--host`, `--scope`, root, and optional global Store. It revalidates artifacts/config and refreshes only the safe snapshot. |
| ホストが `ENOENT` で起動できない、または `status` が旧版や旧キャッシュを報告する | 対象リポジトリで登録時と同じホストとスコープを指定する。例として `depgraph mcp status --host claude --scope user` を実行し、表示された設定ファイル、サーバー名、バージョン、パスを確認する。案内された `update` を実行後、同じ `status` で確認してホストを再起動する。独自の Store を使う場合は各コマンドで `mcp` の前に `--store` と絶対パスを指定する。 |
| Setup/status succeeds but the host has no depgraph tools | Restart or refresh the selected host and inspect the exact configuration path and server name reported by setup. For project-scoped Claude Code, trust the checkout when prompted. Do not copy a repository-bound entry to another root. |
| `status` cannot find a user-scoped entry | Repeat `--scope user`. User scope uses `depgraph-<repository-id>` in the host's user configuration; omitting the option checks the project-scoped `depgraph` entry instead. |
| Claude Code fails to list tools with `request _meta is missing or has malformed required fields: io.modelcontextprotocol/protocolVersion, io.modelcontextprotocol/clientCapabilities` | The registered `depgraph-mcp` may be outdated (observed with v0.6.1; v0.6.4 confirmed to connect). `mcp setup` binds the entry to the release matching the running CLI, so upgrade the CLI to v0.6.4 or later, confirm with `depgraph --version`, rerun `depgraph mcp setup --host claude` (plus `--scope user` for user scope), verify with `depgraph mcp status --host claude`, and restart or reload the host. |
| Server exits before initialize | Confirm every path is absolute, root exists, store is fixed to that root, at least `read` is granted, capability dependencies are complete, and the compiler-pack requirement is regular and release-compatible. |
| A privileged tool is absent from `tools/list` | The startup profile lacks its exact capability closure. Edit host configuration and restart; a tool call cannot self-elevate. |
| `CAPABILITY_DENIED` on cancel | Reconnect with the same or a strict superset of the operation's original capability set. Do not modify the journal. |
| `OPERATION_NOT_READY` | Poll the same operation at the advertised interval until terminal, then call `operation_result`. Do not resubmit with a new key. |
| Lost submit response | Retry the same normalized request with the same idempotency key and recover the same ID. |
| Operation cannot be found after reconnect | Check exact root/store/profile binding and retained TTL. Do not search another store or reconstruct an ID. After expiry, treat it as expired rather than rerunning automatically. |
| Project execution reports best-effort isolation | Treat source non-mutation as unguaranteed, inspect the typed audit, and move execution to the enforced Linux namespace gate if that guarantee is required. |
| Upgrade rejects schema or manifest data | Stop and use the documented migration path or restore the full backup with its matching package. Do not delete compatibility fields or downgrade in place. |
| Unexpected stdout bytes | stdout belongs only to newline-delimited MCP JSON-RPC. Move host diagnostics to stderr and reject the session if any non-message bytes remain. |

The package gate parses every marked configuration in this runbook, including the read-only default,
substitutes temporary canonical paths, and launches only the extracted native
`depgraph-mcp`. It verifies all six capability catalogs, legacy/modern
initialization, durable reconnect, cancellation authorization, and clean stdio
EOF. `cargo xtask test` also rejects missing, duplicated, privileged-default,
or drifted documentation examples before packaging.
