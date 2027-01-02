# CLI behavior reference

[Back to the README](../../README.en.md) · [Usage guide](../guide/usage.en.md)

This page collects the detailed CLI contracts for the Store, queries, snapshots,
impact analysis, the watcher daemon, and selectors. For a task-oriented
introduction, start with the [usage guide](../guide/usage.en.md).

## Store location and scan selection

SQLite is stored under the operating system cache directory, keyed by the canonical repository root. Use global `--store PATH` for a specific database and global `--scan-id ID` to inspect a retained partial scan. Queries default to the latest successful scan; `doctor` reports the latest attempt.

## doctor

`doctor` emits a bounded summary by default. The summary reads diagnostic
counts and at most 64 cause groups plus five representative diagnostics
without loading diagnostic payload JSON, graph evidence, or adapter stderr.
Completed build and runtime overlays are projected into the same bounded counts.
Use `doctor --details` for the complete retained attempt payload.
The diagnostic root defaults to the latest attempt's stored root, falling
back to the current working directory only when the store has no attempt;
`--root PATH` selects it explicitly. Worker `available`, version, protocol,
and integrity describe an isolated artifact handshake and therefore do not
change with the invoking directory. `root_launch_allowed` and
`root_launch_blocked_reason` separately report whether that artifact may be launched
for the diagnostic root, preserving the development-artifact-inside-root
security boundary.

Each worker also says how it was checked and what that means for a scan.
These fields are additive; the existing fields keep their meaning.

| Field | Values | Meaning |
| --- | --- | --- |
| `resolution` | `release-manifest`, `environment-override`, `development-build`, `unresolved` | The route used to locate the worker. A scan started from the same installation uses the same route. |
| `artifact` | for example `libexec/depgraph-rust-worker` | Release-relative path of the verified worker. Present only for `release-manifest`. |
| `runtime_requirement` | `Node.js >=24.0.0` | External runtime the Web worker needs. |
| `unavailable_reason` | `release-verification-failed`, `override-unreadable`, `not-found`, `probe-suppressed`, `runtime-unavailable`, `runtime-requirement-unmet`, `integrity-mismatch`, `handshake-failed` | The check that made `available` false. Absent when the worker is available. |
| `root_launch_blocked_reason` | `worker-unavailable`, `artifact-inside-root`, `runtime-unavailable`, `artifact-missing`, `launch-policy-violation` | The check that made `root_launch_allowed` false. |
| `scan_impact` | `worker-used`, `adapter-units-fail`, `scan-security-failed` | What a scan of a repository that needs this adapter gets: the worker runs, that adapter's units fail, or the scan stops as `security_failed`. |
| `diagnostic`, `remediation` | fixed text | A path-free explanation of the decision and the next step. |

The MCP server (`doctor_get`) and the operation runner that executes
`scan_submit` locate workers through the same release manifest as the core.
Each of them accepts its own executable only when the manifest attests it by
path and checksum. The Web worker's Node.js is resolved from the `PATH` of the
process that runs depgraph. For MCP, that is the Agent host's environment, so
`doctor_get` can report `runtime-requirement-unmet` even when a terminal
`depgraph doctor` reports the Web worker as available.

## Bounded interactive queries

`deps`, `dependents`, and `unresolved` use the versioned
`depgraph-interactive-query-page-v1` contract unless `--all` is explicit.
The defaults are 100 canonical items, a 1 MiB canonical JSON document, and
50,000 visited edges for dependency traversal. `--max-items`, `--max-bytes`,
and `--max-traversal` lower or raise those bounded limits within the hard
caps. A truncated page returns `complete:false`, a stable diagnostic code,
an immutable `snapshot_id`, and a snapshot/query-bound `next_cursor`; the
cursor resumes the canonical item order without overlap or gaps and is
rejected after a newer build snapshot is promoted for the same scan. The byte
count covers the compact UTF-8 JSON document (the terminal newline is transport
framing). A traversal-limit result has no continuation after its admitted result set; raise
`--max-traversal` or narrow filters. `--all` preserves the legacy complete
query shape, while `export` remains the streaming full-graph interface.
Collecting the evidence and profile correlation of the returned edges for
`deps`, `dependents`, and `why` scans the whole snapshot once; that scan is
bounded by the fixed 16,000,000 work items below, not by `--max-traversal`,
and the work that grows with the returned edges by a fixed 1,000,000. Either
bound exits with code 3 and
`request exhausted a service resource limit: preprocessing_work_items=<maximum>`.

`deps` and `dependents` list the edges directly attached to the selected node,
while `impact` by default follows every edge kind in reverse, transitively, structural
edges included, so `impact` of a file is usually much larger. Rust HIR and Web
semantic edges (`calls`, `type_uses`, `imports`, `reexports`, and so on) attach
to symbol, type, and module nodes and never to file nodes, so the edge list of
a file omits symbol-level dependencies. That includes imports from another
crate, which syntax analysis resolves to the package rather than a file, and
imports through a re-export that syntax analysis cannot follow to the defining
file (an ambiguous glob or a re-export whose target differs per `cfg`; other
re-export chains within a crate are followed since Issue #622). `--rollup symbols` (not combinable with `--transitive`)
adds `symbol_rollup` without changing the edges listed, `total_items`, or
`traversed_items` (a page can hold fewer `items`, because the rollup counts
toward `--max-bytes`, and the cursor is bound to the option): the semantic edges of the nodes the file owns (their
`source_path` names the file, or the file `declares` them) grouped by the other
file. For `dependents` the other file is where the edge is written (its
evidence path; the owner of the source node when the edge has no evidence);
for `deps` it is the owner of the target, counting only the edges written in
the selected file. Each file carries `node_id`, `path`, `edge_count`,
`edge_kinds` (count per kind), up to 16 `edge_ids` in ID order, and
`file_edge` (whether the edge list has a direct edge with it); `files` lists at
most 4,096 files in path order and `total_files` counts all of them. Edges
without a file at the far end count as `unattributed_edges`. `status` is
`rolled_up`, `no_semantic_edges` (the snapshot has no semantic edge, for
example Rust in syntax-only mode as `analysis_degradations` reports), or
`root_not_file`. The rollup scans every node, edge, and evidence record of the
snapshot against the same fixed 16,000,000 work items, and the work that grows
with the grouped edges against 1,000,000. On a page it is part of the fixed
bytes, so a rollup larger than `--max-bytes` exits with
`symbol rollup exceeds the output budget`. Without `--rollup` the JSON output
is byte-identical to earlier releases. The text header's `output_bytes` is the
`serialized_output_bytes` of the JSON document the same options print, so it
counts the rollup, partial metadata, and `analysis_degradations` too.

Text output names each node of an edge line next to its ID: a file node by
its repository-relative path, and any other node by its display name and the
file that defines it, for example
`file:sha256:… (crates/depgraph-core/src/config.rs) --imports [...]--> …` or
`symbol:sha256:… (load in crates/depgraph-core/src/config.rs) --calls [...]--> …`.
`deps`, `dependents`, `why`, `impact`, and `cycles` do this; a node the
result does not carry is printed by its ID alone. JSON output is unchanged.

For `cycles`, `--max-traversal` (default 50,000) bounds the dependency edges
visited to build the returned representative cycles. Finding the strongly
connected components visits every edge of the level whatever the result is,
so it counts against the fixed 16,000,000 work items below instead. For
`unresolved`, `--max-traversal` bounds the unresolved sites one page returns
(`--max-items`), or every site that matches `--kind` with `--all`;
`total_items` still counts every match. Both commands also index the whole
snapshot, and `unresolved` orders and materializes every match for the total,
the summary, and stable cursors; that work is bounded separately by a fixed
16,000,000 work items rather than by `--max-traversal`. A request that hits a
bound exits with code 3, names it, and prints the option to raise, for example

```text
error: request exhausted a service resource limit: max_traversal=50000 (observed 61234)
hint: rerun with --max-traversal 61234 or more (accepted 1..=1000000)
```

where `observed` is the number of edge visits the cycles needed or the number
of unresolved sites the request returns. A `--max-traversal` outside
`1..=1000000` exits with code 2 and
`invalid service input: max_traversal must be in 1..=1000000`.

## スキャン対象の指定

`scan --exclude <GLOB>` は、`.depgraph.toml` の `[scan]` にある `exclude` 配列に、今回の除外条件を追加します。
リポジトリ直下の `fixtures` 以下は `fixtures` または `fixtures/**`、任意の階層の `fixtures` 以下は `**/fixtures/**` で指定します。
不正な glob、絶対パス、`..` を含む指定は終了コード 2 になります。

一致したパスは言語検出に使うファイル一覧から外れます。Go・Rust・Web では `scan --plan` のソース一覧から、Python ではワーカーに渡す `--inventory-file` からも外れます。
例えば `fixtures/**` を指定すると、同ディレクトリ内の `.go`、`.rs`、`.ts`、`.py` のソースはスキャン結果のファイルノードに含まれません。

`scan --profile <PROFILE>` は `rust`、`go`、`web`、`python`、または `[profiles]` の `web_environments` にある環境名（既定は `browser` と `server`）を受け付けます。
複数指定すると対象を合わせます。`web` は設定済みの全環境を選びます。未知の名前や除外後に対象言語を検出できない指定は終了コード 2 になります。
既定の Web 環境で `scan --strict --profile browser` を実行すると、`server` が対象から外れるため、`default-profile-matrix-incomplete` の診断を返し、終了コード 1 になります。
除外条件と選択したプロファイルはスナップショットのキャッシュキーに反映されます。

## Profile planning

`profiles plan` is read-only and uses only a bounded static inventory. Its human
and canonical JSON output includes every selected, omitted, and policy-excluded
profile with rank evidence and the schema-v1 configuration migration
diagnostic. `--profile-budget` accepts `1..=32` while reserving every detected
language baseline. `--profiles-file` instead reads a confined, non-symlink,
UTF-8 JSON file of at most 64 KiB; it is all-or-error and cannot be combined
with `--profile-budget`.

## Graph export bounds

`export` fails rather than writing a partial graph when the selected graph has
more than `--max-nodes` nodes (default 50,000) or `--max-edges` edges (default
100,000). Both accept `1..=1000000`, the range of the other CLI result bounds
such as `impact --max-nodes`; the MCP `graph_export` keeps its inline ceilings
of 50,000 nodes and 100,000 edges. A graph over a bound exits with code 3, for
example

```text
error: request exhausted a service resource limit: export_nodes=50000 (observed 217340)
hint: rerun with --max-nodes 217340 or more (accepted 1..=1000000)
```

The output stays bounded by bytes: standard output by the 16 MiB service
output limit, and `--output <PATH>` by 512 MiB. An export over the standard
output limit exits with code 3 and
`inline graph export exceeds the configured service output limit`, and the hint
names `--output`. A file export over 512 MiB exits with code 3 and
`output_bytes=536870912 (observed …)`, and the hint suggests narrowing the
export with `--phase` or `--profile` or a more compact `--format` such as
`dot`.

## GraphML export

GraphML exports use standard directed `node` and `edge` elements with generated
XML-safe element IDs. The original stable IDs, kinds, phase, profile,
condition, precision, resolution, and environment remain available through
typed GraphML keys. Complete profile, dependency-site, and evidence records use
canonical JSON graph properties, with explicit owner references that allow the
records to be reconstructed without source-store access. `--output` writes
GraphML incrementally through a bounded buffer into a sibling temporary file,
then atomically replaces the destination only after export succeeds.

## Store schema and caches

Store schema v13 retains the v10 profile-independent `syntax`,
profile-dependent `semantic`, and observed `build` cache tables plus the v11
normalized runtime session/node/site/edge/evidence/diagnostic/import tables.
Schema v12 added durable `worker-delta-v1` staging bound to the exact current completed
snapshot and canonical base/result graph digests. Applying a staged delta
revalidates its event stream and referential integrity inside one SQLite
transaction, recomputes the prospective completed snapshot ID, and preserves
unchanged graph payloads and stable IDs. Failed, cancelled, or crash-recovered
attempts never move the current snapshot pointer and are removed by the
existing unreferenced-attempt garbage collector.

スキーマ v13 で、スナップショット、セレクター、フィルターごとに結果を保存する
`impact_query_cache` が追加されました。Store は最大 128 件、1 件あたり最大 8 MiB を保持し、
利用順に基づいて古いものから削除します。読み出し時に契約バージョン、スナップショット ID、
JSON、ダイジェストの検証に失敗した結果は使いません。
現在の CLI の `impact` は、セレクター、
`--changed`、`--paths-from` のいずれでもこのキャッシュを読み書きしません。
`--allow-partial` で得た部分結果が後続の照会に再利用されることもありません。

Runtime rows, the completed snapshot, its source mapping, and the current
pointer are committed in one SQLite transaction; any failure rolls back the
entire session and leaves the previous completed snapshot queryable. Existing
source/semantic/build graph records are immutable and runtime union only adds
`phase=runtime`, `precision=observed` records. Cache keys continue to use
contract v1 canonical digests of repository-relative file bytes,
manifest/lock/config inputs, adapter/protocol artifacts, toolchain/framework
identities, profiles, and generated artifact fingerprints; checkout, cache,
and temporary absolute paths are not key dimensions. A semantic hit is reused
only after cache contract v2 key, completed-snapshot, and canonical payload
reference integrity checks. The validated content-addressed snapshot is
atomically aliased to the fresh scan attempt without cloning every graph row;
an intervening SQLite writer invalidates the promotion proof.
Repository-internal file symlinks remain cacheable by fingerprinting the link
identity and confined target content, then revalidating those proofs immediately
before the cache-hit transaction commits. Policy evaluation paths that require
a cloned staging graph use a worker rescan when symlink proofs are present.
Root-out, dangling, looped, non-file, changed, or unreadable symlinks fail
closed; the rejection diagnostic reports only the safe repository-relative
link path. Unknown versions, corruption, unsafe inventory bounds, and
dependency snapshots that cannot be re-derived before scanning are also
explicit misses/rejections. A scan of Go or Web sources validates and records
each analysis unit instead of using this cache, and keeps the current snapshot
when all of them return what they returned before; see
[Scans that change nothing](analysis-checkpoints.md#scans-that-change-nothing).
`scan --no-cache` bypasses lookup and storage. Scan
JSON/text and `doctor` expose cache hit/miss/reject reasons without adding cache
bookkeeping to the canonical graph.

## Snapshots and diff

`snapshot create` names the current completed snapshot; global `--scan-id ID` may instead select the completed snapshot produced by that scan and its latest promoted build. Failed or incomplete attempts cannot be named. Names are immutable, case-insensitively unique, 1–64 ASCII characters, begin with a letter or digit, and otherwise use letters, digits, `.`, `_`, or `-`. `current` and `latest` are reserved, and existing names are never overwritten. `snapshot show` accepts a name, a `snapshot:sha256:...` stable ID, or `current`. List and detail JSON are emitted in canonical order.

`diff` accepts two completed snapshot names, stable IDs, or `current`; failed and incomplete attempt IDs are rejected with exit code `2`. Human output starts with node/site/edge/evidence/profile/coverage/rename counts and follows with canonical change details plus primary source evidence. `--json` emits the versioned `diff` command envelope with normalized filters, a summary, and the canonical before/after records. Repeatable `--kind`, `--profile`, `--phase`, and `--status` filters use exact matching and AND semantics; a record type that does not expose a selected dimension is excluded rather than guessed through an implicit graph join.

## Impact and Git changed sets

`impact <SELECTOR>` follows incoming dependencies from the selected node and reports a deterministic dependency path, rendered condition, profile correlation, and source evidence for every result. With `--changed <GIT_REF>`, depgraph reads both committed changes from `merge-base(GIT_REF, HEAD)..HEAD` and staged, unstaged, and untracked worktree changes without taking Git locks or invoking external diff/textconv helpers. Changed and renamed paths are correlated to file and semantic node identities through canonical node properties and stored evidence. The selector is the focus: it must depend on a mapped changed node, then reverse traversal reports the focus and its dependents. Repeatable `--profile`, `--condition`, `--phase`, `--session`, and `--environment` filters are exact; runtime environment matching includes its name, runtime, and region. `--depth` bounds reverse traversal depth.

CLI の `impact` は、探索に `--max-nodes` または `--max-edges` の上限を超えるノードや辺が必要になると、既定では終了コード `3` で終了します。MCP の `graph_impact_get` は同じ場合に `RESOURCE_EXHAUSTED` を返します。

CLI で `--allow-partial` を指定すると、探索を打ち切った時点の結果を終了コード `0` で返します。セレクター、`--changed`、両者の併用、`--paths-from` に対応します。たとえば `depgraph impact --changed HEAD --max-nodes 100 --allow-partial --json` を実行すると、打ち切り時は `data.complete` が `false` になり、`data.impacts` に到達済みの結果、`data.diagnostics` に `impact_node_limit_reached` または `impact_edge_limit_reached` が入ります。テキスト、Markdown、HTML でも部分結果であることと上限の診断を表示します。

`data.complete` が `false` のとき、結果に含まれないノードの影響は未確定です。セレクターと `--changed` を併用し、変更ノードへの経路を確認する前に探索が止まると、`root_impacted: false` でも影響がないとは判断できません。前処理や依存経路の生成に対する固定上限の超過、キャンセル、整合性エラーは、`--allow-partial` を指定してもエラーになります。

`impact --changed <GIT_REF>` without a selector runs in changed-set mode. Every node mapped from the changed paths becomes a depth-0 source, and a single multi-source reverse traversal over one Store read reports everything that depends on any of them. To populate `changed_paths`, a bounded reverse traversal then runs per changed path within the nodes already reached; if this attribution exceeds the service preprocessing work limit, the query fails with `ResourceExhausted` (exit code `3`) rather than returning partial attribution. JSON uses `data.mode = "changed_set"`. Each `impacts[]` entry carries the node, its `depth` (distance from the nearest changed node; changed nodes are 0), `changed_node_id`, `changed_paths` (every changed path reaching the node), and a `dependency_path` that runs from the impacted node to the changed node. Changes that map to no node are listed in `unmapped[]` with `status`, `old_path`, `new_path`, and a `reason` of `deleted` or `not_in_snapshot`. The result also includes `mappings`, `changed_nodes`, `diagnostics`, `complete`, `filters`, and `changed_set`. Filters, depth, and the same HEAD requirement apply: a scan `source_revision` that differs from HEAD exits with `2`. Omitting all three inputs (selector, `--changed`, `--paths-from`) exits with code `2`. Like other changed-set impact, this mode bypasses the impact result cache.

`impact`, with or without `--changed`, also does work that grows with the snapshot rather than with the result: a preflight over every node, site, edge, and evidence record, the edge adjacency of every edge that passes the filters, the runtime context index of `--session` / `--environment` over every evidence record, and the scan of every evidence record and profile correlation that collects the evidence of the returned paths. Like the scan of `deps`, `dependents`, and `why` above, each is bounded by the fixed 16,000,000 work items, while the work that grows with the changed set and the returned dependency paths stays bounded by a fixed 1,000,000. `--depth`, `--max-nodes`, and `--max-edges` widen neither. Either bound exits with code `3` and `request exhausted a service resource limit: preprocessing_work_items=<maximum>`.

### 影響分析の入力と出力

- `impact`、`affected-tests`、`deleted-impact` は `--edge-kind KIND` と `--exclude-edge-kind KIND` を複数回指定できます。同じ種別を両方に指定すると除外します。
- `--paths-from FILE` は UTF-8 の相対パス一覧を最大 16 MiB まで読み、空行を無視します。`-` は標準入力です。`impact` と `affected-tests` ではセレクターや `--changed` と併用できません。Git を参照せず、`impact` の JSON では変更元が `sources: ["paths"]` になります。
- `--scan-id attempt:<ID> impact --changed HEAD` は、セレクターを省略し、試行のリビジョンが HEAD と一致するときに使えます。JSON の `partial.analysis_complete` は `false` です。
- `deleted-impact --base-scan-id ID` には `--target-scan-id ID`、`--changed REF`、`--paths-from FILE` のいずれか一つを指定します。ID は完了したスキャンの ID、`name:名前`、安定 ID、`current` に対応します。比較先を指定した場合のみ `still_present_in_target` が真偽値になります。Git の削除・移動元や指定パスを使う場合は JSON で `null`、テキストで `unknown` です。

### `affected-tests` がテストとみなすファイル

解析ワーカーがテストの印を付けたファイルのほか、パスが次のどれかに当たるファイルをテストとみなします。`fixtures/`、`testdata/`、`__fixtures__/` 以下のファイルは除きます。

- `test/`、`tests/`、`__tests__/` の下にある。
- 名前に `.test.`、`.spec.`、`_test.` を含む。
- JavaScript と TypeScript（`.js`、`.jsx`、`.mjs`、`.cjs`、`.ts`、`.tsx`、`.mts`、`.cts`）では、拡張子を除いた名前が `test` か `spec` であるか、`-test`、`_spec`、`.cy`、`.test-d`、`.spec-d` で終わる。`.jsx` と `.tsx` のほかでは、`test-` で始まる名前も当たる。`.d.ts` などの型の宣言は除く。
- Python では、名前が `test_*.py`、`*_test.py`、`tests.py` のどれかである。

名前が当たらない JavaScript と TypeScript のファイルも、`node:test`、`bun:test`、`vitest`、`@jest/globals`、`@playwright/test` のどれかを `import`、`require()`、`import()` で読んでいれば選びます。`match_reason` は `test_runner_import` です。型だけの import、再エクスポート、`vitest/config` のような別の入口の import は数えません。`playwright.config.ts` のように、名前に `.config.` を含むファイルも除きます。テストを宣言しない補助モジュールも、これらを読んでいれば選びます。スキャンの結果で判断するため、スキャンした後に追加したファイルは名前だけで決めます。

`vitest.config.ts` や `jest.config.js` などの設定で変えたファイル名は読みません。

### `affected-tests` が選ぶ Python のテスト

pytest はテストに import がなくても `conftest.py` を読み込みます。この関係は依存グラフの辺にはないため、`affected-tests` が次のように補います。

- 変更の影響が `conftest.py` に届くか、`conftest.py` 自身が変わると、同じディレクトリとその下のテストをすべて選びます。どの fixture をどのテストが使うかでは絞り込みません。ほかの言語と同じく、`fixtures/`、`testdata/`、`__fixtures__/` 以下のファイルはテストにも補助モジュールにも数えません。そこにある `conftest.py` は、ほかの `conftest.py` と同じように扱います。
- この方法で選んだテストは `match_reason` が `conftest` です。`dependency_path` は `conftest.py` から変更したノードまでを示し、`depth` はその長さに 1 を足した値です。`--depth` はグラフの辺だけを数えるので、`depth` が指定値より 1 大きくなることがあります。グラフの辺だけで同じ距離以内に届くテストには、その経路と理由を出します。
- 削除、移動元、スキャン後の追加などでグラフにない `conftest.py` の変更では、経路を示せません。適用範囲のテストを `unmapped_test_files` に入れます。
- `conftest.py` から始まる経路の合計が 50,000 辺を超えるか、テストごとの `reached_from` を集める件数が 1,000,000 を超える分のテストも、経路を付けずに `unmapped_test_files` に入れます。グラフの辺で届くテストには、その経路と到達元だけを出します。
- `conftest.py`、`.pyi`、`tests/` 以下の補助モジュール（`__init__.py` を含む）は、実行するテストとして出しません。`tests/` の外の `tests.py` も同じように扱います。補助モジュールとみなすのは、名前が `test_*.py` でも `*_test.py` でもなく、名前が `test` で始まる関数もクラスもトップレベルにないファイルです。構文エラーなどで解析できなかったファイル、途中で終わったスキャンがまだ読んでいないファイル、`--changed` でコミットしていない編集があるファイルは、テストとして扱います（グラフにない `__init__.py` は除きます）。クラスがあるだけのファイルも選ぶため、`run_hints` を 1 つずつ実行すると、テストが集まらないことがあります。`__init__.py` のある `tests/` などのディレクトリは、それ自体が候補になることがあります。
- 変更の影響を受けた補助モジュールと、適用範囲に選べるテストのない `conftest.py` は、使う側のテストに届かなかったおそれがあるため、`unmapped_test_files` と `file_paths` に入れます。単独では実行できないので、`run_hints` には入れません。`.pyi` は、変更しても結果に出ません。
- セレクターと `--changed` を併用すると、直接変更したテストと同じように、変更した `conftest.py` の適用範囲のテストも、セレクターに関係なく選びます。

次の関係は補いません。`data.complete` が `true` でも、影響を受けるテストが結果にないことがあります。

- テストかどうかはスキャンした内容で決めます。`--paths-from` で渡したファイルにスキャンのあとでテストを足しても、補助モジュールのまま扱います。スキャンした範囲に Python のテストが無ければ、`conftest.py` を変えてもテストは選べません。
- `__init__.py` のない `tests/` で `from util import make` のように隣のモジュールを読む import は、未解決になります。`tests/util.py` を変えても、そのテストを選びません。
- `python_files` の設定は読みません。`tests/` の外では、`test_*.py`、`*_test.py`、`tests.py` のほかの名前のファイルをテストに数えず、`tests/` 以下でも、上のどれにも当たらないファイルのテスト（`if` の中で定義したもの、代入や再エクスポートで作ったものなど）は選びません。
- 構文エラーなどで解析できなかった `conftest.py` からは import を読めません。その `conftest.py` が import するファイルだけを変えたとき、適用範囲のテストを選びません。
- `pytest_plugins` の文字列で読み込むモジュールや外部プラグインの fixture だけを変えたとき、使う側のテストを選びません。
- `impact` は、テストと `conftest.py` の関係を表示しません。テストファイルをセレクターにして `--changed` と併用した場合も、変更が `conftest.py` の import を通じて届くだけなら、そのテストは結果に出ません。

### レポートと終了コード

`--format` は `--json` と排他です。`policy` の `--github-annotations` とも併用できません。

| コマンド | 選べる形式 |
| --- | --- |
| `impact` | `text`、`json`、`markdown`、`html` |
| `policy FROM TO` | `text`、`json`、`sarif`、`markdown`、`html` |
| `audit --changed REF`、`health audit --changed REF` | `text`、`json`、`sarif` |

監査の SARIF 2.1.0 は全件を出力し、ページ指定とは併用できません。
`policy` の SARIF は抑制済みの違反を除外します。HTML と Markdown には抑制 ID が表示され、設定ファイルの抑制理由は含まれません。

`policy` と `scan` の `--fail-on error` はエラーを、`warning` と `info` は警告以上を対象にします。抑制済みの違反は数えません。判定に通れば 0、違反があれば 1 です。解析自体の失敗は元の終了コードを保ちます。

次の例では、比較元のスナップショットに `before` という名前を付けてあります。

```sh
depgraph impact file:src/app.ts --exclude-edge-kind contains --format markdown
depgraph impact --paths-from paths.txt --format html > impact.html
printf '%s\n' src/app.ts src/lib.ts | depgraph affected-tests --paths-from - --json

depgraph scan --fail-on warning
depgraph policy before current --fail-on warning --format sarif > policy.sarif
depgraph health audit --changed origin/main --format sarif > audit.sarif
```

## Watcher daemon

`daemon start` uses the platform-recommended recursive filesystem watcher and a configurable `[daemon].debounce_milliseconds` (default `200`). VCS metadata, dependency/build output directories, the graph store, and daemon control files are ignored; tracked generated source such as `generated`, `*.generated.*`, `*.g.rs`, and `routeTree.gen.ts` remains observable. A burst is normalized into deterministic added/modified/deleted/renamed changes. Before repository-complete planning, one existing Web source write is checked with a canonical token-and-position fingerprint that permits harmless trailing trivia while retaining graph-affecting syntax, evidence positions, directives, tags, and quoted comment module candidates. If it is unchanged, the core sends a one-node `worker-delta-request-v1` projection and atomically promotes a sparse parent-snapshot overlay containing only the updated content hash. Status records versioned base-projection, worker capability, worker analysis, store-commit, and total timings. Any semantic or evidence-position change explicitly falls back to `incremental-plan-v1`; bounded scoped plans use the complete canonical delta contract, while legacy workers, workspace replans, unsupported adapter combinations, and complete-reanalysis closures above 4,096 paths use the atomic full scan. A newer burst cancels both capability probes and active scans, then requeues their changes; failed batches retry with bounded backoff. Shutdown cancels an active scan, performs one final pending-batch flush, waits for worker process-tree cleanup, and never promotes the cancelled attempt. Known limitation: the shutdown flush drains only filesystem events already delivered to the watcher channel (`try_recv` until empty), so if the OS watcher backend (such as macOS `fseventsd`) delays delivery of writes made immediately before `daemon stop`, those late events are not awaited. Status uses schema `daemon-status-v1` and exposes active, last completed, last failed, last cancelled, watcher-error, and crash-recovery state. Public CLI and MCP JSON retain release evidence through a path-free invalidation summary containing only the schema version, mode, base profile-plan digest, and affected-profile count; raw invalidation plans and internal errors remain private. `[daemon].ignored_paths` accepts normalized repository-relative path prefixes.

## Selectors

Selectors accept `id:`, `file:`, `path:`, `package:`, `route:`, `symbol:`, and `type:` prefixes. `symbol:` and `type:` only match their respective node kind. `package:` matches workspace package instances and external dependency packages (by display name, `name@version`, or full `package://` locator), but not semantic `external://` boundaries. A bare or prefixed selector must resolve unambiguously; when candidates are reported, copy the complete stable ID (for example `symbol:sha256:...`) and retry as `id:<stable-id>`.

External dependency packages as `package:` targets (by display name,
`name@version`, or a full `package://` locator) are available in the `v0.6.4` release candidate but are
not part of the published `v0.6.3` release. In `v0.6.3`, `package:`
does not select external dependency packages.
