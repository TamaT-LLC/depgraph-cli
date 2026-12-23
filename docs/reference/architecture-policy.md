# Architecture policy contract

[Back to the README](../../README.en.md) · [Usage guide](../guide/usage.en.md)

Architecture rules live in the versioned `[policy]` section of `.depgraph.toml`.

## レイヤー間の直接依存を禁止する

次の例では、`src/ui/` 以下のファイルから `src/data/` 以下のファイルへの直接依存をエラーにします。

```toml
[policy]
schema_version = "1.0"
layers = [
  { name = "ui", glob = "src/ui/**" },
  { name = "data", glob = "src/data/**" },
]
deny = [{ id = "no-ui-to-data", from = "ui", to = "data" }]
```

JSON では `[policy]` の中身をそのままオブジェクトにします。`schema_version` は
`"1.0"` が必須です。`layers`、`deny`、`rules`、`suppressions` は省略すると空配列になります。

- `layers` は最大 256 件です。各レイヤーには一意の名前と、リポジトリ相対パスの glob を 1 つ指定します。
  他のレイヤーを参照する定義は許可しないため、循環定義も受け付けません。未使用の glob も検証します。
- `deny` は最大 1,024 件です。`from` と `to` は定義済みのレイヤー名を指定します。
  逆方向も禁止するには、別の ID でもう 1 件指定します。`severity` は既定の `"error"` と `"warning"` から選べます。
- レイヤー名とルール ID は英数字で始まる 1〜128 文字の ASCII 英数字、`.`、`_`、`-` で書きます。
  `deny` と通常の `rules` を通じて ID は一意にします。`suppressions[].rule_id` からも同じ ID を参照できます。
  JSON Schema は書式と件数を検証します。名前の参照先と ID の重複は読み込み時に Rust 側で検証します。

読み込み時に `deny` の各項目を 1 件の `layer_boundary` ルールに展開し、通常の `rules` の末尾に追加します。
上の例を通常の記法で書くと次のようになります。

```toml
[policy]
schema_version = "1.0"

[[policy.rules]]
id = "no-ui-to-data"
kind = "layer_boundary"
severity = "error"
source = { kind = "file", field = "path", match = "glob", value = "src/ui/**", cardinality = "many" }
target = { kind = "file", field = "path", match = "glob", value = "src/data/**", cardinality = "many" }
profiles = {}
condition = { op = "all", conditions = [] }
precisions = ["exact", "observed"]
resolution_statuses = ["resolved"]
evidence = { kinds = ["source", "semantic"], minimum_spans = 1, primary_only = true }
```

全プロファイルが対象です。除外とスコープの追加制限はなく、一致するファイルが 0 件でもエラーになりません。
対象は `resolved` かつ `exact` または `observed` の辺で、`source` または `semantic` の一次証拠が必要です。
フィルターを変更する場合は通常の記法を使います。再出力、`normalized_identity()`、評価予算の計算は
展開後のルールを使うため、上の 2 例は同じ扱いになります。

## 条件と抑制を個別に指定する

This example forbids production UI files from depending directly on internal
data files and limits a suppression to one legacy source file:

```toml
[policy]
schema_version = "1.0"

[[policy.rules]]
id = "no-ui-to-data"
kind = "forbidden_dependency"
severity = "error"
source = { kind = "file", field = "path", match = "glob", value = "src/ui/**", cardinality = "many", exclude = [], scope = { paths = [{ match = "glob", value = "src/**" }], packages = [] } }
target = { kind = "file", field = "path", match = "glob", value = "src/data/internal/**", cardinality = "many", exclude = [], scope = { paths = [{ match = "glob", value = "src/**" }], packages = [] } }
profiles = { include = [{ match = "prefix", value = "profile:" }], exclude = [] }
condition = { op = "eq", key = "mode", value = "production" }
precisions = ["exact", "observed"]
resolution_statuses = ["resolved"]
evidence = { kinds = ["source", "semantic"], minimum_spans = 1, primary_only = true }

[[policy.suppressions]]
id = "legacy-ui-data"
rule_id = "no-ui-to-data"
reason = "Legacy adapter is isolated until its scheduled migration."
scope = { source = { kind = "file", field = "path", match = "exact", value = "src/ui/legacy-adapter.ts", cardinality = "one", exclude = [], scope = { paths = [{ match = "exact", value = "src/ui/legacy-adapter.ts" }], packages = [] } }, profiles = { include = [{ match = "prefix", value = "profile:" }], exclude = [] } }
```

Selectors support `package`, `file`, `symbol`, `type`, `route`, and
`component` nodes. `runtime_boundary` requires a `route` or `component`
source and a `component` target; `public_api_change` targets only `symbol`,
`type`, or `route`.
`field` chooses stable ID, normalized repository path, locator, or display-name
matching; `match` is `exact`, `prefix`, or the bounded `*` / `**` / `?` glob
grammar. The normalized `path` field is available only for `file` selectors.
`cardinality = "one"` rejects both zero and multiple matches rather than
silently choosing the first; `"many"` evaluates every match in canonical
order. Repository/package scope is applied before exclusions, and neither can
broaden the selector.

Every rule declares source and target selectors, severity, profile and
condition filters, admitted precision/status values, and its evidence
requirement. `dependency_depth`, `fan_in`, and `fan_out` rules additionally
require `threshold = { max = ... }`. Suppressions require a reason and a
non-empty source, target, profile, or condition scope; a condition used as the
only bound must not be statically always true. Unknown versions, rule kinds,
properties, and invalid or duplicate IDs fail closed as configuration errors.
The machine-readable result contract uses stable violation IDs, dependency
paths, repository-relative evidence spans, applied suppressions, and exit code
`1` whenever an unsuppressed error remains.

During `depgraph scan`, policy selectors are resolved against the validated
staging graph and profile, condition, precision, resolution-status, and
evidence filters are applied before evaluation. `layer_boundary` and
`forbidden_dependency` evaluate admitted direct edges; `cycle` reuses the
package/file/symbol/route cycle query per profile; and `dependency_depth`,
`fan_in`, and `fan_out` evaluate deterministic threshold witnesses. The scan
JSON includes the complete `policy` result. An active error finishes the
attempt as `policy_failed` with exit code `1` and does not replace the current
completed snapshot; warnings and suppressed violations remain visible while
allowing promotion.

`runtime_boundary` is also evaluated during scan. It follows a deterministic
route/component path to an explicit `client_boundary` or `server_boundary`
edge in the same profile; the rule condition is evaluated against that
boundary edge, including framework facts such as `next.runtime`. No default
server/client boundary is inferred.

`public_api_change` is evaluated between completed snapshots:

```sh
depgraph policy baseline current --json
depgraph policy baseline current --github-annotations
```

The report classifies selected public symbols, types, and routes as `added`,
`removed`, or `changed`. Added APIs are compatible; removed and changed APIs
are breaking and become violations when a configured baseline source has an
impact path to the old API. Each violation links the change ID, baseline
dependency path, profile/condition, and declaration evidence. `--json` emits
the versioned machine-readable report and annotations. `--github-annotations`
emits only escaped `warning`/`error` workflow commands for unsuppressed
violations, using validated repository-relative paths and one-origin
positions; scan roots, environment values, evidence details, and absolute
paths are not included. Active errors return `1`; warning-only and
suppressed-only results return `0`.

The matching JSON Schema is
[`schemas/depgraph-policy-v1.schema.json`](../../schemas/depgraph-policy-v1.schema.json).

## CI で合否を判定する

`depgraph_core::policy::PolicyResult` の `gate_passed` に、CI で失敗とする最小重大度を渡します。
外部から読み込んだ結果は先に `result.validate()?` で検証します。

```rust
use depgraph_core::policy::PolicyFailOn;

let fail_on = "warning".parse::<PolicyFailOn>()?;
let passed = result.gate_passed(fail_on);
```

| しきい値 | 失敗条件 |
| --- | --- |
| `error`（既定） | 抑制されていないエラーが 1 件以上 |
| `warning` | 抑制されていないエラーまたは警告が 1 件以上 |
| `info` | v1 の違反はエラーと警告の 2 種類なので `warning` と同じ |

`summary.errors` と `summary.warnings` は抑制されていない違反の件数です。
`summary.suppressed` は抑制済みの件数で、どのしきい値でも合否に影響しません。
`fail_on` は呼び出し側が指定する API 引数です。`[policy]` の設定や CLI オプションには追加されず、
既存の `exit_code` は抑制されていないエラーがあるときだけ `1` になります。

既存の違反を残したまま新たな違反を防ぐには、検証済みの基準結果 `baseline` と比較します。

```rust
let delta = result.gate_summary_since(&baseline);
let passed = delta.gate_passed(fail_on);
```

違反 ID には辺 ID が含まれるため、import の行が移動しただけでも違反 ID が変わることがあります。
まず違反 ID が一致するものを対応付けます。残りはルール ID、依存元と依存先の ID、
プロファイル ID、依存経路上のノード ID の並びが同じものを、違反 ID の昇順で 1 件ずつ対応付けます。
このとき辺 ID と証拠の位置は比較しません。同じ経路の違反が 1 件から 2 件に増えた場合、新規は 1 件です。

`delta.errors` と `delta.warnings` は、現在抑制されていない違反のうち、基準に対応するものがない違反、
抑制が解除された違反、警告からエラーに上がった違反を現在の重大度で数えます。
`delta.suppressed` は現在の抑制済み違反の総数です。
