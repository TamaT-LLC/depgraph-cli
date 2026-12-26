# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## `//go:generate` や go.mod の未対応の指定が複数行あっても Go の解析を失わない

- 1 つのファイルに `//go:generate` が 2 行以上あるか、go.mod や go.work に同じ種類の未対応の指定（`tool`、`exclude`、`ignore`、`godebug`、`retract` など）が 2 行以上あると、Go の解析が `worker-failure:go:malformed-protocol` で丸ごと失敗していました（[#810](https://github.com/TamaT-LLC/depgraph-cli/issues/810)）。行ごとに別の診断として記録し、グラフを残します。
- go.mod の未対応の指定は、これまでどおり診断に出し、`depgraph scan` の結果に `syntax-complete` と `semantic-complete` を付けません。
- `go_generate_not_executed`、`go_parse_error`、go.mod と go.work の行を示す診断は、ID が変わります。この ID は根拠の行と列で決まるので、行が動くと変わります。`go_call_unresolved` などの呼び出しと参照の診断、ノード、サイト、辺の ID は変わりません。
