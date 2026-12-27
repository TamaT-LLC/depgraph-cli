# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## `//go:generate` や go.mod の未対応の指定が複数行あっても Go の解析を失わない

- 1 つのファイルに `//go:generate` が 2 行以上あるか、go.mod や go.work に同じ種類の未対応の指定（`tool`、`exclude`、`ignore`、`godebug`、`retract` など）が 2 行以上あると、Go の解析が `worker-failure:go:malformed-protocol` で丸ごと失敗していました（[#810](https://github.com/TamaT-LLC/depgraph-cli/issues/810)）。行ごとに別の診断として記録し、グラフを残します。
- go.mod の未対応の指定は、これまでどおり診断に出し、`depgraph scan` の結果に `syntax-complete` と `semantic-complete` を付けません。
- `go_generate_not_executed`、`go_parse_error`、go.mod と go.work の行を示す診断は、ID が変わります。この ID は根拠の行と列で決まるので、行が動くと変わります。`go_call_unresolved` などの呼び出しと参照の診断、ノード、サイト、辺の ID は変わりません。

## 大きな Go のモジュールで、呼び出しの解析を最後まで終える

- インターフェイスや関数の値を通した呼び出しの候補を、その呼び出しに要る分だけ調べます。これまでは、依存先を含むすべての関数の呼び出し関係を先に作っていました。hugo のように依存とテストのパッケージが多いモジュールでは、これが終わらずに時間切れになり、Go の型と呼び出しの結果がすべてなくなっていました。
- 依存先のパッケージは、型を調べ終えたものから呼び出しの解析に回し、構文木と型の情報をすぐに手放します。Go の解析が速くなり、使うメモリが減ります。
- 呼び出しの候補、根拠、診断は、これまで終わっていたモジュールでは変わりません。`profiles.go_call_graph = "vta"` では、これまでどおりすべての関数を調べます。
