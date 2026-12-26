# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## 大きなリポジトリの scan と問い合わせを速くする

- `scan` は、ワーカーの出力の読み取り、保存、スナップショット ID の計算を、行の並びと CPU の数に合わせて行います。CLI の `deps`、`dependents`、`why`、`impact`、`affected-tests`、`cycles`、`unresolved`、`hotspots`、`deleted-impact` は、スナップショット全体ではなく、答えに要る行だけを読みます。`diff` は、2つのスナップショットの行を順に比べ、違う行だけを読み込みます。行の数が上限を超えるときは、ノードと辺を読む前に失敗します。`policy` は、ルールが使わない側のスナップショットを読みません。`export` は、絞り込みがなく `--max-nodes` か `--max-edges` を超えるとき、全体を読む前に失敗します。build や runtime の観測を重ねたスナップショット、作業量の上限に達しうる大きさのスナップショット、`--session` か `--environment` で絞る問い合わせなどでは、これまでどおり全体を読みます。読んだスナップショットを使い回す `depgraph-mcp` も同じです。
- `health`、`health list`、`health show`、`cleanup` は、対象の範囲ごとに Store の表を読み直さず、いくつかの範囲の行を1回の通し読みで集めます。上限を超えて分割した範囲も覚えておき、次からは解析し直しません。`depgraph-mcp` の `health_summary_get`、`health_findings_list`、`health_finding_get` も同じです。build や runtime の観測を重ねたスナップショットは、これまでどおり全体を読みます。
- 結果、並び順、診断、作業量の上限、Store の形式、スナップショット ID は変わりません。既存の Store とチェックポイントをそのまま使えます。
- 全体を読まない問い合わせは、答えに要らない行の JSON が壊れていても失敗しなくなります。
