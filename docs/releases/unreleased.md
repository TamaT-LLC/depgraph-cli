# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## Cloudflare Workers の組み込みモジュールを外部の実行環境として扱う

- `cloudflare:durable-objects`、`cloudflare:email`、`cloudflare:node`、`cloudflare:pipelines`、`cloudflare:sockets`、`cloudflare:test`、`cloudflare:workflows` の import を、`cloudflare:workers` と同じく `package://cloudflare:sockets` などへの `external`、`exact` の辺にします（#838）。これまでは `npm:cloudflare:sockets@unknown` という実在しないパッケージへの辺になり、解析単位に不明な依存があると判定していました。
- 一致は完全一致だけで判定します。`cloudflare:worker` のような綴り違いや、一覧にない `cloudflare:` のモジュールの扱いは変わりません。
