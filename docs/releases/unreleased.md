# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## Yarn が作るファイルを解析から外す

- コミットされた `.yarn` の下（`releases`、`plugins`、`sdks` など）と `.pnp.loader.mjs` を、`.next` や `node_modules` と同じ「道具が作るもの」として、すべての言語の解析から外します（#736）。これまでは利用者のコードとして解析していたので、`.yarn/sdks` の `pnpapi` の読み込みなどが未解決になり、`semantic-complete` も付きませんでした。
- `.pnp.cjs` と `.pnp.data.json` の扱いは変わりません。
