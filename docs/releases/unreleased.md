# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## 名前の多い import を取りこぼさない

- 名前をいくつ並べた `import { … } from` と `export { … } from` でも、ファイル間の辺を出します（#745）。これまでは `import` や `export` から 128 トークン以内に `from` がないと、63 個ほどの名前で辺が消え、診断も出ませんでした。

## npm の名前になり得ない指定子を、外部パッケージにしない

- `@/x`、`~/x`、`$lib/x` のように npm のパッケージ名になり得ない指定子は、外部パッケージではなく未解決として記録し、理由に `package_name_invalid` を付けます（#752）。Vite や webpack の設定だけにある alias を読めていないことに、未解決の件数で気づけます。
- そのため、これまで未解決が 0 件だったリポジトリでも `scan --strict` が失敗することがあります。ファイル境界のルールの対象に、この指定子を使うファイルがあるときは、`unevaluated_references_incomplete` も `true` になります。
- `package.json` か lockfile にある名前、`node_modules` にあるパッケージの名前、`virtual:` や `https:` のような scheme で始まる指定子の扱いは変わりません。
- フレームワークが用意する仮想モジュールのうち、`$app/navigation` や `~icons/…` のように scheme のないものは alias と見分けられないため、未解決になります。
- npm の名前として正しくても、import 元の `package.json`、lockfile、workspace のどこにもないパッケージは、外部パッケージのまま、理由に `package_not_declared_or_locked` を加えます。`node_modules` で実体を確認できたものには付けません。
- `dep?raw` や `dep/style.css#x` のように query や fragment が付いた指定子は、それを除いた `dep` を、パッケージの名前として調べます。
- npm の名前になり得ない指定子の import が未解決のとき、そこから得た名前の呼び出しも、外部パッケージへの辺ではなく未解決にします。
- `@/logo.svg` や `@/data.json` のように、alias の先のファイルを TypeScript が読み込まないときは、理由 `asset_type_declaration_unavailable` を意味解析の結果に記録します。

## Cloudflare Workers の組み込みモジュールを外部の実行環境として扱う

- `cloudflare:durable-objects`、`cloudflare:email`、`cloudflare:node`、`cloudflare:pipelines`、`cloudflare:sockets`、`cloudflare:test`、`cloudflare:workflows` の import を、`cloudflare:workers` と同じく `package://cloudflare:sockets` などへの `external`、`exact` の辺にします（#838）。これまでは `npm:cloudflare:sockets@unknown` という実在しないパッケージへの辺になり、解析単位に不明な依存があると判定していました。
- 一致は完全一致だけで判定します。`cloudflare:worker` のような綴り違いや、一覧にない `cloudflare:` のモジュールは、下の節のとおり未解決になります。

## `astro:`、`bun:`、`virtual:` のモジュールを npm のパッケージとして数えない

- `astro` を宣言したパッケージの `astro:content` などと、`bun:sqlite` などの import を、`package://astro:content` のような `external`、`exact` の辺にします（#839）。対象は astro 7.5.3 と bun-types 1.5.0 の型定義にあるモジュールで、完全一致だけで判定します。これまでは `npm:astro:content@unknown` という実在しないパッケージへの辺でした。
- `virtual:pwa-register` のように、プラグインが作るモジュールは、理由 `virtual_module_unresolved` を付けて未解決にします。一覧にない `astro:`、`bun:`、`cloudflare:` のモジュールと、`astro` を宣言していないパッケージの `astro:` も同じです。未解決が増えるので、これまで未解決が 0 件だったリポジトリでも `scan --strict` が失敗することがあります。
- `npm:`、`jsr:`、`https:`、`http:`、`data:`、`file:`、`blob:` で始まる指定子と、`bun` だけの指定子の扱いは変わりません。
