# 未リリース

v0.7.7 以降の変更と互換性は [v0.7.8 リリースノート](v0.7.8.md) に収録しています。

## `cloudflare:workers` をランタイム提供の外部依存として扱う

- Web の解析計画とワーカーは、specifier が `cloudflare:workers` と完全に一致する通常の import と type-only import を、ランタイムが提供する外部依存 `package://cloudflare:workers` として解決します。辺は `resolution_status: external`、`precision: exact` で、根拠位置を保持します。
- `declare module` などで型宣言を与えても、`.d.ts` への実装辺は作りません。
- `cloudflare:worker` や `workerd:workers` など、完全一致しない specifier は従来どおり `unknown` のままです。

## 解析単位ごとの診断

- `depgraph scan --json` は `analysis.units[].diagnosis` に、未知の依存数（論理単位ごとに、最後の段階の最初の chunk に 1 回だけ数えます）、ワーカーが報告した未解決サイト数、外部宣言不足数、モジュール宣言不足の TypeScript 診断数、TypeScript 診断数、不完全理由、チェックポイントの扱い（`reused-complete`、`not-stored:<理由>` など）、各分類 3 件までの specifier と参照元の例を出します。ワーカーの出力が `scan_completed` まで届かなかった単位には、ワーカーの集計を出しません。
- `depgraph scan` のテキスト出力は、段階ごとの再利用数と、`semantic-complete` でない意味解析単位の件数、理由、チェックポイントの扱い、例を表示します。
- `depgraph scan --plan` はワーカーを実行しません。テキスト出力は単位ごとの未知の参照と例を表示し、ワーカーの結果や再利用は表示しません。
- MCP の応答には、この診断は含まれません。
