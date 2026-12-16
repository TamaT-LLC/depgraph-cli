# 未リリース

v0.7.6 以降の変更と互換性は [v0.7.7 リリースノート](v0.7.7.md) に収録しています。

## `cloudflare:workers` をランタイム提供の外部依存として扱う

- Web の解析計画とワーカーは、specifier が `cloudflare:workers` と完全に一致する通常の import と type-only import を、ランタイムが提供する外部依存 `package://cloudflare:workers` として解決します。辺は `resolution_status: external`、`precision: exact` で、根拠位置を保持します。
- `declare module` などで型宣言を与えても、`.d.ts` への実装辺は作りません。
- `cloudflare:worker` や `workerd:workers` など、完全一致しない specifier は従来どおり `unknown` のままです。

## 解析単位ごとの診断

- `depgraph scan --json` は `analysis.units[].diagnosis` に、未知の依存数、ワーカーが報告した未解決サイト数、外部宣言不足数、モジュール宣言不足の TypeScript 診断数、TypeScript 診断数、不完全理由、チェックポイントの扱い（`reused-partial`、`not-stored:<理由>` など）、各分類 3 件までの specifier と参照元の例を出します。テキスト出力も同じ事実を単位ごとに表示します。
- `depgraph scan --plan` はワーカーを実行しません。テキスト出力は単位ごとの未知の参照を表示し、同じ Store で前回のキャッシュ付きスキャンが記録した結果があれば、入力の変化（`unchanged`、`only lockfiles changed`、`changed`、`unknown`）と、そのスキャンが記録した診断を「last scan」の行として表示します。予測は表示しません。

## チェックポイントの再利用

- Web の意味解析が不完全でも、不完全理由が入力だけで決まるもの（型宣言不足などによる TypeScript 診断、未解決サイト、定義グラフの不完全）に限り、部分結果を診断と不完全フラグごとチェックポイントに保存して再利用します。上限、予算、タイムアウト、切り詰め、読み取り不能に当たった結果は保存しません。再利用した結果は `semantic-complete` に数えず、`--strict` の終了コードも `--no-cache` と同じです。
- Web ワーカーは capability `analysis-lockfile-witness-v1` を追加し、意味解析が参照した lockfile の項目を報告します。意味解析のチェックポイントは lockfile の全体ではなく、参照した項目、lockfile の選択、スコープ、検証上の問題に結び付きます。参照していないパッケージの項目だけが変わった場合は、構文解析を再実行して同じ項目を読み直し、一致すれば意味解析を再利用します。読み直せない場合は意味解析を再実行します。
- 壊れたチェックポイント、切り詰められたチェックポイント、別の契約やキーのチェックポイント、lockfile 読み取り索引は、読み込み時に削除して再解析します。
- 再利用の条件と、CI の外側のキャッシュキーに含める項目は [Analysis checkpoints](../reference/analysis-checkpoints.md) に記載します。

MCP の応答に診断が含まれるかは、この変更では検証していません。
