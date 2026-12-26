# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## Next.js の `pages/api` のハンドラーを既定エクスポートで見つける

- `pages/api` のルートは、既定エクスポートの関数をハンドラーとして結びます（#756）。これまでは App Router の `route.ts` と同じく `GET` や `POST` の名前を探していたため、既定エクスポートだけを書いたファイルには `web.next_component_export_unresolved` の診断が出て、そのファイルを `unused-file` に数えていました。HTTP メソッドの条件は付けません。`pages/api` で `GET` などの名前付きエクスポートだけを書いたファイルと、名前のないアロー関数や `withAuth(handler)` のような呼び出しの結果を既定エクスポートにしたファイルには、この診断が出ます。ハンドラーを結べないファイルと、ほかのファイルから再エクスポートするだけのファイルは、ここではまだ `unused-file` に残ります。
- `pages/api` の既定エクスポートは、`export { handler as default }` や `export default handler satisfies NextApiHandler` の形でも見つけます。`as` や `satisfies` を付けた形で見つけるのは、同じファイルで宣言したハンドラーだけです。`route.ts` の `export { handler as GET }` と、ページの `export { Home as default }` も同じです。ほかのファイルから再エクスポートしたものは、根拠の位置として再エクスポートしたファイルの先頭を示します。大きいプロジェクトを分けて解析したとき、再エクスポート元が別の組にあると、この診断を出してルートだけを残します。
