# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## Next.js が名前で読み込むファイルを使用中と数える

- これまで `cleanup` と `health` は、`proxy`、`middleware`、`instrumentation`、`instrumentation-client`、`mdx-components`、`pages/_app`、`pages/_document`、`pages/_error` を、どこからも import されないという理由で `unused-file` に数えることがありました（#757）。`export { default } from "../../lib/view"` のような再エクスポートだけのページやルート、名前のない関数を既定エクスポートにしたページも同じです。今後は、ルートから入り口のファイルへの `loads` の辺を出し、使用中と数えます。
- `pages/_app`、`pages/_document`、`pages/_error`、`mdx-components` をルートのグラフに加えました。Pages Router の各ページは `parent_route` で `_app` に、`_app` は `_document` につながります。`_app` が描画する共通の部品を変えたとき、その影響を受けるページをたどれます。
- `/_next/special/` で始まる、URL を持たないルートから `/` への `parent_route` の辺を出さなくなりました。
- `pages/api` を除く Next.js のルートの既定エクスポートがクラスのとき、メソッドではなくクラスをコンポーネントとして結びます。
- `app/` の下にある `proxy` と `instrumentation` をルートに数えなくなりました。Next.js はこの 2 つを、`app` か `pages` と同じディレクトリからしか読み込みません。`middleware` も同じです。`src/app` を使うプロジェクトのルートに残った `proxy.ts` は、使用中と数えません。`instrumentation-client` と `mdx-components` は、`pageExtensions` の設定によらず見つけます。`src/` とプロジェクトのルートの両方にあるときは、バンドラーによって読み込む側が違うので、両方を使用中と数えます。`instrumentation-client` への `loads` の辺は、環境を `browser` にします。
- `app` や `pages` という名前のディレクトリに Next.js のプロジェクトがあるときも、ルートグループと並列ルートを正しく区別し、Pages Router のページを App Router に数えません。

## Next.js の `pages/api` のハンドラーを既定エクスポートで見つける

- `pages/api` のルートは、既定エクスポートの関数をハンドラーとして結びます（#756）。これまでは App Router の `route.ts` と同じく `GET` や `POST` の名前を探していたため、既定エクスポートだけを書いたファイルには `web.next_component_export_unresolved` の診断が出て、そのファイルを `unused-file` に数えていました。HTTP メソッドの条件は付けません。`pages/api` で `GET` などの名前付きエクスポートだけを書いたファイルと、名前のないアロー関数や `withAuth(handler)` のような呼び出しの結果を既定エクスポートにしたファイルには、この診断が出ます。
- `pages/api` の既定エクスポートは、`export { handler as default }` や `export default handler satisfies NextApiHandler` の形でも見つけます。`as` や `satisfies` を付けた形で見つけるのは、同じファイルで宣言したハンドラーだけです。`route.ts` の `export { handler as GET }` と、ページの `export { Home as default }` も同じです。ほかのファイルから再エクスポートしたものは、根拠の位置として再エクスポートしたファイルの先頭を示します。大きいプロジェクトを分けて解析したとき、再エクスポート元が別の組にあると、この診断を出してルートだけを残します。
