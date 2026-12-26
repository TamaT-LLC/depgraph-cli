# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## フレームワークを使う大きなパッケージを、複数の解析単位に分けて解析できる

- Next.js、Astro、TanStack のパッケージを `max_unit_source_files` などの上限で複数の解析単位に分けると、`scan` が終了コード 3 で終わっていました。検出したフレームワークが単位ごとに違うと、後から取り込む単位の結果を `logical profile configuration changed between chunks` として捨てていたためです。今後は、単位ごとに検出したフレームワークの和をとります。
- `vite.config.*` などを持つ TanStack Router のパッケージも、設定ファイルを読む単位と読まない単位でプロジェクトのファイル数が違うために、同じく失敗していました。どの単位も同じ設定ファイルを読むようにしました。
- TanStack Router のルートをコードか `virtualRouteConfig` だけで宣言し、ルートのファイルを持たないパッケージは、分けなくても `scan` が終了コード 4 で終わっていました。これも直しました。
- フレームワークの解析は、同じ解析単位にあるルートしか見ません。そのため、分けたパッケージでは次の違いが出ることがあります。
  - 別の単位のルートとの関係 (`parent_route` など) が出ません。TanStack Router のコードで宣言したルートは、`addChildren` で登録するファイルが別の単位にあると出ません。TanStack Router の `Link` は、行き先が別の単位にあると未解決になります。設定ファイルの無いパッケージの `Link` と、TanStack Start のサーバー関数は、同じ単位にルートが 1 つも無いと出ません。
  - Next.js や Astro のページが別の単位のコンポーネントを使うと、その単位のコンポーネントや `renders` などの詳しい結果を捨て、警告 `web.next_semantic_delta_discarded` や `web.astro_semantic_delta_discarded` を出します。基本のルートは残ります。
  - TanStack Router の `routeTree.gen.ts` がルートファイルと別の単位にあると、同じ URL のルートが、生成ファイルだけにあるルートとしても出ます。
- ルートを持つパッケージを分けたときは、`semantic-complete` を付けず、理由に `framework_semantic_incomplete` を記録します。どの単位にもルートがあって、これまで結合できていたパッケージも同じです。正確な結果が必要なときは、上限を上げて 1 つの単位で解析してください。
