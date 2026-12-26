# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## TanStack Router のファイルルートの親を、ルート ID で決める

- 意味解析が出すファイルルートの `parent_route` は、URL の前方一致で親を選んでいました。URL が `/` になる `_auth` や `(marketing)/index.tsx` があると、無関係なルートを確定した親として記録していました。今後は構文解析と同じくルート ID で決め、TanStack の生成器が `routeTree.gen.ts` に書く親子と一致させます。`_auth` や index のように URL が親と同じルートにも、親を出します。TanStack Start も同じです。
- `.lazy.tsx` や `.component.tsx` などの分割ファイルは、本体のファイルと同じルートとみなし、本体と同じ親を持たせます。子の親は、本体があれば本体です。
- 大きなパッケージを複数の解析単位に分けたときも、同じ親を出します。これまでは、親のファイルが別の単位にあると、構文解析と意味解析のどちらも親を出さないか、離れた祖先を親にしていました。構文解析では、Next.js と Astro のルートも同じです。
- `createFileRoute` などの文字列のルート ID も、`Route`（以前の TanStack Start では `ServerRoute`）のエクスポートもないファイルと、`createRoute` で定義したルートをエクスポートするファイルは、`src/routes` の下にあってもルートの親子に加えません。`__root` と、`.lazy` や `.component` などの分割ファイルは、名前だけで加えます。`__root` 以外の名前のファイルでも、`createRootRoute` か `createRootRouteWithContext` の結果を `Route` としてエクスポートしていれば、ルート全体の親とみなします。コメントの中だけに `createFileRoute("/posts")` と書いたファイルは、`/posts` のルートにも、その下のルートの親にもしません。
- エクスポートする `Route` の宣言が直接 `createFileRoute` などを呼ぶファイルは、そのルートだけを出します。これまでは、コメントなどに別の `createFileRoute("/old")` があると、そのルートも出し、TanStack Router の意味解析の結果をすべて捨てていました。
- ルート全体の親になるファイルがなく親が決まらないルートは、理由 `tanstack_root_route_not_found` の未解決な `parent_route` として残します。
- 意味解析の `parent_route` は、条件 `tanstack.parent_basis` の値が `generated-registration` から `route-id` に、根拠の `occurrence_kind` が `tanstack_generated_parent_registration` から `tanstack_file_route_parent` に変わります。このため、該当する site と edge の ID も変わります。ルートのノードの ID は、上のコメントの例のように別のルートを出していたファイルと、エクスポートする `Route` のほかに自分の `createRootRoute` も持つファイルを除いて変わりません。根拠の `generated_tree_corroborated` は、`routeTree.gen.ts` の `parentRoute` が同じ親を指すときだけ `true` です。

## コードだけで書いた TanStack Router のルートを検出する

- `createRootRoute`、`createRootRouteWithContext`、`createRoute` をファイルの最上位の変数で宣言していれば、ファイルルートや設定ファイルの有無によらず TanStack Router を検出し、`addChildren` で登録したコードのルートを出します。これまでは、`vite.config.ts` があると `scan` が `worker-failure:web:malformed-protocol` と終了コード 4 で失敗し、モノレポでは無関係なパッケージの結果も残りませんでした。設定ファイルがないと、ルートも診断も出ませんでした。
- 対象は、`package.json` で TanStack Router か TanStack Start に依存するパッケージです。判定に使うのは、`@tanstack/react-router` か `@tanstack/router-core` から名前を指定して import した関数だけです。`import * as` で取り込んだ関数は対象外で、別のパッケージの `createRoute` も同じです。テストのファイルも区別せず、そこにある `createRootRoute` もルートとして数えます。`@tanstack/react-start` に依存するパッケージでは、TanStack Start のルートとして出します。
- 読み取れる登録の書き方は、これまでと同じです。`addChildren` の配列に、変数か三項演算子で並べたルートを読み取ります。配列の中で `postsRoute.addChildren([…])` と続けた `postsRoute`、`addChildren` にオブジェクトで渡した子、`.lazy()` を付けた `createRoute` は出しません。大きなパッケージを複数の解析単位に分けたときは、宣言と登録が別の単位にあるルートも出さず、登録されていないルートとして診断 `web.tanstack_route_declaration_unregistered` を出します。
- `virtualRouteConfig` をオブジェクトのリテラルで書いた設定だけがあるパッケージと、`vite.config.ts` があり `Link` だけを使うパッケージでも、同じ失敗が起きていました。前者は仮想ルートを出し、後者は TanStack Router の検出対象にしません。TanStack Start のパッケージでは、仮想ルートだけでは検出しません。
- `virtualRouteConfig` の木は、`vite.config.ts` や `rsbuild.config.ts` のように、名前に `.config.` を含むファイルだけから読みます。これまでは、ほかのルートがあるパッケージで、説明用のコードなどに書いた同じ名前のプロパティからもルートを出していました。`build.mjs` のような名前のファイルに書いた木は、読まなくなります。

## フレームワークを使う大きなパッケージを、複数の解析単位に分けて解析できる

- Next.js、Astro、TanStack のパッケージを `max_unit_source_files` などの上限で複数の解析単位に分けると、`scan` が終了コード 3 で終わっていました。検出したフレームワークが単位ごとに違うと、後から取り込む単位の結果を `logical profile configuration changed between chunks` として捨てていたためです。今後は、単位ごとに検出したフレームワークの和をとります。
- `vite.config.*` などを持つ TanStack Router のパッケージも、設定ファイルを読む単位と読まない単位でプロジェクトのファイル数が違うために、同じく失敗していました。どの単位も同じ設定ファイルを読むようにしました。
- フレームワークの解析は、同じ解析単位にあるコンポーネントやルートの宣言にだけ関係を結びます。そのため、分けたパッケージでは次の違いが出ることがあります。
  - TanStack Router のコードで宣言したルートは、`addChildren` で登録するファイルが別の単位にあると出ません。TanStack Router の `Link` は、行き先が別の単位にあると未解決になります。同じ単位にルートの宣言も `routeTree.gen.ts` も無いと、`Link` も TanStack Start のサーバー関数も出ません。
  - Next.js や Astro のページが別の単位のコンポーネントを使うと、その単位のコンポーネントや `renders` などの詳しい結果を捨て、警告 `web.next_semantic_delta_discarded` や `web.astro_semantic_delta_discarded` を出します。基本のルートは残ります。
- ルートを持つパッケージを分けたときは、`semantic-complete` を付けず、理由に `framework_semantic_incomplete` を記録します。どの単位にもルートがあって、これまで結合できていたパッケージも同じです。正確な結果が必要なときは、上限を上げて 1 つの単位で解析してください。
