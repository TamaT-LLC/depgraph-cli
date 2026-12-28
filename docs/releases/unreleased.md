# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## TanStack Router のファイルルートの親を、ルート ID で決める

- 意味解析が出すファイルルートの `parent_route` は、URL の前方一致で親を選んでいました。URL が `/` になる `_auth` や `(marketing)/index.tsx` があると、無関係なルートを確定した親として記録していました。今後は構文解析と同じくルート ID で決め、TanStack の生成器が `routeTree.gen.ts` に書く親子と一致させます。`_auth` や index のように URL が親と同じルートにも、親を出します。TanStack Start も同じです。
- `.lazy.tsx` や `.component.tsx` などの分割ファイルは、本体のファイルと同じルートとみなし、本体と同じ親を持たせます。子の親は、本体があれば本体です。
- 大きなパッケージを複数の解析単位に分けたときも、同じ親を出します。これまでは、親のファイルが別の単位にあると、構文解析と意味解析のどちらも親を出さないか、離れた祖先を親にしていました。構文解析では、Next.js と Astro のルートも同じです。
- `createFileRoute` などの文字列のルート ID も、`Route`（以前の TanStack Start では `ServerRoute`）のエクスポートもないファイルと、`createRoute` で定義したルートをエクスポートするファイルは、`src/routes` の下にあってもルートの親子に加えません。`__root` は、名前だけで加えます。`__root` 以外の名前のファイルでも、`createRootRoute` か `createRootRouteWithContext` の結果を `Route` としてエクスポートしていれば、ルート全体の親とみなします。コメントの中だけに `createFileRoute("/posts")` と書いたファイルは、`/posts` のルートにも、その下のルートの親にもしません。
- エクスポートする `Route` の宣言が直接 `createFileRoute` などを呼ぶファイルは、そのルートだけを出します。これまでは、コメントなどに別の `createFileRoute("/old")` があると、そのルートも出し、TanStack Router の意味解析の結果をすべて捨てていました。
- ルート全体の親になるファイルがなく親が決まらないルートは、理由 `tanstack_root_route_not_found` の未解決な `parent_route` として残します。
- 意味解析の `parent_route` は、条件 `tanstack.parent_basis` の値が `generated-registration` から `route-id` に、根拠の `occurrence_kind` が `tanstack_generated_parent_registration` から `tanstack_file_route_parent` に変わります。このため、該当する site と edge の ID も変わります。ルートのノードの ID は、上のコメントの例のように別のルートを出していたファイルと、エクスポートする `Route` のほかに自分の `createRootRoute` も持つファイルを除いて変わりません。根拠の `generated_tree_corroborated` は、`routeTree.gen.ts` の `parentRoute` が同じ親を指すときだけ `true` です。

## コードだけで書いた TanStack Router のルートを検出する

- `createRootRoute`、`createRootRouteWithContext`、`createRoute` をファイルの最上位の変数で宣言していれば、ファイルルートや設定ファイルの有無によらず TanStack Router を検出し、`addChildren` で登録したコードのルートを出します。これまでは、`vite.config.ts` があると `scan` が `worker-failure:web:malformed-protocol` と終了コード 4 で失敗し、モノレポでは無関係なパッケージの結果も残りませんでした。設定ファイルがないと、ルートも診断も出ませんでした。
- 対象は、`package.json` で TanStack Router か TanStack Start に依存するパッケージです。判定に使うのは、`@tanstack/react-router` か `@tanstack/router-core` から名前を指定して import した関数だけです。`import * as` で取り込んだ関数は対象外で、別のパッケージの `createRoute` も同じです。テストのファイルも区別せず、そこにある `createRootRoute` もルートとして数えます。`@tanstack/react-start` に依存するパッケージでは、TanStack Start のルートとして出します。
- 読み取れる登録の書き方は、下の「コード方式の TanStack Router で、入れ子の登録、遅延読み込み、URL を正しく読む」に書きます。大きなパッケージを複数の解析単位に分けたときは、宣言と登録が別の単位にあるルートは出さず、登録されていないルートとして診断 `web.tanstack_route_declaration_unregistered` を出します。
- `virtualRouteConfig` をオブジェクトのリテラルで書いた設定だけがあるパッケージと、`vite.config.ts` があり `Link` だけを使うパッケージでも、同じ失敗が起きていました。前者は仮想ルートを出し、後者は TanStack Router の検出対象にしません。TanStack Start のパッケージでは、仮想ルートだけでは検出しません。
- `virtualRouteConfig` の木は、設定ファイルだけから読みます。これまでは、ほかのルートがあるパッケージで、説明用のコードなどに書いた同じ名前のプロパティからもルートを出していました。`build.mjs` や `vite.config.prod.ts` のような名前のファイルに書いた木は、読まなくなります。読む設定ファイルの名前は、下の「TanStack Router の仮想ルートを、公式の書き方で読む」に書きます。

## コード方式の TanStack Router で、入れ子の登録、遅延読み込み、URL を正しく読む

- `rootRoute.addChildren([postsRoute.addChildren([postRoute])])` のような入れ子の登録と、`addChildren({ postRoute })` のようなオブジェクトの登録を読みます。これまでは、入れ子の要素とオブジェクトを実行時に決まる集合とみなし、未解決にしていました。ループ、`.map`、スプレッドで作る子は、これまでどおり未解決に残します。
- コードのルートの URL を、TanStack Router と同じ規則でつなぎます。`/posts` の下の `path: "/$postId"` は `/$postId` ではなく `/posts/$postId` に、`path: "/"` は `/` ではなく `/posts/` になります。`id` だけのレイアウトは URL に出ず、その下の `path: "dash"` は `/layout/dash` ではなく `/dash` になります。
- `createRoute({...})` に `.lazy(...)` や `.addChildren(...)` を続けて宣言したルートを出します。`.lazy()` と、`component` に直接書いた `lazyRouteComponent` が `import()` で読み込むファイルへは、ルートから `loads` の辺を出します。
- `path` が文字列でないか、スプレッドで隠れているコードのルートは、`id` を URL の代わりに使わず、`web.tanstack_route_pattern_unresolved` として報告します。
- URL が変わるコードのルートと、`id` を URL と区別する必要があるルートは、ノードの ID も変わります。それ以外のコードのルートの ID は変わりません。
- コードのルートへの `navigates_to` は、`/posts` のように親とそのインデックスルートの URL が末尾の `/` だけで違うとき、ファイルルートと同じく両方を候補にします。`id` だけのレイアウトは候補に含めません。

## TanStack Router の仮想ルートを、公式の書き方で読む

- `virtualRouteConfig` に `@tanstack/virtual-file-routes` の `rootRoute`、`route`、`index`、`layout` の呼び出しを書いた設定から、仮想ルートと親子を出します。対象は、パッケージの直下にある `vite.config`、`router.config`、`tanstack.config`、`rsbuild.config`、`rspack.config` です（拡張子は `js`、`jsx`、`ts`、`tsx`、`mjs`、`cjs`、`mts`、`cts`）。`webpack.config` は読みません。TanStack を使うパッケージでは、`rsbuild.config` と `rspack.config` の `routesDirectory`、`basepath`、`generatedRouteTree` も読むようになり、ファイルルートの URL が変わることがあります。値を同じファイルの定数や、相対パスで import した変数、ファイルのパス（`"./routes.ts"`）で書いてもかまいません。ただし、パスを定数に入れて渡す書き方は読まず、`web.static_config_unresolved` で報告します。これまでは、オブジェクトのリテラルを直接書いたときだけ読み、ほかの書き方は診断も出さずに無視していました。
- 仮想ルートの `file` を、設定ファイルの場所ではなく `routesDirectory` からの相対パスとして読みます。これまで出ていなかった、ルートから実際のファイルへの `loads` が出ます。ファイルが同じパッケージに見つからないときは、理由 `tanstack_virtual_route_file_not_in_package` の未解決な `loads` を残します。
- 仮想ルートの URL を、TanStack の生成器と同じ規則でつなぎます。`/posts` の下の `/$postId` は `/$postId` ではなく `/posts/$postId` になります。`layout` と `(group)` は URL には出ず、ルート ID にだけ入ります。設定ごとに別のツリーを持てるように、仮想ルートのノードの ID には、ツリーを書いたファイルも入ります。このため、仮想ルートのノードの ID はすべて変わります。URL の先頭には、設定ファイルの `basepath` だけを付けます。`createRouter({ basepath })` の値は、仮想ルートのあるパッケージでは使いません。
- 実行しないと決まらない値は、`web.static_config_unresolved` で報告します。読み取れたルートはそのまま出します。ツリーを関数に渡したり別の変数を通したりして書き換える設定と、import したツリーを設定ファイルの中で書き換える設定は検出できず、書き換える前のルートを出します。1 つのパッケージに `routesDirectory` や `basepath` の違うルーターがいくつもあるときも、区別せず 1 つの値を使います。
- `createRootRoute` の結果を `Route` としてエクスポートするファイルは、ルート全体の親になるとき、名前が `__root` でなくても URL を `/` にします。これまで `root.tsx` は `/root` になっていました。該当するファイルがパッケージに 2 つ以上あるときは、パスの順で最初の 1 つだけを `/` にします。`__virtual.ts` はルートとして数えません。この 2 つで、生成済みツリーとの `web.tanstack_route_tree_drift` の警告が減ります。
- `physical` と `__virtual.ts` の中のルートは、仮想ルートとしては出しません。中のファイルが自分のルート ID を書いているので、ファイルルートとして出ます。`physical` のディレクトリが `routesDirectory` の外にあるときと、名前が `-` で始まるときは、中のルートを出さず、`web.static_config_unresolved` で報告します。
- 別のパッケージにあるツリーのファイルは読まず、`web.static_config_unresolved` で報告します。下のディレクトリにある設定と、`tsr.config.json`、TanStack Start の設定の `virtualRouteConfig` は読みません。

## TanStack Start のサーバー関数の呼び出しを、公式の書き方でたどる

- `~/fn/posts` のような別名の import と、`export { getPosts as listPosts } from "./posts"` や `export *` を通したサーバー関数の呼び出しからも、`rpc_call` を出します。これまでは、`./` や `../` で始まり、宣言のあるファイルを直接指す import だけを読み、ほかは診断も出さずに無視していました。ミドルウェアの import も同じです。拡張子を省いて `.mts`、`.mjs`、`.cts`、`.cjs` のファイルを指すときは、`./` や `../` で始まる import だけを読みます。
- `loader: getPosts`、`loader: { handler: getPosts }`、`beforeLoad: getPosts` のように関数をそのまま渡したルートと、`useServerFn(getPosts)` を使う部品からも、`rpc_call` を出します。`useQuery({ queryFn: getPosts })` のように、ほかの関数へ渡しただけのものは、呼ぶかどうか分からないので `rpc_call` にしません。
- 1 つのファイルに `createRoute` のルートがいくつもあるとき、`rpc_call` と `uses_middleware` は、その呼び出しやオプションを書いたルートから出します。これまでは、ファイルのうち 1 つのルートにまとめて付けていました。`__root` 以外のファイルで宣言したルート全体の親のミドルウェアも、同じファイルにある下のルートへ受け継ぎます。1 つのパッケージにルート全体の親がいくつもあるとき、`createRoute` のルートは、`getParentRoute` がたどり着く親のミドルウェアだけを受け継ぎます。`() => roots.appRoot` のように親をたどれない書き方のときは、パッケージにあるルート全体の親すべてから受け継ぎます。
- `getParentRoute: () => roots.appRoot` のように、変数の名前でない式を返すルートがあっても、TanStack のグラフ全体が消えなくなりました。
- 引数や内側の変数が、import したサーバー関数や `useServerFn` と同じ名前のとき、その呼び出しから `rpc_call` を出しません。
- `const authedFn = createServerFn().middleware([auth])` のように `handler` のない宣言は、サーバー関数を作るための関数として扱い、`server_function` のノードを出しません。これまでは、呼び出せるサーバー関数として出していました。
- `authedFn({ method: "POST" }).handler(...)` のように作ったサーバー関数を出します。HTTP メソッド、バリデーター、ミドルウェアは、もとの `authedFn` のものを受け継ぎます。変数やスプレッド、`[key]` のように値の分からない名前で渡した HTTP メソッドは、`GET` とみなさず、`http_method` を `null` にします。受け継いだミドルウェアへの `uses_middleware` は、条件 `tanstack.start.middleware_scope` の値が `handler-inherited` です。`.middleware()` を続けて何度か呼んだときは、すべてのミドルウェアを出します。
- 大きなパッケージを複数の解析単位に分けたとき、別の単位にあるサーバー関数と `authedFn` はこれまでどおりたどれません。

## TanStack Start のサーバールートとミドルウェアの連鎖を読む

- ルートの `server.handlers` を読み、ハンドラーへの `handled_by` を HTTP メソッドの条件 (`tanstack.start.http_method`) 付きで出します。オブジェクトと、`({ createHandlers }) => createHandlers({ ... })` の両方に対応します。メソッドごとの `middleware` も、同じ条件の付いた `uses_middleware` で出します。`...shared` や変数のように、実行しないとメソッドが決まらない部分は `web.tanstack_start_server_handlers_unresolved` で報告します。
- `createMiddleware().middleware([logger])` を読み、ミドルウェアから別のミドルウェアへ `uses_middleware` を出します。`uses_middleware` の出どころが `middleware` のノードになるのは、この版からです。
- `const allow = (role) => createMiddleware()...` のように、引数を取ってミドルウェアを返す関数も `middleware` のノードにします。`.middleware([allow("admin")])` は `allow` への辺になります。これまでは診断も出さずに無視していました。配列の要素が分からないときは、`web.tanstack_start_middleware_unresolved` で報告します。
- `src/start.ts` が `startInstance` として公開する `createStart(...)` を読みます。`requestMiddleware` は、そのパッケージのすべてのルートとサーバー関数から、`functionMiddleware` は、すべてのサーバー関数から `uses_middleware` を出します。条件 `tanstack.start.middleware_scope` の値は `global-request` と `global-function` です。スプレッドなどで決まらない部分は `web.tanstack_start_instance_unresolved` で報告します。ビルドの観測では、この 2 つの辺は確かめません。`createCsrfMiddleware(...)` を代入した変数もミドルウェアとして読みます。`src/start.ts` がないときに Start が自動で足すものは出しません。パッケージの `src` の直下にないファイルは読みません。
- 親のルートの `server.middleware` を、ルートの親子をたどって受け継ぎます。これまでは、ファイル名が `_auth.` で始まる同じディレクトリのルートだけでした。`_auth/dir.tsx` と、`posts.tsx` の下の `posts.$id.tsx` にも出ます。普通のレイアウトから受け継いだものは `route-inherited-layout` です。親子は `createFileRoute("/_auth/dir")` のルート ID で決めるので、生成器が書き直す前の古い ID のままのファイルは、その ID の親から受け継ぎます。`_auth_/apart.tsx` のように、ディレクトリの形で `_auth` を抜けたルートにも、`_auth_.apart.tsx` と同じく抜けたことを示す `uses_middleware` を出します。
- `{ GET: list, ...overrides }` や `{ requestMiddleware: [auth], [key]: [] }` のように、後ろのスプレッドや値の分からない名前で置き換わりうるハンドラーとミドルウェアは、辺を出さずに診断で報告します。スプレッドの後ろに書いた値は、そのまま読みます。
- ハンドラーが別のファイルから import した関数のときも、その関数への `handled_by` を出します。
- 別の解析単位にある親のルート、ミドルウェア、`src/start.ts` は読みません。

## TanStack Start の版を lockfile で判定する

- `@tanstack/react-start` を `latest`、`*`、`catalog:` で指定したパッケージでも、サーバー関数とミドルウェアの関係を出します。これまでは `package.json` の文字列だけを見て、メジャー 1 と読めなければ、そのパッケージのサーバー関数をすべて出しませんでした。
- `package.json` の範囲だけで 1 系かどうかが決まらないときは、lockfile に入っている版で判定します。`>=1.0.0` や `^1.0.0 || ^2.0.0` のように 1 系より広い範囲も、入っている版が 1 系なら読みます。`npm:@tanstack/react-start@^1.170.0` と `workspace:^1.170.0` の範囲も読みます。
- `package.json` からも lockfile からも版が決まらないときは、1 系として読み、`web.tanstack_start_version_unresolved` で報告します。lockfile がなく、版が `pnpm-workspace.yaml` の `catalog` にだけ書いてあるときも同じです。
- 対象外の版を報告する `web.tanstack_start_version_unsupported` が、`scan` の結果に出るようになりました。

## TanStack のビルドの観測を、実物の Vite 7 と Vite 8 で通す

- `depgraph resolve --build` の `tanstack-start` と `tanstack-router` が、Vite 8 を受け付けます。`tanstack-start` は Vite 7 と 8、`tanstack-router` は Vite 6、7、8 に対応します。Rsbuild には対応しません。
- `tanstack-start` は、Vite 7 でも実際のサーバー側のビルドで必ず失敗していました。`react` や `node:async_hooks` のように、出力に入らず外部のまま残る import を不正としていたためです。これからは出力どうしの関係から除き、バンドラーのモジュールグラフにあるものを外部のモジュールとして記録します。Vite 8 がチャンクを書くときに足すモジュールは、仮想モジュールとして記録します。
- `tanstack-router` は、`\0vite/modulepreload-polyfill.js` のように `\0` で始まる ID を不正とし、`index.html` を入口にしたビルドで必ず失敗していました。これからは仮想モジュールとして読みます。
- `existingVitePlugins` に、プロジェクトのプラグインの一覧を、Vite の設定と同じ書き方で渡せます。Vite が `enforce` で並べ替えると、これまでは `plugin_chain_invalid` で止まりました。
- 観測が失敗したときは、最初の理由を表示します。これまで Vite 8 では、後から出る `web.tanstack_router_build_observation_incomplete` だけが見えました。
- `tanstack-router` は、対応をうたっていた Vite 6 でも必ず `web.tanstack_router_build_vite_version_unsupported` で失敗していました。Vite 6 はフックに版を渡さないので、プロジェクトに入っている Vite の版を読みます。
- 仮想モジュールの ID が、リポジトリの置き場所によらず同じになります。

## TanStack Router の遷移を、公式の書き方で読む

- 次の書き方から `navigates_to` を出します。これまでは診断も出さずに無視していました。
  - `redirect({ to })`。`beforeLoad` などの中のものは、その関数から出ます。出どころの種類は `tanstack_redirect` で、環境は `beforeLoad` の辺と同じ `server` です。
  - `Route` と `getRouteApi("/posts/$id")` の `.redirect()`、`.useNavigate()`、`.Link`。
  - `createLink(部品)` で作ったリンク。`(props) => <CreatedLink {...props} />` のように包んだ部品と、別のファイルから import したものも読みます。関数宣言で包んだ部品、`to` や `from` を自分で受け取る部品、`{...props}` の後でそれらを決める部品、`export default createLink(部品)` のように名前のないものは読みません。
  - `linkOptions({ to })` やオブジェクトを、`<Link {...options}>`、`navigate(options)`、`redirect(options)` で使うとき。変数の値までたどります。`linkOptions` の中身が分からないときと、`links.home` のような `linkOptions` の置き場所の一部を使うとき、`ok ? { to } : other` や `ok && { to }` で決まるときは、未解決の `navigates_to` を残します。
  - 後のコードが `to` を置き換えうるときも未解決です。オブジェクトの `to` より後ろに中身の分からない `...overrides` か `[key]: 値` があるときと、変数を宣言したファイルに `options.to = ...` か `options[key] = ...` があるときです。`<Link to="/login" {...props}>` のように JSX の要素に直接足す中身の分からない属性は、遷移先を変えないとみなし、`/login` に解決します。
- `to=".."` のような相対の遷移先を、`from` か、`Route` と `getRouteApi` のルートを基準に解決します。どれもないときと、`from` が読めないとき、`navigate({ ...overrides, to: ".." })` のように中身の分からない値が `from` を足しうるとき、`getRouteApi` のルートが同じ解析単位に見つからないときは未解決です。`getRouteApi(id).redirect()` は、TanStack Router の実装と同じく、URL ではなくルート ID を基準にします。`from={Route.id}` は未解決です。`createRouteMask` の相対の `to` は未解決です。TanStack Router が、`createRouteMask` の `from` ではなく、遷移する側の場所を基準にするためです。`to="login"` のように `/` で始まらない遷移先も相対なので、`/login` とはみなさなくなりました。
- `useNavigate()` の変数を、それがある関数の中だけで見ます。これまでは、同じファイルの別の関数にある同じ名前の変数の呼び出しも、遷移とみなしていました。
- 条件式の遷移先は、すべての枝のルートが見つかるときだけ候補にします。片方が変数、見つからないルート、基準の分からない相対の遷移先のときは、全体を未解決にします。これまでは、読めた枝だけに確定していました。`a ? "/x" : b ? "/y" : "/z"` のように重なる条件式も読みます。
- `router.preloadRoute()` は画面を移らないので、出しません。
- 別の解析単位にあるルート、リンク、`linkOptions` はたどりません。

## TanStack のルートの場所を、公式の設定から読む

- `tsr.config.json` の `routesDirectory`、`generatedRouteTree`、`virtualRouteConfig` (ファイルのパス) を読みます。同じ項目が Vite などのプラグインの設定にもあるときは、上流と同じくプラグインの側を使います。プラグインの設定を関数 (`tanstackRouter(() => ({ ... }))`) で渡すときは、上流と同じく `tsr.config.json` を使いません。
- プラグインに渡した変数は、同じファイルの宣言をたどって読みます。別のファイルにあるもの、関数を呼び出した結果、条件で選ぶものは、中に見える場所の値も使わず、`web.static_config_unresolved` で報告します。ほかの所に値がなければ、`tsr.config.json` か既定の場所を使います。
- プラグインに渡したオブジェクトに同じ項目がいくつもあるときは、JavaScript と同じく後のものを使います。条件が成り立つときだけ置き換わる項目と、プラグインを呼ばない設定ファイルに違う値がいくつもある項目は、どれかを選ばずに `web.static_config_unresolved` で報告します。プラグインを 2 回呼ぶ設定では、最初の呼び出しの設定だけを使います。
- `vite.config` が拡張子違いでいくつもあるときは、Vite が最初に読むもの (`js`、`mjs`、`ts`、`cjs`、`mts`、`cts` の順) だけを読みます。
- `vite.config.mts` と `vite.config.cts` を読みます。`next`、`astro` などの `.mts` と `.cts` の設定も同じです。これまでは、警告も出さずに無視していました。
- TanStack Start の `srcDirectory` を読みます。`tanstackStart({ router: { routesDirectory } })` と `generatedRouteTree` は、パッケージではなく `srcDirectory` (既定は `src`) からの相対パスとして扱います。初期の版の `tanstackStart({ tsr: { ... } })` に書いた値は、これまでどおりパッケージからの相対パスです。
- TanStack に依存するパッケージにファイルルートが 1 つも見つからず、同じパッケージのほかの場所のファイルが `createFileRoute` のルートをエクスポートしているときは、`web.tanstack_routes_outside_directory` の警告でそのファイルを示します。

## TanStack のルートでないファイルを、ルートにしない

- ルートの場所にあっても、`Route` のエクスポートも `createFileRoute` などの文字列もないファイルは、ルートとして出しません。これまでは、ファイル名から作った URL を確定したルートとして出していたため、補助のファイルの分だけ実在しない URL が増え、`web.tanstack_route_tree_drift` も出ていました。`posts.component.tsx` や `loader.ts` のような分割ファイルも同じです。`__root` だけは、これまでどおり名前だけでルートとみなします。`posts.tsx` がなく分割ファイルだけでルートを作っていた古い版の書き方も、ルートとして出しません。
- `routeFileIgnorePrefix` (既定は `-`)、`routeFileIgnorePattern`、`routeFilePrefix` を、`tsr.config.json` とプラグインの設定から読みます。名前が `.` で始まるファイルとディレクトリも、上流と同じく読みません。正規表現として読めないか、照合に 1 秒を超えてかかる `routeFileIgnorePattern` は使わず、`web.static_config_unresolved` で報告します。仮想ルートの設定か `__virtual.ts` があるパッケージでは、この 3 つの設定を使わず、これまでどおり `-` で始まる名前だけを除きます。
- `[_]under.tsx` の URL を `/_under` にします。角かっこで囲んだ `_` は URL の一部です。
- 中身が空のファイルは、ひな形が書き込まれる前のルートとみなし、`precision` を `exact` ではなく `heuristic` にします。フレームワークの解析では、ファイルからルートへの `route_entry` を出しません。
- index ルートがないだけで、生成済みツリーに `/` が足りないという `web.tanstack_route_tree_drift` は出なくなりました。
- 文字列のルート ID がないファイルの URL は、生成器と同じ規則で決めます。index ルートの末尾には `/` が付きます。

## TanStack のルートを、別ファイルの部品とデータの取得に結ぶ

- `component`、`loader`、`beforeLoad`、`context` に渡した名前を、import 先の定義までたどります。これまでは、ルートと同じファイルにある定義だけを探していました。import した `component` と `beforeLoad` は何も記録せず、import した `loader` と `context` は、`loads` の先をルートのファイル自身にしていました。別名の import、default import、再エクスポートもたどります。部品はクラスでもかまいませんが、クラスの部品には定義への `implemented_by` がなく、ファイルへの `declared_in` だけを持ちます。TanStack Start も同じです。
- `errorComponent`、`pendingComponent`、`notFoundComponent`、`shellComponent` からも `renders` を出します。どの項目のものかは、条件の `tanstack.component_option` と、`tanstack_route_error_component` のような出どころの種類で見分けられます。`component` の `renders` には、この条件を付けません。
- `loader: { handler: fetchHome }` のようなオブジェクトと、`loader() {}` のようなメソッドも読みます。
- `component: () => <Hero />` のように名前のない関数を直接書いたルートは、その中に書いた部品への `renders` を出します。HTML の要素と、`<Theme.Provider>` のようなオブジェクトの中の部品は記録しません。
- 定義が 1 つに決まらない値は、`unresolved` の関係として残します。理由は、部品が `tanstack_route_component_definition_unresolved`、関数が `tanstack_route_hook_definition_unresolved` です。`memo(Hero)` のような呼び出しの結果と、`errorComponent: Old, ...overrides` のように、後ろのスプレッドや値の分からない名前で置き換わりうる値も含みます。`node_modules` がなく型を決められない `export const getPosts = createServerFn()...` のような定数も同じです。`errorComponent: false` のように使わないことを示す値と、`component: Outlet` のようにパッケージから直接 import した値は記録しません。
- 別のパッケージなど、別の解析単位にあるファイルの部品は、理由 `tanstack_route_component_in_another_unit` の `unresolved` にします。`unresolved` があるため、その解析単位のフレームワークの解析は `incomplete` になります。`loads` と `before_load` は、別の解析単位の関数にも結びます。ただし、宣言ファイル (`.d.ts`) の隣の JavaScript と、拡張子を省いて import した `.mjs` などは、同じ解析単位にあるときだけ結び、それ以外は `unresolved` にします。
