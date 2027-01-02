# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## Rust の意味解析の基準を 1.101.0 に上げる

- 意味解析に使う Rust を 1.93.1 から 1.101.0 に、rust-analyzer を 0.0.330 から 0.0.373 に上げます。同梱する標準ライブラリのソースも 1.101.0 です。
- 意味解析には、`rustup toolchain install 1.101.0 --profile minimal --component rust-src` で入れた Rust 1.101.0 が必要です。1.93.1 だけを入れている環境は構文解析だけになり、診断 `RUST_HIR_TOOLCHAIN_UNSUPPORTED` がこのコマンドを示します。
- 1.93.1 を宣言したリポジトリは、宣言と違う版で解析した扱いになるため、`semantic-complete` が付かなくなります。1.101.0 を宣言したリポジトリには、ほかの条件も満たせば付くようになります。
- これまで rust-analyzer の内部エラーで Rust の結果がすべて失われていたリポジトリのうち、一部は解析できるようになります。depgraph 自身のリポジトリで確かめました。
- 整数などの `min`、`max`、`clamp` の呼び出しは、標準ライブラリの `Ord::min` などへの辺ではなく、未解決になります。Rust 1.101.0 では、この 3 つを型ごとにマクロで実装しているためです。`cmp` は以前から同じ扱いです。
- 標準ライブラリを同梱しないビルドでは、`id(value()?)` のように `?` の結果をジェネリック関数へ直接渡す呼び出しが未解決になります。edition 2021 のクレートでは、これまで型引数を誤って `()` とした辺を記録していました。
- `dyn Trait` を通した呼び出しは、ジェネリックのインスタンスとして扱わなくなります。ライフタイム引数を持つメソッドをこの形で呼んでも、診断 `RUST_HIR_LIFETIME_GENERIC_INSTANCE_SKIPPED` は出ません。
- ソースからビルドするには、Rust 1.98 以降が必要です。

## 大きなリポジトリの scan と問い合わせを速くする

- `scan` は、ワーカーの出力の読み取り、検査、保存、スナップショット ID の計算を、行の並びと CPU の数に合わせて行います。CLI の `deps`、`dependents`、`why`、`impact`、`affected-tests`、`cycles`、`unresolved`、`hotspots`、`deleted-impact` は、スナップショット全体ではなく、答えに要る行だけを読みます。`diff` は、2つのスナップショットの行を順に比べ、違う行だけを読み込みます。行の数が上限を超えるときは、ノードと辺を読む前に失敗します。`policy` は、ルールが使わない側のスナップショットを読みません。`export` は、絞り込みがなく `--max-nodes` か `--max-edges` を超えるとき、全体を読む前に失敗します。build や runtime の観測を重ねたスナップショット、作業量の上限に達しうる大きさのスナップショット、`--session` か `--environment` で絞る問い合わせなどでは、これまでどおり全体を読みます。読んだスナップショットを使い回す `depgraph-mcp` も同じです。
- 時間のかかる解析の単位があっても、その後ろの単位の解析を先に進めます。結果を保存する順番と、同時に動くワーカーの数の上限（`max_concurrent_units`）は変わりません。
- TypeScript と JavaScript の解析は、文脈として読むだけのファイルの字句の解析を、同じ scan のほかの単位が済ませていれば、その結果を使います。コンパイラに渡すファイルと設定がすべて同じ単位の間では、型の検査の結果も同じように使います。型の検査は、グラフの抽出と同時に進めます。
- `scan` の最後に行うグラフの検査とスナップショット ID の計算は、記録が多く、CPU を2つ以上使えるとき、同時に進めます。Windows では、これまでどおり順番に進めます。
- 2回目以降の `scan` は、入力が変わらない解析の結果をこれまでより多く使い回します。Rust の解析は、Go、Python、JavaScript、TypeScript、Astro、Vue、Svelte、Markdown、HTML のファイルを書き換えただけではやり直しません。ファイルを足したり消したりしたときと、シンボリックリンクがあるリポジトリでは、やり直します。
- TypeScript と JavaScript の意味解析の結果は、完全でなくても、その理由がソースだけで決まるときは使い回します。README のように構文を読まない種類のファイルがある場合、構文エラーがある場合、フレームワークの一部を静的に追えない場合が加わります。使い回した結果も、診断と網羅率は初回と同じです。
- 使い回す結果の読み込みと、解析ワーカーの起動や出力の検査は、`scan` が前の結果を保存している間も進みます。保存先の書き込みログ（`-wal`）をデータベースへ書き写す処理は、別のスレッドが受け持ちます。その間、書き込みログはこれまでより長くなることがあります。Windows では、これまでどおり保存の途中で書き写します。
- `unresolved` と `hotspots` は、表示するページの項目だけを組み立て、ほかの項目は件数と要約のために数えるだけです。`--all` を付けたときと `depgraph-mcp` では、これまでどおりすべての項目を組み立てます。上のようにスナップショット全体を読むときの `unresolved` も同じです。
- すべての解析が前回と同じ結果を返した `scan` は、グラフを保存し直さず、いまのスナップショットをそのまま使います。Go、JavaScript、TypeScript のリポジトリでも、何も変えずにもう一度 `scan` したときに、同じ内容の新しいスナップショットを作らなくなります。前の `scan` から変わっていないチェックポイントは、ダイジェストだけを確かめ、中身を読み直しません。解析の単位ごとの記録は、これまでどおり `scan` ごとに残ります。ポリシーのルールがあるとき、`--no-cache` を付けたとき、`depgraph-mcp` から実行したときは、これまでどおり保存します。
- ファイルを変えたあとの `scan` は、前回と同じ設定とワーカーなら、いまのスナップショットの行を写し、変わったノード、サイト、エッジだけを書き直します。前回と同じ結果を、チェックポイントから読み直して保存し直すことがなくなります。保存する内容、スナップショットの ID、出力は、すべての結果を保存したときと同じです。変わった記録が多いとき、解析に失敗した単位があるとき、変わった単位の前回の結果が残っていないとき、Windows のように Store の接続を2つ開けないとき、`--no-cache` を付けたとき、`depgraph-mcp` から実行したときは、これまでどおりすべてを保存します。中断した `scan` と、`total_budget_seconds` を使い切った `scan` は、まだ保存していない結果を捨てます。終わった単位のチェックポイントは残り、次の `scan` が使います。
- 外部のモジュールを使う Go のリポジトリでも、入力が変わらない型と呼び出しの解析の結果を使い回します。`scan` のたびに、`go.sum` に載っているモジュールの中身をモジュールキャッシュでハッシュし、必要なモジュールがどれも `go.sum` と一致するときに使います。必要なモジュールがない、書き換わっている、ダウンロードの途中であるとき、リポジトリに `go.work` があるとき、1回の `scan` で読むモジュールが合わせて 40 万ファイルか 4 GiB を超えるときは、これまでどおり解析し直します。解決できない参照が残る結果も、読み込んだソースだけでそうなるときは使い回します。診断と網羅率は初回と同じです。
- 大きな表は、CPU を2つ以上使えるとき、読み取り専用の接続を増やし、分けて同時に読みます。読み始めてからほかの接続が Store に書き込んだときは、残りを1つの接続で読みます。`deps`、`dependents`、`impact`、`unresolved`、`hotspots`、`health` などの問い合わせが対象です。Windows では、これまでどおり1つの接続で読みます。
- `health`、`health list`、`health show`、`cleanup` は、対象の範囲ごとに Store の表を読み直さず、いくつかの範囲の行を1回の通し読みで集めます。上限を超えて分割した範囲も覚えておき、次からは解析し直しません。`depgraph-mcp` の `health_summary_get`、`health_findings_list`、`health_finding_get` も同じです。build や runtime の観測を重ねたスナップショットは、これまでどおり全体を読みます。
- Rust ワーカーは、ソースの解析、グラフの検査、結果の書き出しを、CPU の数に合わせて並行に行います。同時に持つ構文木は 4 つまでです。
- 結果、並び順、診断、作業量の上限、Store の形式と、同じ `scan` から作るスナップショット ID は変わりません。既存の Store と、解析の単位ごとのチェックポイントをそのまま使えます。ただし Rust のチェックポイントは、最初の `scan` で作り直します。`health` の範囲別チェックポイントは、health analyzer の版が上がるため作り直します。
- 全体を読まない問い合わせは、答えに要らない行の JSON が壊れていても失敗しなくなります。

## `vendor` のある Go のモジュールで、古い解析の結果を使い回さない

- `vendor` に依存がそろった Go のモジュールで、モジュールキャッシュの中身が変わったり消えたりしても、`scan` が前の型と呼び出しの解析の結果を使い回していた誤りを直しました（#955）。解析は `-mod=readonly` で動き、`vendor` ではなくモジュールキャッシュを読みます。このため `vendor` は使い回しの根拠にせず、`vendor` のないモジュールと同じく、モジュールキャッシュの中身が `go.sum` と一致するときだけ使い回します。
- `--no-cache` を付けた `scan` の結果は変わりません。

## pnpm の別名の依存を、実際のパッケージに結び付ける

- `pnpm-lock.yaml` の importer が `version: semver@6.3.2` のように「名前@版」で記録した依存を、その名前と版のパッケージ `package://pnpm:semver@6.3.2` に `exact` で結び付けます（#718）。`"semver6": "npm:semver@^6.3.0"` や `"@std/path": "jsr:^1.0.8"` のほか、別名を `catalog:` や `overrides` で指定したときも同じです。これまでは `pnpm:semver6@npm:semver@^6.3.0` や `pnpm:vite@catalog:` という、実在しないパッケージを出していました。
- ノードの名前も実際のパッケージの名前です。`package.json` の依存や import に書いた別名は、サイトの `specifier` に残ります。`depgraph dependents package:semver@6.3.2` は、別名で import したファイルも返します。`node_modules` にあるパッケージの版が lockfile の記録と違うとき（URL や名前付きのレジストリで記録した依存を含む）の import は、これまでどおり別名と `node_modules` の版で出します。
- 別名の依存のパッケージのノードが変わるので、そのノードを指す辺の ID も変わります。別名をポリシーのパターンや `package:semver6` のような selector に書いているときは、実際のパッケージの名前に直してください。同じパッケージの版が複数あるときは、`package:semver@6.3.2` のように版も書きます。
- 同じパッケージを `semver` と `semver6` のように複数の名前で宣言しているとき、`unused-dependency` と `test-only-dependency` は、import に書いた名前の依存だけを使用中とします。外部のパッケージでは、`package.json` の `imports` を通した `#name` の import は、どの名前か決められないので、そのすべてを使用中とします。
- lockfile に importer の記録がない別名の扱いは変わりません。`npm:kleur@^4` や `jsr:^1.0.8` は、importer の名前と版の両方と照合します。`kleur@3.0.3` のように範囲の外の版や、`other@4.1.5` のように別のパッケージを指す記録は、`exact` の根拠にしません。
- importer の記録が範囲と食い違うかどうかを調べるとき、`<=2` を `<3.0.0`、`>2` を `>=3.0.0` と読みます。これまでは `<=2` に対する `2.5.0` を古い記録とみなし、使わないことがありました。

## グラフに記録しない依存を `health` と `cleanup` が指摘しない

- `package.json` の `devDependencies` だけに書いた依存を、使っていてもいなくても `manifest-mismatch` と報告していた誤りを直しました。Web ワーカーは `devDependencies` をグラフに記録しないので、比べる対象から外します。`Cargo.toml` の `[workspace.dependencies]` だけに書いた依存も同じです。ほかの欄から消えた依存と、ほかの欄に増えてまだスキャンしていない依存は、これまでどおり報告します。スキャンの後に `dependencies` から `devDependencies` へ移した依存も、次のスキャンまで報告するようになります。
- health analyzer を `1.0.5` に上げました。以前の範囲別チェックポイントは再利用しません。版を上げても finding ID は変わりませんが、fingerprint が変わるので、`cleanup --baseline` は既存の指摘を `changed` と表示します。以前の版で取った比較元のスナップショットは `audit` で比べられず、`incomparable-contract` になります。比較元を再スキャンし、できたスナップショットを `--base-snapshot` で指定してください。

## 使っている外部の Cargo の依存を `health` と `cleanup` が指摘しない

- 外部の Cargo の依存は、使用の有無に関係なく `unused-dependency` になっていました（#805）。`use`、型、呼び出し、`package = "…"` で名前を変えた依存、`log::info!` や `#[derive(serde::Serialize)]` のようにクレート名から書いたマクロを使用と数えます。使用はリポジトリ全体で数えるので、複数のクレートが同じ名前で宣言した依存は、どれか 1 つが使っていれば報告しません。
- 次の依存は、使っていても今も報告することがあります。`use` を書かずに `hex::encode(…)` のように書いた式だけで使い、Rust の意味解析が呼び出し先を記録しないもの（`build.rs` の中の `cc::Build::new()` など）。ライブラリの名前がパッケージの名前と違うもの（`md-5` を `md5` として使うなど）。このため、テストだけが使う外部の Cargo の依存を `test-only-dependency` とは報告しません。

## Python の依存を、宣言したマニフェストと比べる

- `health` と `cleanup` が Python の依存を `package.json` のものとして扱い、使っていてもいなくても `unused-dependency` と `manifest-mismatch` の 2 件ずつを報告していた誤りを直しました（#829）。宣言した `pyproject.toml`、`setup.cfg`、`requirements*.txt` を場所として示し、その内容と比べます。名前は、大文字と小文字、`.` `-` `_` を区別せずに比べます。
- 配布名と同じ名前の import を使用と数えます。ただし、import するファイルに最も近い、マニフェストのあるディレクトリが、その依存を宣言している場合だけです。使用はリポジトリ全体で数えるので、複数のプロジェクトが宣言した依存は、どれか 1 つが使っていれば報告しません。import 名が違う依存（`pyyaml` を `yaml` として使うなど）と、コマンドとして使う依存は見分けられません。このため、Python の `unused-dependency` と `test-only-dependency` は常に `indeterminate` で、理由を `blockers` に示します。
- `requirements*.txt` の依存は、テストだけで使っていても `test-only-dependency` にしません。
- Python の依存の finding ID は、マニフェストのパスを含むため変わります。
- スキャンのときに依存が 1 つもなかった Python のマニフェストへ足した依存も、`manifest-mismatch` と報告します。1 回に読むこの種のマニフェストは、パスの順に 1,024 個、合計 16 MiB までです。この枠に入らないものは比べません。
- 依存を書いた Python のマニフェストも、1 回の分析で読むマニフェストの上限（1,024 件）に数えます。超えると、ほかの言語と同じく `health` と `cleanup` は上限のエラーになります。

## 使っているワークスペース内の依存を `health` と `cleanup` が指摘しない

- `package.json` に書いたワークスペース内のパッケージへの依存（`workspace:*` など）を、import していても `unused-dependency` と報告していた誤りを直しました。`dist` などの入口をまだビルドしていないパッケージの import も使用と数えます。テストだけが import する依存は、`test-only-dependency` になります。使用はリポジトリ全体で数えます。
- `package.json` の `imports` に書いた `#` で始まる名前や、`tsconfig.json` の `paths` に書いた別の名前だけで import する依存は、今も `unused-dependency` と報告します。`"ui": "workspace:@demo/ui@*"` のように別の名前で宣言した依存も同じです。

## pnpm の lockfile が `link:` で示す依存を、ワークスペースのパッケージに結び付ける

- `pnpm-lock.yaml` の importer が `version: link:../lib` と書く依存を、`package.json` の書き方によらず、その場所のパッケージに結び付けます（#720）。これまでは、`catalog:` と `linkWorkspacePackages: true` の範囲では内部と外部の両方が候補になり、`overrides` で `workspace:` に置き換えた依存は外部になっていました。
- `file:packages/lib(...)` と書かれた依存（injected）も同じです。
- その場所のパッケージの名前が依存のキー名と違うとき（`catalog:` や `overrides` で `workspace:lib@*` のような別名を使うとき）の結果は変わりません。
- その場所にも、同じワークスペースの中にも、依存のキー名と同じ名前のパッケージがないときは、理由 `explicit_local_package_target_not_found` の未解決にします。`lib` というパッケージがあれば、`link:../lib/dist` のようにその中のディレクトリを指すときの結果は変わりません。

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

## フレームワークを使う大きなパッケージを、複数の解析単位に分けて解析できる

- Next.js、Astro、TanStack のパッケージを `max_unit_source_files` などの上限で複数の解析単位に分けると、`scan` が終了コード 3 で終わっていました。検出したフレームワークが単位ごとに違うと、後から取り込む単位の結果を `logical profile configuration changed between chunks` として捨てていたためです。今後は、単位ごとに検出したフレームワークの和をとります。
- `vite.config.*` などを持つ TanStack Router のパッケージも、設定ファイルを読む単位と読まない単位でプロジェクトのファイル数が違うために、同じく失敗していました。どの単位も同じ設定ファイルを読むようにしました。
- フレームワークの解析は、同じ解析単位にあるコンポーネントやルートの宣言にだけ関係を結びます。そのため、分けたパッケージでは次の違いが出ることがあります。
  - TanStack Router のコードで宣言したルートは、`addChildren` で登録するファイルが別の単位にあると出ません。TanStack Router の `Link` は、行き先が別の単位にあると未解決になります。同じ単位にルートの宣言も `routeTree.gen.ts` も無いと、`Link` も TanStack Start のサーバー関数も出ません。
  - Next.js や Astro のページが別の単位のコンポーネントを使うと、その単位のコンポーネントや `renders` などの詳しい結果を捨て、警告 `web.next_semantic_delta_discarded` や `web.astro_semantic_delta_discarded` を出します。基本のルートは残ります。
- ルートを持つパッケージを分けたときは、`semantic-complete` を付けず、理由に `framework_semantic_incomplete` を記録します。どの単位にもルートがあって、これまで結合できていたパッケージも同じです。正確な結果が必要なときは、上限を上げて 1 つの単位で解析してください。

## `mod` 宣言のファイルを、rustc と同じ規則で探す

- `tests/api.rs` や `src/bin/tool.rs` のようなクレートのルートにある `mod common;` を、同じディレクトリの `common.rs` か `common/mod.rs` に結び付けます（#794）。ルートかどうかは、ファイル名ではなく Cargo のターゲットで決めます。これまでは未解決になり、`tests/common/mod.rs` などへの依存が失われていました。
- `#[path]` で読み込んだファイルの中の `mod` と、`mod inner { #[path = "p.rs"] mod p; }` のようなインラインモジュールの中の `#[path]` も、rustc が読むファイルに結び付けます。`mod r#type;` は `type.rs` を探します。
- 1 つのファイルがクレートのルートと通常のモジュールの両方に使われ、両方の場所にファイルがあるときは、両方を候補に出します。
- `#[path]` で読み込んだファイルの下にあるモジュールと、`r#` を付けて宣言したモジュールでは、正しいモジュールのパスを使うようになるため、ノードの ID が変わることがあります。

## `cdylib` と `staticlib` だけのクレートも意味解析する

- `crate-type` が `cdylib` や `staticlib` だけのクレートも、型と呼び出しの依存関係を出します（#798）。これまでは 1 つあるだけで、ワークスペース全体が構文解析だけになっていました。
- 種類を判別できないターゲットがあるときは、そのターゲットだけを意味解析から外し、診断 `RUST_HIR_TARGET_KIND_UNSUPPORTED` を出します。この結果に `semantic-complete` は付けません。

## `docsrs` や独自の `cfg` があっても、ワークスペース全体の意味解析を止めない

- `docsrs`、`clippy`、`rustfmt`、`rust_analyzer` を `cfg` に使うパッケージが 1 つあるだけで、ワークスペース全体が構文解析だけになっていました（#797）。今後はこれらを偽として評価し、意味解析を続けます。`target_has_atomic_primitive_alignment` は対象の環境の値で評価します。
- `loom` のような独自の `cfg` は、ビルドスクリプトのないパッケージでは偽として評価し、名前を診断 `RUST_HIR_CUSTOM_CFG_UNSET` に出します。`RUSTFLAGS` と `.cargo/config.toml` は読まないため、結果に `semantic-complete` は付けません。`[target.'cfg(loom)'.dependencies]` のような依存の条件も同じです。
- ビルドスクリプトのあるパッケージの独自の `cfg` は、実行しないと値が決まりません。その値が要るパッケージだけを構文解析にとどめ、診断 `RUST_HIR_PACKAGE_CFG_UNDETERMINED` を出します。ほかのパッケージの意味解析は続け、外したパッケージへの参照は未解決のまま残します。ただし、`use b::Result` や `use b::*` で取り込んだ名前が、標準の名前やほかの依存パッケージの名前と同じときは、その定義に結び付くことがあります。読み込めない外部クレートから取り込んだ名前と同じ、以前からの制限です。`#[cfg(windows)]` のように無効なコードの中の `cfg` は数えません。
- 意味解析の対象が増えるため、rust-analyzer が異常終了するコードに当たることがあります。そのときは意味解析を外して 1 回だけやり直し、構文解析の結果と警告 `rust-hir-syntax-only-fallback` を出します。これまでは Rust の結果がすべて失われ、終了コードは 3 でした。`--strict` では違反として扱います。

## 独立した Cargo ワークスペースをすべて解析する

- 1 つのリポジトリに独立したパッケージやワークスペースが複数あると、最初の 1 つだけを解析し、残りを黙って除いていました（#795）。今後はすべて解析します。ルートのワークスペースが `exclude` に書いたパッケージも、独立したワークスペースとして解析します。
- `cargo metadata` を使えないワークスペースがあっても、マニフェストの解析に切り替わるのはそのワークスペースだけです。ほかのワークスペースの意味解析は続けます。
- ワークスペースの下にあるのに `members` にも `exclude` にも書かれていないパッケージは、Cargo がビルドを拒否するため解析しません。これまでは何も表示しませんでした。今後は警告 `CARGO_PACKAGE_NOT_IN_WORKSPACE` を出し、そのファイルを `files_skipped` に数えます。このとき `syntax-complete` は変わりませんが、`semantic-complete` は付きません。`scan --strict` では違反になり、終了コードは 1 です。テスト用のパッケージなどを除くときは、`members` か `exclude` に書くか、`.depgraph.toml` でそのディレクトリをスキャンの対象から外してください。
- 解析するパッケージが増えるため、該当するリポジトリではノードと依存関係の数が増えます。`cargo metadata` を使えるリポジトリでは、これまで解析していたノードの ID は変わりません。`cargo metadata` を使えず、ルートに `[workspace]` の `members` がないリポジトリでは、最初のワークスペースだけでリポジトリを識別するようになるため、Rust のノードの ID が変わることがあります。`cargo metadata` を使えず、`exclude` に書いたディレクトリより下のパッケージを `path` で使うリポジトリでも、`exclude` を Cargo と同じくディレクトリ単位で読むため、変わることがあります。ルートに `Cargo.toml` がなく、`cargo vendor` の写しを最初のワークスペースとして読んでいたリポジトリでも変わります。写しは解析しなくなり、残りの最初のワークスペースでリポジトリを識別します。新しく解析する、最初のワークスペース以外のパッケージでは、モジュールの locator にディレクトリが付きます（例 `rust-module:app#tool:lib:app::`）。
- 次の 2 つの場合は、前から解析していたパッケージで有効になる feature が増えます。`#[cfg(not(feature = "..."))]` のコードにあった定義や呼び出しは、出なくなることがあります。1 つは、最初のワークスペースが `path` で使うパッケージが自分の `[workspace]` を持つ場合で、そのパッケージ自身の既定の feature も有効にします。もう 1 つは、ルートに `Cargo.toml` がなく、最初のパッケージをほかのパッケージが `path` で使う場合で、使う側が指定した feature も有効にします。
- マニフェストだけで読むパッケージのターゲットを、Cargo と同じ規則で探します。`src/bin/<name>/main.rs` や `tests/<name>/main.rs` のようなディレクトリのターゲットと、edition 2015 で一部の種類だけを書いたパッケージのほかのターゲットも見つけます。`path` を省いた `[[bin]]` は `src/main.rs` なども探します。これまで存在しないファイルを指していたターゲットの ID は変わります。`[[bin]]` が `src/main.rs` に別の名前を付けているときに出していた、実在しないパッケージ名のターゲットは出なくなります。
- `affected-tests` の `run_hints` のうち Cargo の候補に、パッケージの `Cargo.toml` のパス `manifest_path` を足しました。同じ名前のパッケージが複数あっても、`cargo test --manifest-path` で区別して実行できます。
- すべてのワークスペースの意味解析を 1 つにまとめるため、使うメモリも増えます。メモリの上限を超えると全体が構文解析だけになります。その場合は、解析しなくてよいワークスペースを `.depgraph.toml` の `[scan]` の `exclude` で外してください。
- 入れ子のワークスペースに `rust-toolchain` があるときは、そのワークスペースに適用します。独自のツールチェーンを指定したワークスペースは、構文解析だけになります。

## 子パッケージのビルドの結果を、そのパッケージに結び付ける

- モノレポのルートをスキャンし、配下の Cargo パッケージを `resolve --build` でビルドすると、結果がルートの同じ名前のファイルに結び付くことがありました（v0.8.0）。たとえば `apps/app/build.rs` の実行が、ルートの `build.rs` からの依存になっていました。今後は、ビルドしたパッケージの `apps/app/build.rs` と `OUT_DIR` を読むファイルに結び付けます。`--rust-compiler-precise` の型と呼び出しの根拠も、同じようにそのパッケージのファイルを指します。
- ルートに Cargo パッケージがないと、同じ手順が `has no safe package` のエラーで終わっていました。これも成功するようになります。
- 中身が同じパッケージが 2 つあると、2 つ目のビルドが 1 つ目のキャッシュを使い、1 つ目に結び付いたままでした。ビルドのキャッシュを、スキャンしたルートから見た場所ごとに分けます。
- スキャンしたグラフにないパッケージの `build.rs` と手続きマクロは、上の階層のパッケージに結び付けず、結果から除きます。除いたパッケージは、スナップショットの診断 `RUST_BUILD_PACKAGE_NOT_SCANNED` に記録します。`[scan]` の `exclude` に書いた依存などが該当します。ビルドで動いた `build.rs` と手続きマクロのパッケージも、対象の `Cargo.toml` のパッケージもグラフにないときは、`has no safe package` のエラーにします。
- パッケージ A、B、A の順にビルドすると、2 回目の A が `would overwrite the base graph` のエラーになることがありました。A のソースが変わっていなければ、今後は成功します。ソースを変えたときは、`scan` をやり直してください。
- v0.8.0 で作った Store には、誤った結び付きが残ります。新しい Store で `scan` からやり直してください。

## 結果の書き出し中に中断した MCP の処理を終わらせる

- `depgraph-mcp` の `snapshot_diff_get`、`policy_evaluate`、`graph_export` が、結果を書き出している途中で中断されるか期限を過ぎると、応答を返した後も裏の処理が CPU を使い続け、同時に実行できる読み取りの枠を 1 つ占めたままになることがありました。どちらの場合も、裏の処理を終わらせて枠を空けます。
- `export_file` の operation も、グラフを書き出している途中で中断されるか期限を過ぎると、処理が終わらないことがありました。どちらの場合も終わらせます。

## go.work の仲間のモジュールを require なしで解決する

- リポジトリ直下の go.work の `use` にあるモジュール同士は、go.mod に `require` がなくても import できます。これまでは `require` がない import と呼び出しをリポジトリの外への依存（`external`）と記録し、`semantic-complete` も付けていました（[#815](https://github.com/TamaT-LLC/depgraph-cli/issues/815)）。今後は仲間のモジュールに `resolved` で結び付けます。
- 直接 import していない仲間のメソッドを、別の仲間が返す値から呼ぶ場合も結び付けます。
- go.work の `use` にないモジュールの扱いは変わりません。
- 別のモジュールの `var _ = register(func() {...})` のような初期化式とその中の関数を、依存する側の解析単位が別の ID で記録し、同じノードが 2 つできていました。`require` があるときも起きていた重複で、今後は 1 つになります。

## 名前にハイフンが入ったフォルダの Yarn のリポジトリを解析する

- フォルダの名前に `-` が入るリポジトリで、`yarn.lock` に `portal:`、`link:`、`file:` の項目があると、Web の解析が正規表現のエラーで失敗していました。ほかの名前と同じように解析します。

## Yarn、Bun、npm の古い lockfile にあるパッケージを、解析計画でも外部のパッケージとして扱う

- `yarn.lock`、`bun.lock`、`lockfileVersion` 1 の `package-lock.json` と `npm-shrinkwrap.json` にあるパッケージの import は、その `package.json` が宣言していなくても、`analysis-unit-unknown-dependency` の警告を出しません（#735）。pnpm と、`packages` を持つ npm の lockfile では、これまでも出ませんでした。
- lockfile にない名前と、`workspace:`、`file:`、`link:`、`portal:` のように場所を指す項目の名前は、これまでどおり「不明」にします。
- `yarn.lock` と `bun.lock` は、同じ場所にも、それを含む上の場所にも、npm か pnpm の lockfile がないときだけ使います。あるときの判定は変わりません。読めないか 16 MiB を超えるものは、使わずに計画を続けます。

## JSDoc のタグにハイフン入りの名前があっても意味解析を残す

- `@see aria-pressed`、`@type some-shape`、`@augments some-base` のように、JSDoc のタグの名前に `-` が入っていても、TypeScript の意味解析の結果を残します（#951）。これまでは 1 か所あるだけで、同じ解析単位の呼び出しや型の辺がすべて消え、`web.typescript_semantic_delta_discarded` の診断が出ていました。

## 長い式に標準のメソッドをつなげても意味解析を残す

- 2,048 字近い、またはそれを超える配列や文字列に `.join()` などの標準のメソッドを直接つなげても、TypeScript の意味解析の結果を残します（#952）。これまでは 1 か所あるだけで、同じ解析単位の呼び出しや型の辺がすべて消え、`web.typescript_semantic_delta_discarded` の診断が出ていました。
- 呼び出しの名前は、これまでどおり 2,048 字で切ります。標準ライブラリの行き先の名前は、2,048 字を超えるときに末尾を全文のハッシュ値に置き換えるので、出だしが同じ長い式でも行き先は混ざりません。切る位置が絵文字の途中に当たるときは、残った半分を `U+FFFD` に置き換えます。

## `//go:generate` や go.mod の未対応の指定が複数行あっても Go の解析を失わない

- 1 つのファイルに `//go:generate` が 2 行以上あるか、go.mod や go.work に同じ種類の未対応の指定（`tool`、`exclude`、`ignore`、`godebug`、`retract` など）が 2 行以上あると、Go の解析が `worker-failure:go:malformed-protocol` で丸ごと失敗していました（[#810](https://github.com/TamaT-LLC/depgraph-cli/issues/810)）。行ごとに別の診断として記録し、グラフを残します。
- go.mod の未対応の指定は、これまでどおり診断に出し、`depgraph scan` の結果に `syntax-complete` と `semantic-complete` を付けません。
- `go_generate_not_executed`、`go_parse_error`、go.mod と go.work の行を示す診断は、ID が変わります。この ID は根拠の行と列で決まるので、行が動くと変わります。`go_call_unresolved` などの呼び出しと参照の診断、ノード、サイト、辺の ID は変わりません。

## Next.js の `pages/api` のハンドラーを既定エクスポートで見つける

- `pages/api` のルートは、既定エクスポートの関数をハンドラーとして結びます（#756）。これまでは App Router の `route.ts` と同じく `GET` や `POST` の名前を探していたため、既定エクスポートだけを書いたファイルには `web.next_component_export_unresolved` の診断が出て、そのファイルを `unused-file` に数えていました。HTTP メソッドの条件は付けません。`pages/api` で `GET` などの名前付きエクスポートだけを書いたファイルと、名前のないアロー関数や `withAuth(handler)` のような呼び出しの結果を既定エクスポートにしたファイルには、この診断が出ます。
- `pages/api` の既定エクスポートは、`export { handler as default }` や `export default handler satisfies NextApiHandler` の形でも見つけます。`as` や `satisfies` を付けた形で見つけるのは、同じファイルで宣言したハンドラーだけです。`route.ts` の `export { handler as GET }` と、ページの `export { Home as default }` も同じです。ほかのファイルから再エクスポートしたものは、根拠の位置として再エクスポートしたファイルの先頭を示します。大きいプロジェクトを分けて解析したとき、再エクスポート元が別の組にあると、この診断を出してルートだけを残します。

## Next.js が名前で読み込むファイルを使用中と数える

- これまで `cleanup` と `health` は、`proxy`、`middleware`、`instrumentation`、`instrumentation-client`、`mdx-components`、`pages/_app`、`pages/_document`、`pages/_error` を、どこからも import されないという理由で `unused-file` に数えることがありました（#757）。`export { default } from "../../lib/view"` のような再エクスポートだけのページやルート、名前のない関数を既定エクスポートにしたページも同じです。今後は、ルートから入り口のファイルへの `loads` の辺を出し、使用中と数えます。
- `pages/_app`、`pages/_document`、`pages/_error`、`mdx-components` をルートのグラフに加えました。Pages Router の各ページは `parent_route` で `_app` に、`_app` は `_document` につながります。`_app` が描画する共通の部品を変えたとき、その影響を受けるページをたどれます。
- `/_next/special/` で始まる、URL を持たないルートから `/` への `parent_route` の辺を出さなくなりました。
- `pages/api` を除く Next.js のルートの既定エクスポートがクラスのとき、メソッドではなくクラスをコンポーネントとして結びます。
- `app/` の下にある `proxy` と `instrumentation` をルートに数えなくなりました。Next.js はこの 2 つを、`app` か `pages` と同じディレクトリからしか読み込みません。`middleware` も同じです。`src/app` を使うプロジェクトのルートに残った `proxy.ts` は、使用中と数えません。`instrumentation-client` と `mdx-components` は、`pageExtensions` の設定によらず見つけます。`src/` とプロジェクトのルートの両方にあるときは、バンドラーによって読み込む側が違うので、両方を使用中と数えます。`instrumentation-client` への `loads` の辺は、環境を `browser` にします。
- `app` や `pages` という名前のディレクトリに Next.js のプロジェクトがあるときも、ルートグループと並列ルートを正しく区別し、Pages Router のページを App Router に数えません。

## コメントの付いた `pnpm-lock.yaml` で、pnpm 自身の依存を混ぜない

- `pnpm-lock.yaml` の先頭にある環境用文書で、`importers:` や importer の行の後ろにコメント（`.: # root` など）があると、pnpm 本体や config dependency をアプリの依存として扱っていました。コメントがない場合と同じく、環境用文書を除きます。
- 先頭の文書がアプリの文書のとき、`dependencies :` のように節の名前とコロンの間に空白があっても、環境用文書とみなして捨てることがなくなります。

## pnpm の lockfile v9 で、`snapshots` をインストールされた実体とする

- `pnpm-lock.yaml` の `snapshots` に同じ版の実体があるパッケージは、`snapshots` のキーだけをインストールされた実体とします（#721）。これまでは、配布物の情報だけを持つ `packages` のキーも実体と数えていました。そのため、peer を持つパッケージに `react-dom@18.3.1` のような実在しない候補が加わり、宣言していない依存の import などが複数候補になっていました。
- `snapshots` のない v6 までの lockfile の扱いは変わりません。

## Python のマニフェストと入口のファイルを未使用と断定しない

- `cleanup` と `health` は、次のファイルを確度 `probable` の `unused-file` にせず、`entry-point` の理由を付けて `indeterminate` にします（#832）。`cleanup --baseline` の既定の判定の対象から外れます。finding ID は変わりません。
  - `pyproject.toml`、`setup.cfg`、`requirements*.txt`
  - `__init__.py`、`__init__.pyi`、`__main__.py`、`setup.py`
  - `pyproject.toml` の `project.scripts`、`project.gui-scripts`、`project.entry-points`、`tool.poetry.scripts`、`tool.poetry.plugins` が指すファイル。反映するには再スキャンが必要です
  - `conftest.py` と、ワーカーがテストと判定した Python と Go のファイル
- `conftest.py` とテスト以外の上のファイルを追加または削除したとき、`audit` が `public-api-change` を報告するようになります。`package.json` や `Cargo.toml` と同じ扱いです。`project.scripts` などの指定を変えて、指すファイルが増減したときも報告します。
- health analyzer は `1.0.5` です。以前の範囲別チェックポイントは再利用しません。finding の fingerprint が変わるので、`cleanup --baseline` は既存の指摘を `changed` と表示します。以前の版で取った比較元のスナップショットは `audit` で比べられず、`incomparable-contract` になります。比較元を再スキャンし、できたスナップショットを `--base-snapshot` で指定してください。

## Cloudflare Workers の入口のファイルを未使用と断定しない

- `wrangler.jsonc`、`wrangler.json`、`wrangler.toml` の `main` と、環境ごとの `main`、`cloudflare.config.ts` に文字列で書いた `entrypoint` が指すファイルを、確度 `probable` の `unused-file` にせず、`entry-point` の理由を付けて `indeterminate` にします（#840）。反映するには再スキャンが必要です。
- 設定ファイルは実行しません。パスは設定ファイルのあるディレクトリから、拡張子も含めて書いたとおりに探します。変数や関数で組み立てた値は読みません。
- `wrangler.*` は、入口のファイルのパッケージの中か、それより上のディレクトリにあるものを読みます。`cloudflare.config.ts` は、入口のファイルと同じパッケージにあるものだけを読みます。
- 対象は Web のワーカーが解析するファイルです。Python で書いた Worker の入口は、これまでどおりです。
- `wrangler.toml` は、先頭の `main` と `[env.<名前>]` の表に、1 行の文字列で書いた `main` を読みます。`env.<名前>.main = "…"` のように 1 行で書いたものは読みません。
- `wrangler.staging.toml` のような別の名前の設定ファイルと、`alias`、`rules`、`build`、`assets` は読みません。
- 入口のファイルを追加または削除したとき、`audit` が `public-api-change` を報告するようになります。`package.json` や Python の入口のファイルと同じ扱いです。

## `portal:` で参照したパッケージの変更を、差分スキャンに反映する

- Yarn の `portal:` で参照したリポジトリ内のパッケージを変えると、参照元のパッケージも解析し直します（#732）。これまでは `portal:` を外部の依存とみなしていたので、差分スキャンが古い依存先を返し、`--no-cache` のスキャンと結果が違うことがありました。`file:` と `link:` はこれまでも解析し直していました。
- `portal:` の扱いは `link:` と同じになります。ワークスペースの外にあるパッケージの import と、リポジトリの外を指す `portal:` は「不明」になり、`scan` は `analysis-unit-unknown-dependency` の警告を出します。

## `file:` を付けないローカルの依存を、リポジトリ内のパッケージに結び付ける

- `package.json` の `"ext": "../../ext"` のように `.` か `..` から始まるディレクトリの指定を、`file:../../ext` と同じに扱います（#733）。これまでは `package://npm:ext@../../ext` という外部のパッケージとして記録し、影響範囲がそこで切れていました。
- 行き先にパッケージがないときは、`file:` と同じく未解決にします。`~/` か `/` で始まるパス、`user/repo` の形、`./ext.tgz` のようなアーカイブは、これまでどおり外部です。
- ワークスペースのルートを指すローカルの依存を、解析計画がそのメンバーのパッケージに結び付けていた誤りを直しました。`file:` と `link:` も対象です。

## `workspace:` の別名と相対パスを、ワークスペースのパッケージに結び付ける

- `"libalias": "workspace:lib@*"` は `lib` という名前のパッケージに、`"libpath": "workspace:../lib"` は `package.json` から見たそのパスのパッケージに結び付けます（#719）。これまでは依存のキー名と同じ名前のパッケージだけを探していたので、どちらの依存もその import も `explicit_local_package_target_not_found` の未解決になっていました。
- Yarn は `workspace:packages/lib` のようなパスをワークスペースのルートから数え、依存のキー名とも照合します。そのパスにパッケージがないときは、これまでどおりキー名で探します。どちらでも見つからなければ未解決です。

## ワークスペースの glob を、pnpm と npm と同じ範囲に一致させる

- `pnpm-workspace.yaml` の `packages` と `package.json` の `workspaces` の glob を、pnpm と npm の結果にそろえます（#713）。これまでは次の書き方でパッケージが抜けるか、除外したパッケージが残っていました。
  - `packages/**` は `packages` 自身にも、`packages/**/app` は `packages/app` にも一致します。`!**/test/**` は `packages/lib/test` 自身も除外します。
  - `{packages,plugins}/{app,lib}` のような2組以上の波かっこと、入れ子の波かっこを展開します。`packages/[al]*` のような文字の組も読みます。
  - `packages//*`、`packages/lib/../*`、`!./packages/lib` のようなパスは、整えてから照合します。
  - `*` と `**` は、`.` で始まる名前のディレクトリに一致しません。`packages/.old` のように書けば一致します。`!` の付いた除外も pnpm と同じ規則なので、npm と違い、`!packages/*` は `packages/.old` を除外しません。
- パッケージマネージャーやその版で意味が違う書き方（`packages/!(b)` や `packages/(a|b)`、`{1..3}`、`[!a]`、`\`、先頭の `/` と `!!`）、`../` でワークスペースの外に出るパターン、`{` と `[` が合わせて32個を超えるか、4,096文字を超えるか、波かっこの展開でワークスペース全体が大きくなりすぎるパターンは使いません。新しい診断 `web.workspace_pattern_unsupported` で、ファイルとパターンを示します。使わなかったパターンが除外でなければ、ワークスペースの下にあってメンバーにならなかったパッケージの結果も、除外したものを除いて不完全と示します。
- `packages/**` に `packages` 自身を含めるのは pnpm、npm、Bun の動きです。Yarn は含めませんが、depgraph は区別しません。

## `pnpm-workspace.yaml` を、pnpm が読む書き方のまま読む

- `packages` の一覧を、次の書き方でも読みます（#715）。これまでは一覧が空になるか、単位ごとの解析をやめていました。その結果、ワークスペースの中の依存がすべて未解決になっていました。
  - 引用符の付いた `"packages":`、`packages :`、先頭の BOM、JSON のファイル、複数行の `[...]`、`&name` のアンカー、タブの後のコメント。
- 別名（`*name`）、タグ（`!!str`）、複数行にわたる値、`{packages: [...]}` のような JSON でない波かっこ、`null` や `2024` のように文字列でない項目は読みません。文字列でない項目は、pnpm もエラーにします。新しい診断 `web.pnpm_workspace_unsupported` がファイルを示し、そのワークスペースのパッケージの結果を不完全とします。これまでは、このファイルが1つあると、リポジトリ全体で単位ごとの解析をやめることがありました。今後はほかのパッケージの単位ごとの解析を続けます。
- 引用符のない `!packages/old` は YAML のタグなので、読まない書き方に変わります。pnpm もエラーにします。`"!packages/old"` と書いてください。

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
- `@/logo.svg` のように、alias の先のファイルを TypeScript が読み込まないときは、理由 `asset_type_declaration_unavailable` を意味解析の結果に記録します。

## Cloudflare Workers の組み込みモジュールを外部の実行環境として扱う

- `cloudflare:durable-objects`、`cloudflare:email`、`cloudflare:node`、`cloudflare:pipelines`、`cloudflare:sockets`、`cloudflare:test`、`cloudflare:workflows` の import を、`cloudflare:workers` と同じく `package://cloudflare:sockets` などへの `external`、`exact` の辺にします（#838）。これまでは `npm:cloudflare:sockets@unknown` という実在しないパッケージへの辺になり、解析単位に不明な依存があると判定していました。
- 一致は完全一致だけで判定します。`cloudflare:worker` のような綴り違いや、一覧にない `cloudflare:` のモジュールは、下の節のとおり未解決になります。

## `astro:`、`bun:`、`virtual:` のモジュールを npm のパッケージとして数えない

- `astro:content` や `bun:sqlite` などの import を、`package://astro:content` のような `external`、`exact` の辺にします（#839）。対象は astro 7.5.3、`@astrojs/db` 0.21.3、bun-types 1.5.0 の型定義にあるモジュールで、完全一致だけで判定します。これまでは `npm:astro:content@unknown` という実在しないパッケージへの辺でした。
- `virtual:pwa-register` のように、プラグインが作るモジュールは、理由 `virtual_module_unresolved` を付けて未解決にします。一覧にない `astro:`、`bun:`、`cloudflare:` のモジュールも同じです。未解決が増えるので、これまで未解決が 0 件だったリポジトリでも `scan --strict` が失敗することがあります。
- `https://` のように `://` が続く指定子、`npm:`、`jsr:`、`data:`、`file:`、`blob:` で始まる指定子と、`bun` だけの指定子の扱いは変わりません。

## `devEngines.packageManager` からパッケージ管理ツールを決める

- lockfile が2種類以上あっても、`package.json` の `devEngines.packageManager` が示すツールの lockfile から、外部の依存の版を決めます（#714）。これまでは `packageManager` だけを読んでいたため、どの lockfile も使わず、`package://ambiguous:react@^18.0.0` のような仮の識別子になっていました。
- `devEngines.packageManager` が配列で、ツールの名前が複数あるときは、そのうち1つだけが lockfile を持つ場合に使います。示したツールの lockfile がないときは、これまでどおり、ある lockfile を使います。`packageManager` もあるときは、配列に含まれていれば `packageManager` のツールを使います。
- `packageManager` と `devEngines.packageManager` のツールが食い違うときは、どちらか1つだけが lockfile を持つ場合に、そのツールを使います。名前の挙がったツールの2つ以上が lockfile を持つときは、どれも使わず、診断 `web.package_manager_ambiguous` にツールの名前を出します。これまでは `packageManager` のツールを使っていました。

## npm 12 では `npm-shrinkwrap.json` を読まない

- `packageManager` か `devEngines.packageManager` が npm 12 以上を示すとき、`npm-shrinkwrap.json` ではなく `package-lock.json` から依存の版を決めます（#734）。これまでは npm の版を見ずに `npm-shrinkwrap.json` を優先し、npm 12 が入れない版を `exact` として記録していました。npm 11 以前を示すときの動きは変わりません。
- npm の版がわからず、2つのファイルの中身が違うときは、どちらも使わず、診断 `web.package_manager_ambiguous` を2つのファイルに出します。依存の版は、宣言した範囲から仮に決めたものになります。
- npm 12 以上で `npm-shrinkwrap.json` しかないときは、lockfile がないものとして扱い、診断 `web.lockfile_unsupported` で知らせます。

## pnpm の lockfile v13 を、版の番号つきで知らせる

- pnpm 12.19 以降の `lockfile.format: v13` で書いた `pnpm-lock.yaml` は、壊れた lockfile とせず、診断 `web.lockfile_unsupported` に版の番号を出します（#724）。v13 は pnpm が実験的としている形式で、今後も形が変わりえます。外部のパッケージの版は読みますが、どのパッケージがどの版を使うかは読みません。

## Yarn 6 の JSON の `yarn.lock` を読む

- Yarn 6（公開候補）が JSON で書く `yarn.lock` から、外部のパッケージの版を決めます（#731）。識別子は、Yarn 4 の `yarn.lock` から作るものと同じ形です。これまでは診断 `web.lockfile_invalid` を出し、宣言した範囲から仮に決めた版を使っていました。解析計画も、この `yarn.lock` のパッケージを外部のものとして扱います。
- Yarn 6 の `yarn.lock` はワークスペースのパッケージを載せません。範囲で宣言したワークスペース内の依存は、lockfile がないときと同じように決めます。

## pnpm がパッケージごとに書く `pnpm-lock.yaml` を読む

- `sharedWorkspaceLockfile: false` の pnpm のワークスペースで、各パッケージの `pnpm-lock.yaml` から外部のパッケージの版を決めます（#723）。これまではワークスペースのルートの lockfile だけを読み、宣言した範囲から仮に決めた版を使っていました。
- パッケージの場所に `pnpm-lock.yaml` があり、ルートの lockfile の `importers` にその場所がないときは、設定がなくても同じように読みます。両方が同じパッケージを載せているときは、`pnpm-workspace.yaml` の `sharedWorkspaceLockfile` で決め、設定がなければルートの lockfile を使います。`.npmrc` の `shared-workspace-lockfile` は読みません。
- `workspace:*` などのワークスペース内の依存は、これまでどおり同じワークスペースのパッケージに結び付けます。

## pnpm がブランチごとに書く lockfile を読む

- リポジトリのルートの `pnpm-workspace.yaml` に `gitBranchLockfile: true` があるとき、`.git/HEAD` のブランチから `pnpm-lock.<ブランチ名>.yaml` を選んで読みます（#722）。そのブランチの lockfile がなければ `pnpm-lock.yaml` を読みます。これまではブランチの lockfile を知らず、ほかに手がかりがないリポジトリを npm と判定していました。
- `.git/HEAD` がブランチを指さないとき（特定のコミットの checkout）と、`.git/HEAD` を読めないとき（`git worktree` で足した作業ディレクトリや、リポジトリのルートより下を scan したとき）は、どの lockfile も選ばず、ブランチの lockfile に診断 `web.lockfile_unsupported` を出します。pnpm 11.28.1 以降は HEAD のコミットを含むブランチを探しますが、scan は git の履歴を読みません。
- 設定がなく `pnpm-lock.yaml` もないときも、ブランチの lockfile に同じ診断を出します。設定がなく `pnpm-lock.yaml` があれば、それを読み、診断は出しません。
- この設定があるリポジトリでは、ブランチを変えると TypeScript と JavaScript の解析をやり直します。ただし daemon は `.git` の中を監視しないため、ほかのファイルを変えないブランチの切り替えには気づきません。次の scan か、ほかのファイルの変更で反映します。
- lockfile も宣言もないとき、`pnpm-workspace.yaml` があれば pnpm と判定します。これまでは npm と判定していたため、ワークスペースのパッケージの識別子が `package://npm:workspace:…` から `package://pnpm:workspace:…` に変わります。

## pnpm-workspace.yaml の include が指すファイルから packages を読む

- pnpm 12.15 以降の `include` が `packages` か `'*'` を委ねた `.yaml` と `.yml` を読み、その `packages` をワークスペースのパターンにします（#716）。パターンは、pnpm と同じく、書いてあるファイルの場所から数えます。これまでは `include` を読まず、ワークスペースのパッケージ同士の依存が未解決になっていました。
- 委ねた先がリポジトリのファイルでないとき、そのファイルがないとき、`include` を読めない形のとき、2つ以上のファイルが `packages` を書いているときは、診断 `web.pnpm_workspace_unsupported` を `pnpm-workspace.yaml` に出し、どのパッケージもワークスペースに入れません。`packages` も `'*'` も委ねない include には、診断を出しません。
- 含めたファイルの内容はキャッシュのキーに入ります。

## package.yaml と package.json5 のパッケージを読んでいないことを知らせる

- pnpm のワークスペースのパッケージに `package.json` がなく、`package.yaml` か `package.json5` があるとき、新しい診断 `web.package_manifest_unsupported` を `pnpm-workspace.yaml` に出し、そのファイルを最大10件まで並べます（#725）。そのワークスペースのパッケージの結果は不完全とします。
- この2つの形の中身は、まだ読みません。そのパッケージは結果に入らず、中のファイルは外側のパッケージのものとして数えます。これまでは、このことを知らせていませんでした。

## npm、Yarn、Bun の lockfile が指す workspace のパッケージを 1 件に決める

- workspace のパッケージを `^1.0.0` のような普通の範囲で参照しているとき、lockfile がその依存を workspace のディレクトリに結び付けていれば、そのパッケージだけを `resolved`、`exact` にします（#727）。これまでは、実在しない外部パッケージを候補に加えていました。`package.json` の依存の辺と import の辺の両方が変わります。
- 根拠は、npm の `package-lock.json` と `npm-shrinkwrap.json` の `link: true`、Yarn 2 以降の `yarn.lock` で宣言と同じ範囲を持つ項目の `workspace:`、Bun の `bun.lock` の `workspace:` です。npm と Bun では、import 元のパッケージに最も近いインストール先を見ます。
- lockfile がないとき、最も近いインストール先が外部のパッケージのとき、`package.json` の範囲やパッケージの版を変えたあとに lockfile を更新していないときは、これまでどおり候補を残します。ルートの `overrides` か `resolutions` にあるパッケージ、範囲を `catalog:` と書いた依存、Yarn で `peerDependencies` だけに書いたパッケージも同じです。Yarn 1 の `yarn.lock` は workspace のパッケージを記録しないので、対象外です。
- Bun の `workspace:` の項目を、外部パッケージとして扱わなくなりました。

## npm の lockfile の置き場所から、使うパッケージを 1 件に決める

- `package-lock.json` と `npm-shrinkwrap.json` の `packages` で、import 元のパッケージに最も近い `node_modules` にあるものだけを `exact` にします（#728）。これまでは、同じ版が 2 か所に入っていると、使わないほうの置き場所も候補に残していました。`npm:` の別名の依存も、同じ規則で `exact` になります。
- ルートの `package.json` の `overrides` で、宣言した範囲の外の版に固定した依存も、lockfile にある版に結び付けます。理由は `package_instance_from_lockfile_override` です。これまでは `npm:ms@^2.1.0` のように、宣言の範囲を版にした、実在しないパッケージを出していました。範囲に合う版を選んだときの理由は `package_instance_from_lockfile_importer` です。
- `package.json` の範囲を変えたあとに lockfile を更新していないとき、範囲に合う同じ名前のパッケージが workspace にあるとき、lockfileVersion 1 のときの扱いは変わりません。import 元の依存に届く `overrides` の値があり、どれも lockfile の版と合わなければ、この規則を使いません。`"debug": {"ms": "0.7.1"}` のようにほかのパッケージに向けた値は数えません。`ms@^1.0.0` のように範囲を付けた値は、宣言の範囲と重ならないことが確かなら数えません。`$名前` は、ルートがその名前を宣言していなければ、合わない値として扱います。`<=2` や `1.0.0 - 2.0.0` のように読めない範囲は、合うものとして扱います。

## Bun の lockfile が記録したパッケージを 1 件に決める

- `bun.lock` を構造で読み、`packages` の鍵（`packages/app` の名前が `app` なら `app/is-number`、なければ `is-number`）が指すものだけを `exact` にします（#729）。`catalog:`、`npm:` の別名、`overrides` か `resolutions` で範囲の外の版に固定した依存も 1 件に決まります。これまでは、同じ名前のすべての版を候補にしたり、`bun:ms@^2.1.0` のように実在しないパッケージを出したりしていました。
- `npm:` の別名のロケーターは `bun:num6@npm:is-number@6.0.0` のように、別名、実際の名前、版を並べた形です。
- `overrides` の鍵 `"is-odd@^3"` を、版が `^3` のパッケージとして数えなくなりました。
- `package.json` の範囲か `catalog` を変えたあとに `bun.lock` を更新していないときは、npm と同じく、この規則では決めません。`overrides` と `resolutions` の値も、npm の `overrides` と同じように lockfile の版と比べます。`parent>name`、`parent/name`、`**/name` の形も読みます。ルートが宣言していない `$名前` は、Bun と同じく無視します。親の名前と版は、lockfile ではなく今の `package.json` で比べます。`overrides` の `catalog:` が指す項目がないとき、その値は根拠にしません。
- JSON（コメントと末尾のカンマを許す）として読めない `bun.lock` は、`web.lockfile_invalid` として報告します。

## Yarn の lockfile の項目を、宣言した範囲から 1 件に決める

- `yarn.lock` の見出しにある `is-number@npm:^7.0.0` のような記述子を引き、宣言した範囲に当たる項目だけを `exact` にします（#730）。これまでは名前と版だけで選んでいたので、範囲に合う版が複数あるとすべて候補になりました。Yarn 1 の `yarn.lock` も同じです。
- `catalog:` と `catalog:名前` は `.yarnrc.yml` の `catalog` と `catalogs` から範囲を読みます。そこにない名前と、`{ … }` のように 1 行に並べた書き方は読まず、これまでどおり候補を残します。
- ルートの `resolutions` を当てます。範囲の外の版に固定した依存も lockfile の版に結び付け、理由は `package_instance_from_lockfile_override` です。Yarn 2 以降の鍵は `名前`、`名前@範囲`、`親/名前`、`親/名前@範囲` を読みます。親には `親@workspace:ディレクトリ` の形も使えます。`**/名前` や、範囲に `/` を含む鍵のように Yarn が警告して無視するものは当てません。Yarn 2 と 3 では、`名前@範囲` の範囲が宣言と同じ文字のときだけ当てます。Yarn 1 の `yarn.lock` は、置き換えた範囲も見出しに書くので、npm の `overrides` と同じように、`名前` か `**/` で始まる鍵の値を lockfile の版と比べるだけです。
- `yarn patch` で当てたパッチや、Yarn が `typescript` や `resolve` に自動で当てるパッチがあるときは、パッチ済みの項目だけを指します。相対パスのパッチは、そのパスを書いた `package.json` か `.yarnrc.yml` のディレクトリが lockfile の記録と一致するときだけ当てます。
- 宣言や `resolutions` の範囲を外れた版が書かれた項目は選びません。`file:` と `portal:` のローカルの依存を含む項目は、外部のパッケージの候補にしません。
- `.pnp.data.json` がルートにあるときは、その内容を一覧に使うので、これまでどおり候補から選びます。
- `dependencies` と `devDependencies` の両方に違う範囲で書いた依存は、Yarn 2 以降と同じく `devDependencies` の範囲で引きます。
- `.yarnrc.yml` の変更を Web の設定の変更として扱い、差分スキャンで Web の package をすべて調べ直します。

## `references` 先の設定と、下位ディレクトリの `tsconfig.json` の `paths` を使う

- import の `compilerOptions.paths` を、ファイルごとに選んだ設定から読みます（#740）。これまでは `package.json` と同じディレクトリの `tsconfig.json` か `jsconfig.json` だけを読んでいたため、create-vue や create-vite の雛形の形では、`@/…` の import がリポジトリ内のファイルに結び付きませんでした。
- まず、ファイルから上へたどって最も近い `tsconfig.json`（なければ `jsconfig.json`）を選びます。パッケージの境界でも止まらないので、設定を持たないパッケージは上位の設定を使います。
- その設定に `references` があれば、設定自身と参照先のうち、`files`、`include`、`exclude` でそのファイルを含むものを使います。どれも含まないときは、最も近い設定を使います。`.vue` などの拡張子や `allowJs` は、含むかどうかの判定に影響しません。参照先がさらに参照する設定は読みません。`exclude` がない設定は、`outDir` と `declarationDir` の中のファイルを含みません。
- 使う設定が複数あり、行き先が違うときや、一部の設定にだけその alias があるときは、見つけたファイルと、alias のない設定での行き先をすべて候補にし、理由に `path_alias_differs_between_projects` を記録します。リポジトリのファイルと外部パッケージが混ざるときは、意味解析の結果にはファイルだけを候補として残します。
- `extends` 先のパッケージのように読んでいない設定が `paths` を決めている可能性があるときは、読めた設定の alias で見つけたファイルも候補にとどめ、理由に `path_alias_config_unresolved` を記録します。
- 参照先がない、リポジトリの外にある、または解釈できないときは、`web.static_config_unresolved` を出し、残りの設定だけで行き先を決めます。その設定を使うパッケージには `syntax-complete` と `semantic-complete` を付けません。

## Astro の `<script>` とテンプレートの式から読み込むファイルを使用中と数える

- これまでは `.astro` の frontmatter だけから import を集めていたため、`<script>` の中の import、`<script src="...">`、テンプレートの式の `import()` で読み込むファイルを、診断も出さずに `unused-file` に数えていました（#771）。今後は `.astro` のファイルからの辺を出します。
- `<script>` の本文と `src` の辺は、環境を `browser` に限ります。`package.json` の `exports` が環境ごとに別のファイルを示すときは、ブラウザー用のファイルだけを探して結ぶので、ブラウザー用のファイルしかないパッケージも結びます。`src` の辺は `side_effect_imports`、テンプレートの式の `import()` の辺は `lazy_imports` で、環境を `server` に限ります。プロファイルの `web_environments` がその環境を外しているときは、ほかの辺と同じく、プロファイルにある環境で解決します。
- 対象は Astro が処理するスクリプトだけです。`is:inline` があるもの、`hoist` がなく `type` や `define:vars` など `src` 以外の属性があるもの、式で書いた `src`、`https://` で始まる `src`、`/src/` 以外の `/` で始まる `src` からは、辺を出しません。
- `/` で始まるパスの import は、`astro.config.*` がある最も近いディレクトリと、そのファイルが属するパッケージのルートを、ファイルに近い方から探し、なければこれまでどおりリポジトリのルートから探します。
- frontmatter の前に全角文字を含むコメントがあるファイルも、frontmatter とテンプレートの両方を Astro のコンパイラの結果から読みます。
- `<script>` の本文の構文に誤りがあるときは、`web.unsupported_syntax` の診断を出します。

## Astro のページが別パッケージの `.astro` を import しても scan が失敗しない

- モノレポの `.astro` ファイルが別パッケージの `.astro` を import すると、`conflicting canonical shared node payload` のエラーで scan が終了コード 3 になっていました（#964）。今後は scan が終わります。
- 別パッケージの部品をテンプレートで使うと、`web.astro_semantic_delta_discarded` が出て、その解析単位の Astro のグラフがすべて消えていました。今後はページとルートのグラフを残します。別パッケージや、大きいパッケージを分けて解析したときの別の組など、その解析単位が受け持たないファイルの部品は、理由 `astro_component_file_not_covered` の `unresolved` にし、`web.astro_component_unresolved` の診断を出します。`unresolved` があるため、その解析単位のフレームワークの解析は `incomplete` になります。

## `import.defer()` と `import.source()` をモジュールの読み込みとして扱う

- `import.defer("./x")` と `import.source("./x")` を、`import("./x")` と同じ `lazy_imports` の辺にします（#739）。リテラルでない引数は、`import()` と同じく未解決として残します。
- これまでは `import.defer()` が 1 か所あるだけで、同梱の TypeScript が異常終了し、すべてのファイルの意味解析の辺を失っていました。今後は残ります。

## `.js` に書いた JSX を JSX として読む

- `.js`、`.mjs`、`.cjs` も、TypeScript と同じく JSX を含みうるファイルとして読みます（#746）。これまでは JSX の文中の `'` や `` ` `` を文字列の始まりとみなし、`Unterminated StringLiteral` と診断したり、後ろの `import()` を落としたりしていました。

## コメントに書いた型の依存 (#753)

- JavaScript のファイルの JSDoc に書いた `@import` (`/** @import { T } from "./a.js" */`) と、ファイルの先頭の `/// <reference path="./globals.d.ts" />` を、型だけの依存 (`type_only`) としてファイル間の辺に出します。これまではどちらの辺も出ず、参照先が `dependents` に出ませんでした。
- 参照先が見つからない `/// <reference path>` は、未解決 (`relative_target_not_found`) に数えます。`./` で始まらない path も、書いたファイルからの相対で探し、指定子には `./` を付けて記録します。path は1つのファイルの名前なので、import のように `.js` を `.ts` へ読み替えたり、フォルダーの `index` を探したりしません。
- `/// <reference types>` と `/// <reference lib>` は、これまでどおり依存に出しません。

## `import.meta.glob()` で読み込むファイルを使用中と数える

- Vite の `import.meta.glob("./pages/*.ts")` に一致するリポジトリのファイルへ、それぞれ辺を出します（#749）。既定は `import()` と同じ `lazy_imports`、`{ eager: true }` のときは `imports` です。これまでは辺がなく、対象のファイルを `unused-file` に数えていました。
- 読むのは、文字列か文字列の配列で書いた、`./`、`../`、`/`、`**` で始まるパターンです。先頭の `!` は除外です。`/` と `**` は、元のファイルに近いほうの Astro の設定かパッケージのディレクトリからの指定として扱い、`!**` はどのディレクトリのファイルも除きます。ディレクトリを除くと、その中のファイルもすべて除きます。`.` で始まる名前のファイルは、`*` には一致しません。
- 引数がリテラルでないとき、`base`、`exhaustive`、`caseSensitive`、スプレッドがあるとき、`@/` のような alias で始まるパターンか、`\[id\]` のようにエスケープしていない `[` や `(`、波かっこの中の `..`、32 通りを超える波かっこを含むパターンがあるとき、5,000 件を超えて一致するときは、辺を出さずに 1 件の未解決として残します。一致するファイルがないときは、Vite と同じくエラーにせず、何も出しません。
- 未解決が増えるので、これまで未解決が 0 件だったリポジトリでも `scan --strict` が失敗することがあります。

## tsconfig の `customConditions` で `exports` を読む

- 型の解決と意味解析で、ファイルに適用する設定（`extends` を含む）の `customConditions` にある条件を、`exports` と `imports` の中で成り立つものとして扱います（#743）。`{"@w/source": "./src/index.ts", "types": "./dist/index.d.ts"}` のような workspace のパッケージが、ビルドの前でも後でもソースにつながります。1 つのファイルに適用する設定どうしで条件が違うときや、読んでいない設定が、読めた条件を置き換える可能性があるときは、それぞれの行き先を候補に残し、理由に `custom_conditions_uncertain` を記録します。`node_modules` の公開パッケージの `exports` には、これまでどおり使いません。
- 実行時の import では、`@w/source` のような条件が成り立つかどうかは `--conditions` 次第なので、これまでどおり両方の行き先を候補にします。片方のファイルがないときは、サイト全体を未解決にせず、見つかったファイルを候補（`heuristic`）に残し、理由に `package_export_target_partially_unavailable` を記録します。`package.json` の `imports`（`#lib` など）が同じ形で分かれるときは、これまでどおり未解決です。
- `browser` や `node` のような条件だけで分かれる `exports` で行き先が欠けているときは、これまでどおり未解決です。
- 条件の違うファイルが同じパッケージを import するときや、`import` と `require` で行き先が違うときの呼び出しの型は、`customConditions` を使わない行き先（`dist/index.d.ts` など）から読みます。import の行き先は、ファイルごとの条件で決まります。

## tsconfig の `extends` で、workspace のパッケージと `${configDir}` を読む

- `"extends": "@repo/tsconfig/app.json"` のように、同じ workspace のパッケージにある設定を読みます（#741）。サブパスを省いたときは、パッケージの `package.json` の `tsconfig`、なければ `tsconfig.json` を読みます。`exports` があるときは、文字列で書いた、パッケージの中の行き先だけを読みます。条件やパターンで書いたものや、`..` で外を指すものは読まず、`web.static_config_unresolved` を出します。
- `paths` の値の先頭にある `${configDir}` を、継承した側の設定のディレクトリに置き換えます。これまでは文字どおりのディレクトリ名として扱い、共有の設定に置いた alias の import が外部パッケージになっていました。
- `node_modules` にだけある設定のパッケージは、これまでどおり読まず、`web.static_config_unresolved` を出します。

## `baseUrl` がないと届かない import を、npm のパッケージとして数えない

- `baseUrl: "./src"` のプロジェクトで `import "lib/x"` が `src/lib/x.ts` を指すとき、理由 `tsconfig_base_url_not_applied` を付けて未解決にします（#744）。これまでは `npm:lib@unknown` という実在しないパッケージへの辺でした。`baseUrl` を起点に書いた `paths` でファイルに届く import も同じです。同名のパッケージが `node_modules` にあり、その `package.json` を読めないときは、理由に `external_package_manifest_invalid` も並べます。
- 対象は、`baseUrl` を適用すればファイルに届き、`package.json` の依存にも lockfile にも `node_modules` にも workspace にもない名前だけです（`node_modules` にあっても `package.json` を読めないパッケージは、ないものとして扱います）。同じ名前のパッケージが workspace にあるときは、これまでどおりそのパッケージを候補にします。
- `baseUrl` は TypeScript 7 で廃止されたので、これまでどおり適用しません。適用しなかったことを、設定ファイルごとに info の診断 `web.static_config_runtime_ignored` で知らせます。`paths` を設定ファイルからの相対で書くと、import がファイルにつながります。
- 未解決が増えるので、これまで未解決が 0 件だったリポジトリでも `scan --strict` が失敗することがあります。

## tsconfig の `rootDirs` と `moduleSuffixes` で import の行き先を探す

- `rootDirs` のディレクトリを 1 つに重ねて、相対 import の行き先を探します（#742）。`src/views/view.ts` の `./template` は、`generated/views/template.ts` にもつながります。書いたとおりの場所にファイルがあれば、そちらを使います。
- `moduleSuffixes` の接尾辞を付けたファイルも探します。相対 import と `paths` の両方が対象です。`./button` に `button.ios.ts` と `button.ts` があるときは、どちらが使われるかがバンドラーの設定で変わるので、両方を候補 (`candidates`) にし、理由 `tsconfig_file_lookup_not_unique` を付けます。これまでは `button.ts` だけを確定した依存先にし、`button.ios.ts` を使われていないファイルとして扱っていました。1 つしかなければ、それに確定します。ただし、`paths` の先に接尾辞の付いたファイルしかなく、同じ名前のパッケージもあるときは、そのパッケージも候補にします。接尾辞がないと行き先が決まらない import から得た関数の呼び出しは、理由 `tsconfig_module_suffix_not_followed` を付けて未解決にします。
- `moduleSuffixes` に空文字がなくても、接尾辞のないファイルを探します。TypeScript は探しませんが、バンドラーは読むためです。
- パッケージ名の import がたどる `exports` や `main` の先のファイルには、`moduleSuffixes` を使いません。相対 import や `paths` が指すディレクトリの `package.json` にある `main` の先では、TypeScript と同じように使います。
- ほかのファイルを経由して再エクスポートした関数の呼び出しと、`new Button().press()` のようなメソッドの呼び出しは、これまでどおり接尾辞のないファイルの側につながります。

## `new URL(…, import.meta.url)`、`import.meta.resolve`、`require.resolve` の参照先を使用中と数える

- `new Worker(new URL("./worker.ts", import.meta.url))` のように、読み込まずにファイルを指す式から、参照先のファイルやパッケージへ `lazy_imports` の辺を出します（#748）。これまでは辺がなく、Worker のファイルなどを `unused-file` と報告していました。影響分析でも、参照先の変更が参照元に届くようになります。
- サイトの種類は `module_url`、`import_meta_resolve`、`require_resolve` です。`import()` の `dynamic_import` とは種類で区別できます。
- `new URL` は、第 2 引数が `import.meta.url` のときだけ対象です。指したファイルがそのままあれば `exact`、なければ `./worker.js` や `./worker` に対する `worker.ts` のような元のファイルを、同じ名前のディレクトリがあるときも `heuristic` で結び付けます。`@/worker.ts` のような alias は使わず、同じディレクトリからの相対パスとして読みます。`https:` や `/` で始まる URL、ディレクトリを指す URL、見つからないファイルのうち `../dist` のように拡張子がなくディレクトリと見分けられない URL は記録しません。
- `import.meta.resolve` と `require.resolve` は、相対パスのファイルがそのままあればそのファイルに、なければ `import` と `require` と同じ規則で解決します。`./tool.js` と `./tool.d.ts` が並んでいるときや、`../bin/cli` のように拡張子がないファイルを指すときも、指したファイルに結び付きます。ただし、`import.meta.resolve` に渡した `https:` などの URL と、`./` のようなディレクトリは記録しません。
- `.astro` のファイルでは、frontmatter のほかに、Astro が処理する `<script>` の本文とテンプレートの式も対象です。環境は `import()` と同じく、`<script>` の本文なら `browser`、テンプレートの式なら `server` に限ります。それ以外の場所では、`browser` と `server` の両方です。
- これらの式で別のパッケージのファイルを指すと、解析計画でもそのパッケージへの依存になります。
- どの式でも、自分自身のファイルを指すときは記録しません。
- 引数がリテラルでないとき（`https:` か `/` で始まるか `/` で終わることが分かる `new URL` を除く）、`require.resolve` などに第 2 引数があるとき、参照先のファイルがないとき（`node_modules` の中や、Git が無視するビルド結果を指すときを含む）は、未解決のサイトとして残します。そのため、これまで未解決が 0 件だったリポジトリでも `scan --strict` が失敗することがあります。
- 辺が増えるので、`main.ts` が `worker.ts` を `new URL` で指し、`worker.ts` が `main.ts` を `import` するような組は、`import()` で読み込むときと同じく `depgraph cycles` に出るようになります。

## JSON やテキストの import を、意味解析で「ファイルがない」と数えない

- `import data from "./data.json"` を、意味解析でも `data.json` への確定した依存にします（#751）。JSON の中身をコンパイラーに渡すので、相対パスで import した値の `data.list.map(...)` のような呼び出しも型から読めます。`@/data.json` のような alias やパッケージ名で import した値の呼び出しは、理由 `module_export_not_proven` で未解決になります。`./data` のように拡張子を省いた相対 import は、TypeScript と同じく JSON につなげません。根の `tsconfig.json` は渡しません。`package.json` は、`exports` や `imports` など、ほかの import の解決に影響する項目を除いて渡します。1 ファイル 1 MiB、合わせて 8 MiB、入れ子は 100 段が上限です。1 ファイルの大きさは、元のファイルと、渡すために書き直した中身（空白を除き、`1e20` のような数値を書き下したもの）の両方で確かめます。合計は、書き直した中身で数えます。ただし、元のファイルが合計の残りより大きいときは、読まずに上限を超えたものとして扱います。上限を超えたものと、JSON や UTF-8 として正しくないものは、下の理由で未解決になります。
- `declare module "*.txt"` のような宣言があるファイルの import も、そのファイルへの確定した依存にします。`./other.ts?raw` のように TypeScript か JavaScript のファイルを指すものは、宣言があっても未解決のままです。
- どちらでもない、実在するファイル（`.wasm`、`.md`、`.vue` など）の未解決の理由は、`relative_target_not_found` から `asset_type_declaration_unavailable` に変わります。ファイルがないときの理由は `relative_target_not_found` のままです。
- 意味解析の `imports`、`reexports`、`type_uses` の辺が、名前を指定した import でも、JSON などのファイルを直接指すことがあります。
- `foo.d.css.ts` のような宣言ファイル（`allowArbitraryExtensions`）は、これまでどおり使いません。

## 参照を読んでいない CSS と Sass のファイルを、結果に示す

- `.css`、`.less`、`.sass`、`.scss` の中に、`@import`、`@use`、`@forward`、`@reference`、`@plugin`、`@config` でほかのファイルやパッケージを指す行があれば、そのファイルを `.vue` や `.md` と同じくスキップしたファイルに数え、診断 `web.unsupported_file_kind` を出します（#750）。参照の先への辺は、これまでどおり出しません。これまでは、読んでいないことが結果から分かりませんでした。
- 参照のないスタイルファイルは数えません。4 MiB を超えるファイルと読めないファイルは、参照があるものとして数えます。`https:` などの URL、`@use "sass:math"` のような Sass の組み込みモジュール、コメントの中（`.sass` では、行頭の `//` より深く字下げした後続の行も）も参照とみなしません。Tailwind CSS の `@source` は、クラス名を探す対象の指定なので含めません。
- 引用符のない `.sass` の `@import theme` 、閉じていない `/*` より後ろの参照、`.astro` や `.vue` の `<style>` の中、シンボリックリンクは調べません。ワークスペースの根に JavaScript や Markdown などのファイルがないときは、どのパッケージにも入らないスタイルも調べません。
- 参照のあるスタイルファイルは、`.md` などと同じく、どこからも読み込まれていなければ `depgraph health` に `unused-file`（`indeterminate`）として出ます。ほかのスタイルから参照されていても、その辺がないためです。
- `@import "tailwindcss"` のようなスタイルがあるリポジトリでは、`files_skipped` が増え、`completeness` が空になります。そのため、`scan --strict` が失敗したり、`depgraph health` の未使用の指摘に `incomplete-coverage` が付いて `indeterminate` になったりすることがあります。`strict.max_skipped` で許容する数を決められます。

## `conftest.py` に届いた変更で、その下の Python のテストを選ぶ

- Python のテストは import がなくても `conftest.py` を使うため、`affected-tests` は変更の影響が `conftest.py` に届くと、同じディレクトリとその下のテストをすべて選びます（#833）。グラフの辺だけでは届かないか、`conftest.py` を通るほうが近いテストの `match_reason` は、新しい値の `conftest` です。
- グラフにない `conftest.py` を変更したときは、経路を示せないので、適用範囲のテストを `unmapped_test_files` に入れます。変更していないテストも入るようになります。
- `conftest.py`、`.pyi`、テストもクラスも宣言していない `tests/` 以下の補助モジュール（`__init__.py` を含む）は、実行するテストとして出しません。影響を受けた補助モジュールと、適用範囲に選べるテストのない `conftest.py` は、`run_hints` には入れず、`unmapped_test_files` に入れます。
- テキスト出力の `unmapped test:` は、テストでないファイルも並ぶようになったため `unmapped file:` に変えました。
- `pytest_plugins` など、補わない関係は [CLI リファレンス](../reference/cli-behavior.md)に記載します。

## `health list` と `cleanup` の次のページを開けるようにする

- `health list` と `cleanup` が返した `next_cursor` を `--cursor` に渡すと、`interactive query cursor does not match this snapshot and query` で失敗していた誤りを直しました。カーソルが、最大メモリのように実行のたびに変わる値にも結び付いていたためです。
- カーソルは、スナップショット、指摘の集まり、`--kind`、`--severity`、`--confidence` に結び付きます。どれかが変わったときは、これまでどおりエラーになります。直す前に取得したカーソルは使えないので、最初のページから取り直してください。
