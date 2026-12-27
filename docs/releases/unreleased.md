# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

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
- 外部のモジュールを使う Go のリポジトリでも、入力が変わらない型と呼び出しの解析の結果を使い回します。`scan` のたびに、`go.sum` に載っているモジュールの中身をモジュールキャッシュでハッシュし、必要なモジュールがどれも `go.sum` と一致するときに使います。必要なモジュールがない、書き換わっている、ダウンロードの途中であるときと、1回の `scan` で読むモジュールが合わせて 40 万ファイルか 4 GiB を超えるときは、これまでどおり解析し直します。解決できない参照が残る結果も、読み込んだソースだけでそうなるときは使い回します。診断と網羅率は初回と同じです。
- 完了した scan の大きな表は、CPU を2つ以上使えるとき、読み取り専用の接続を増やし、分けて同時に読みます。`deps`、`dependents`、`impact`、`unresolved`、`hotspots`、`health` などの問い合わせが対象です。Windows では、これまでどおり1つの接続で読みます。
- `health`、`health list`、`health show`、`cleanup` は、対象の範囲ごとに Store の表を読み直さず、いくつかの範囲の行を1回の通し読みで集めます。上限を超えて分割した範囲も覚えておき、次からは解析し直しません。`depgraph-mcp` の `health_summary_get`、`health_findings_list`、`health_finding_get` も同じです。build や runtime の観測を重ねたスナップショットは、これまでどおり全体を読みます。
- 結果、並び順、診断、作業量の上限、Store の形式と、同じ `scan` から作るスナップショット ID は変わりません。既存の Store と、解析の単位ごとのチェックポイントをそのまま使えます。ただし Rust のチェックポイントは、最初の `scan` で作り直します。`health` の範囲別チェックポイントは、health analyzer の版が上がるため作り直します。
- 全体を読まない問い合わせは、答えに要らない行の JSON が壊れていても失敗しなくなります。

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

## `conftest.py` に届いた変更で、その下の Python のテストを選ぶ

- Python のテストは import がなくても `conftest.py` を使うため、`affected-tests` は変更の影響が `conftest.py` に届くと、同じディレクトリとその下のテストをすべて選びます（#833）。グラフの辺だけでは届かないか、`conftest.py` を通るほうが近いテストの `match_reason` は、新しい値の `conftest` です。
- グラフにない `conftest.py` を変更したときは、経路を示せないので、適用範囲のテストを `unmapped_test_files` に入れます。変更していないテストも入るようになります。
- `conftest.py`、`.pyi`、テストもクラスも宣言していない `tests/` 以下の補助モジュール（`__init__.py` を含む）は、実行するテストとして出しません。影響を受けた補助モジュールと、適用範囲に選べるテストのない `conftest.py` は、`run_hints` には入れず、`unmapped_test_files` に入れます。
- テキスト出力の `unmapped test:` は、テストでないファイルも並ぶようになったため `unmapped file:` に変えました。
- `pytest_plugins` など、補わない関係は [CLI リファレンス](../reference/cli-behavior.md)に記載します。
