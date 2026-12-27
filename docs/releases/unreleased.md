# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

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
