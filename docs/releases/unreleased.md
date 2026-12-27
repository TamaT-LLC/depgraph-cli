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
- `health`、`health list`、`health show`、`cleanup` は、対象の範囲ごとに Store の表を読み直さず、いくつかの範囲の行を1回の通し読みで集めます。上限を超えて分割した範囲も覚えておき、次からは解析し直しません。`depgraph-mcp` の `health_summary_get`、`health_findings_list`、`health_finding_get` も同じです。build や runtime の観測を重ねたスナップショットは、これまでどおり全体を読みます。
- Rust ワーカーは、ソースの解析、グラフの検査、結果の書き出しを、CPU の数に合わせて並行に行います。同時に持つ構文木は 4 つまでです。
- 結果、並び順、診断、作業量の上限、Store の形式、スナップショット ID は変わりません。既存の Store と、解析の単位ごとのチェックポイントをそのまま使えます。`health` の範囲別チェックポイントは、health analyzer の版が上がるため作り直します。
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
