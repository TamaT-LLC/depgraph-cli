# 未リリース

v0.7.7 以降の変更と互換性は [v0.7.8 リリースノート](v0.7.8.md) に収録しています。

## 公式 SDK を使う MCP クライアントで全ツールを読めるようにする

- `depgraph-mcp` のすべてのツールの `outputSchema` は、ルートに `type: "object"` を持ちます。MCP 2025-06-18 と 2025-11-25 ではこれが必須で、公式の TypeScript SDK で検査するクライアントは、`tools/list` の全体を拒否していました。成功もエラーも object なので、受け入れる値は変わりません。
- MCP 2026-07-28 の `tools/list` が必須とする `ttlMs` と `cacheScope` を、`0` と `private` で返します。

## CLI で影響範囲とスキャン対象を絞り込む

- `impact`、`deleted-impact`、`affected-tests` は、`--paths-from` でパス一覧を読み、`--edge-kind` と `--exclude-edge-kind` でたどる辺を選べます。`deleted-impact` は削除前の依存元を、`affected-tests` は影響を受けるテストと実行方法の候補を表示します。
- `impact` と `policy` は Markdown と HTML に、`policy` と `audit` は SARIF に出力できます。`scan` と `policy` で `--fail-on warning` を指定すると、抑制されていない警告だけでも終了コード 1 を返します。
- `impact` の探索がノード数または辺数の上限で止まると、既定では終了コード 3 を返します。`--allow-partial` を指定すると、終了コード 0 で到達済みの結果を返し、JSON の `data.complete` を `false` にします。
- `scan --exclude` は `.depgraph.toml` の `[scan]` にある `exclude` 配列に今回の除外条件を追加します。`scan --profile` は対象言語や Web 環境を選びます。どちらも複数回指定できます。

## 境界ルールで評価できなかった参照を表示する

- `scan` と `policy` は、workspace パッケージのファイルが見つからず、`layer_boundary` と `forbidden_dependency` のファイル境界を評価できなかった参照を `unevaluated_references` に出力します（#705）。ルール ID、参照元、specifier、未解決の理由、パッケージ、見つからなかったパスを示します。公開先の `dist` が未生成のときに、違反 0 件と評価漏れを区別できます。一覧は先頭の 1,000 件までで、パスの長さにも上限があります。載っていない参照やパスがあるかもしれないときは、`unevaluated_references_incomplete` を `true` にします。
- 違反には数えないため、`summary`、終了コード、`--fail-on` の判定は変わりません。1 件もなければ JSON の項目を省きます。
- 結果の `schema_version` は `1.0` のままです。知らない項目を拒む v0.7.8 以前の `depgraph-core` の `PolicyResult` では、この項目を含む JSON を読み込めません。
- `link:`、`file:`、`portal:` の依存名がパッケージの `name` と違うとき、`renamed/browser` のようなサブパスの公開先を正しく調べます。
- 対象、CI での使い方、含まれない出力は [Architecture policy contract](../reference/architecture-policy.md) に記載します。

## 別の Rust を宣言したリポジトリでも意味解析を行う

- これまで Rust の意味解析は、`rust-toolchain.toml` の `channel` が文字列として `1.93.1` と一致しないと動かず、`stable`、`1.93`、`1.94.0` などを宣言したリポジトリは構文解析だけになっていました。今後は、検証済みの 1.93.1 がインストール済みなら、それを使って import、型、呼び出しの依存関係を出します。
- 宣言と違う版で解析した結果には `semantic-complete` を付けません。理由に `rust-toolchain-differs-from-baseline` を、診断に `RUST_TOOLCHAIN_BEST_EFFORT` を記録します。1.93.1 より後に加わった言語機能や標準ライブラリの API は、未解決になることがあります。
- リポジトリが宣言した Rust は起動もダウンロードもしません。`nightly-fork` のような独自のツールチェーンの名前と、読み取れない宣言では、これまでどおり構文解析だけを行います。

## `docsrs` や独自の `cfg` があっても、ワークスペース全体の意味解析を止めない

- `docsrs`、`clippy`、`rustfmt`、`rust_analyzer` を `cfg` に使うパッケージが 1 つあるだけで、ワークスペース全体が構文解析だけになっていました（#797）。今後はこれらを偽として評価し、意味解析を続けます。`target_has_atomic_primitive_alignment` は対象の環境の値で評価し、解析に使う Rust 1.93.1 がまだ設定しない名前なので、診断 `RUST_HIR_COMPILER_CFG_ASSUMED` を出して `semantic-complete` を付けません。
- `loom` のような独自の `cfg` は、ビルドスクリプトのないパッケージでは偽として評価し、名前を診断 `RUST_HIR_CUSTOM_CFG_UNSET` に出します。`RUSTFLAGS` と `.cargo/config.toml` は読まないため、結果に `semantic-complete` は付けません。`[target.'cfg(loom)'.dependencies]` のような依存の条件も同じです。
- ビルドスクリプトのあるパッケージの独自の `cfg` は、実行しないと値が決まりません。その値が要るパッケージだけを構文解析にとどめ、診断 `RUST_HIR_PACKAGE_CFG_UNDETERMINED` を出します。ほかのパッケージの意味解析は続け、外したパッケージへの参照は未解決のまま残します。ただし、`use b::Result` や `use b::*` で取り込んだ名前が、標準の名前やほかの依存パッケージの名前と同じときは、その定義に結び付くことがあります。読み込めない外部クレートから取り込んだ名前と同じ、以前からの制限です。`#[cfg(windows)]` のように無効なコードの中の `cfg` は数えません。
- 意味解析の対象が増えるため、rust-analyzer が異常終了するコードに当たることがあります。そのときは意味解析を外して 1 回だけやり直し、構文解析の結果と警告 `rust-hir-syntax-only-fallback` を出します。これまでは Rust の結果がすべて失われ、終了コードは 3 でした。`--strict` では違反として扱います。

## `cdylib` と `staticlib` だけのクレートも意味解析する

- `crate-type` が `cdylib` や `staticlib` だけのクレートも、型と呼び出しの依存関係を出します（#798）。これまでは 1 つあるだけで、ワークスペース全体が構文解析だけになっていました。
- 種類を判別できないターゲットがあるときは、そのターゲットだけを意味解析から外し、診断 `RUST_HIR_TARGET_KIND_UNSUPPORTED` を出します。この結果に `semantic-complete` は付けません。

## Node.js の組み込みモジュールを、実行中の Node.js の版によらず判定する

- これまでは、ワーカーを動かしている Node.js の一覧で組み込みモジュールを判定していたため、同じリポジトリでも Node.js 24 と 26 で結果が変わりました。今後は、24 と 26 の組み込みモジュールを合わせた固定の一覧で判定します。
- `node:ffi`、`node:quic`、`node:dtls`、`node:vfs`、`node:bench`、`node:stream/iter`、`node:zlib/iter` などを `external` として解決します。Node.js 26 が起動時のフラグなしでは読み込めないものは、ソースの import を表す辺（`phase` が `source`）の根拠の `node_cli_flag` に `--experimental-vfs` などを記録します。
- `ffi`、`quic`、`vfs` など、`node:` を付けない名前は npm のパッケージとして扱います。一覧にない `node:*` は、これまでどおり未解決です。

## `cloudflare:workers` をランタイム提供の外部依存として扱う

- Web の解析計画とワーカーは、specifier が `cloudflare:workers` と完全に一致する通常の import と type-only import を、ランタイムが提供する外部依存 `package://cloudflare:workers` として解決します。辺は `resolution_status: external`、`precision: exact` で、根拠位置を保持します。
- `declare module` などで型宣言を与えても、`.d.ts` への実装辺は作りません。
- `cloudflare:worker` や `workerd:workers` など、完全一致しない specifier は従来どおり `unknown` のままです。

## 複数文書の `pnpm-lock.yaml` でアプリの依存だけを読む

- pnpm 12 などが `pnpm-lock.yaml` の先頭に置く、pnpm 本体と config dependency 用の YAML 文書を、Web の解析計画とワーカーがアプリの依存から除くようにしました（#706）。先頭の `---` と次の `---` の間にあり、importer の直下に `dependencies`、`devDependencies`、`optionalDependencies` のどれもない文書が対象です。importer の値を空でない `{…}` で書いた文書は除きません。これまでは、この文書があるとアプリ側の importer が示す解決先を使えず、同じ依存が複数の peer 候補に広がっていました。
- 同じ文書でキーが重複する lockfile と、アプリ用の文書が複数ある lockfile では、これまでどおり候補を 1 つに絞りません。

## pnpm の lockfile が記録したバージョンに、より多くの import を結び付ける

- 依存の宣言を、`pnpm-lock.yaml` の importer が記録したバージョン 1 つに `exact` で結び付ける条件を広げました。次の場合にも結び付けます。import も同じバージョンだけを指し、パッケージがインストール済みなら `exact` になります。
  - manifest の範囲が `catalog:` や dist-tag など、semver として読めない場合
  - `peerDependencies` と `devDependencies` など、複数の欄に同じ依存があり、pnpm が弱いほうの欄に記録した場合
  - `overrides` で範囲を置き換えた場合。理由は `package_instance_from_lockfile_override` です。`name:group` の形のキーと、宣言した範囲と重なるか読み取れない範囲付きのキー（`catalog:` の依存に当たる `name@^2` など）は対象外です
- importer の `specifier` が manifest と違い、そのパッケージのその依存に当たる `overrides` もないときは、lockfile が古いとみなして、これまでどおり候補から選びます。

## 解析単位ごとの診断

- `depgraph scan --json` は `analysis.units[].diagnosis` に、未知の依存数（論理単位ごとに、最後の段階の最初の chunk に 1 回だけ数えます）、ワーカーが報告した未解決サイト数、外部宣言不足数、モジュール宣言不足の TypeScript 診断数、TypeScript 診断数、不完全理由、チェックポイントの扱い（`reused-partial`、`not-stored:<理由>` など）、各分類 3 件までの specifier と参照元の例を出します。ワーカーの出力が `scan_completed` まで届かなかった単位には、ワーカーの集計を出しません。
- `depgraph scan` のテキスト出力は、段階ごとの再利用数と、`semantic-complete` でない意味解析単位の件数、理由、チェックポイントの扱い、例を表示します。
- `depgraph scan --plan` はワーカーを実行しません。テキスト出力は単位ごとの未知の参照と例を表示し、ワーカーの結果や再利用は表示しません。
- 再解析した単位の `diagnosis.rerun_reasons` は、同じ計画単位・段階・chunk 位置の前回のチェックポイントのキーと比べて変わった部分（`sources`、`configs`、`lockfiles`、`declarations`、`dependencies`、`execution`、`lockfile-reads` など）を示します。前回の記録がなければ `no-previous-checkpoint` です。読み取り記録が拒否されて保存しなかった単位（`not-stored:node-modules-changed`、`not-stored:lockfile-witness-missing`）では、照合に使ったキーで比べます。テキスト出力は段階ごとに `re-run <段階>: <理由> <件数>` を表示します。`--no-cache` と `--plan` では出しません。
- MCP の応答には、この診断は含まれません。

## 読み込めない Web のメタデータを診断と完全性に反映する

- これまで `depgraph scan` は、`tsconfig.json` の `extends` 先がない、lockfile を解釈できない、パッケージマネージャーを 1 つに決められない、といった問題を診断に出さず、`syntax-complete` と `semantic-complete` も付けていました。今後は `web.static_config_unresolved`、`web.lockfile_invalid`、`web.lockfile_unsupported`、`web.package_manager_ambiguous` をファイルのパスとともに出し、`syntax-complete` と `semantic-complete` を付けません。理由には `project_metadata_unresolved` を記録します。
- 複数のパッケージが同じ lockfile や基底の `tsconfig.*.json` を読む場合、診断は 1 回だけ出します。`base.json` のように名前が `tsconfig` や `jsconfig` で始まらない基底の問題は、それを `extends` する設定ごとに出します。そのファイルを読むパッケージの解析単位は、どれも不完全になります。
- `extends` に `@tsconfig/node24/tsconfig.json` や `astro/tsconfigs/strict` などのパッケージを指定した設定も、安全のため読み込まないので、この診断の対象です。
- `next.config.*` と `astro.config.*` にリテラルでない値がある場合も、`web.static_config_unresolved` と `web.executable_config_not_executed` を出します。この 2 種類のファイルは構文解析の対象にもなるため、設定ファイル自身の import が依存グラフに加わります。

## Deno の設定ファイルを特別扱いしない

- depgraph は Deno に対応しません。`deno.json` と `deno.jsonc` を `package.json` や `tsconfig.json` と同じプロジェクトの設定ファイルとみなす扱いをやめました。
- これらをソースから import するように変えたとき、`audit` が `public-api-change` を報告しなくなります。`scan` と `health` の結果は変わりません。

## チェックポイントの再利用

- Web の意味解析が不完全でも、不完全理由が入力だけで決まるもの（型宣言不足などによる TypeScript 診断、未解決サイト、定義グラフの不完全）に限り、部分結果を診断と不完全フラグごとチェックポイントに保存して再利用します。失敗（`web.file_read_failed` など）、上限、予算、タイムアウト、切り詰め、読み取り不能に当たった結果は保存しません。存在しないこと以外のファイルシステムのエラー（シンボリックリンクのループ、I/O エラー、読み取り中に変わった型宣言など）に当たった意味解析の結果も保存しません。再利用した結果は `semantic-complete` に数えず、`--strict` の終了コードも `--no-cache` と同じです。
- Web の意味解析は、`analysis-lockfile-witness-v1` に対応したワーカーでは `pnpm-lock.yaml` のバイト列ではなく、解析が参照した lockfile 由来の事実（パッケージのインスタンスと importer の解決。存在しない名前の参照も含みます）と、パッケージマネージャー、選んだ lockfile、スコープ、lockfile の不整合の射影にキーを結び付けます。参照していないエントリだけの変更や並べ替え、参照したパッケージの integrity だけの変更では、意味解析のチェックポイントを再利用します。参照した事実が変わると再解析します。lockfile を解釈するのはワーカーだけです。
- 対象は `pnpm-lock.yaml` だけです。`yarn.lock`、`bun.lock`、`package-lock.json` などは、1 バイトでも変わると再解析します。ワーカーが lockfile を不正または未対応と報告したとき、参照した事実の一覧が profile event で 256 KiB を超えるとき、8,192 バイトを超える参照を含むときは、すべての事実を参照したものとして扱います。
- 構文解析は `pnpm-lock.yaml` のバイト列にキーを結び付けます。新しい内容の lockfile では、同じ単位の構文解析が射影を計算するために再実行します。以前の内容に戻したときは、その内容で保存した射影を使い、構文解析も意味解析も再利用します。
- Web の型宣言の証跡は、ワーカーが実際に探索した `node_modules` 配下のパスにしました。存在しなかった候補も記録し、パスごとに有無、シンボリックリンクの向き先、ファイルの内容を照合します。どの単位も探索しなかったパッケージの追加・変更・削除では再解析しません。より近い場所に宣言が現れた場合や、読んだ宣言が変わった場合は、それを探索した単位だけを再解析します。`node_modules` のリンク先がルート内の `node_modules` の外（たとえば `vendor/hono`）にある場合は、その配下で探索したパスも記録します。ワーカーが読んだファイルの内容が保存前に変わっていた場合は、結果を保存しません。探索記録がない場合や、ワーカーの profile event で 384 KiB を超える場合は、従来どおりルート全体の型宣言にキーを結び付けます。
- 環境変数 `DEPGRAPH_VERIFY_CHECKPOINTS=1` を付けると、チェックポイントを再利用できる単位も実行し、保存済みの結果と比べて `diagnosis.checkpoint` に `verified-equal` か `verified-differs` を出します。スキャン結果には実行した結果を使います。
- 再利用の条件と、CI の外側のキャッシュキーに含める項目は [Analysis checkpoints](../reference/analysis-checkpoints.md) に記載します。

## Go 1.27 の環境で型解決と呼び出しの解析を行う

- Go ワーカーを Go 1.27.5 でビルドします。これまでのワーカーは Go 1.26.1 でビルドしていたため、PATH の `go` が 1.27 だと、`fmt` などの標準ライブラリを読めず、それを import するモジュールの型解決と呼び出しの辺が失われていました。PATH の `go` は 1.26 のままでも解析できます。
- PATH の `go` がワーカーより新しい言語バージョンで、型情報を読み切れなかったときは、診断 `go_toolchain_newer_than_worker` に両方のバージョンと対処を出します。
- `golang.org/x/tools` を v0.54.0 に更新しました。`go_call_graph = "vta"` を使うスキャンのプロファイルに記録する解析器の識別子は、`vta@v0.54.0` に変わります。
- Go 1.27 でビルドしたバイナリは macOS 13 以降を必要とします。
