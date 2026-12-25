# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## `docsrs` や独自の `cfg` があっても、ワークスペース全体の意味解析を止めない

- `docsrs`、`clippy`、`rustfmt`、`rust_analyzer` を `cfg` に使うパッケージが 1 つあるだけで、ワークスペース全体が構文解析だけになっていました（#797）。今後はこれらを偽として評価し、意味解析を続けます。`target_has_atomic_primitive_alignment` は対象の環境の値で評価し、解析に使う Rust 1.93.1 がまだ設定しない名前なので、診断 `RUST_HIR_COMPILER_CFG_ASSUMED` を出して `semantic-complete` を付けません。
- `loom` のような独自の `cfg` は、ビルドスクリプトのないパッケージでは偽として評価し、名前を診断 `RUST_HIR_CUSTOM_CFG_UNSET` に出します。`RUSTFLAGS` と `.cargo/config.toml` は読まないため、結果に `semantic-complete` は付けません。`[target.'cfg(loom)'.dependencies]` のような依存の条件も同じです。
- ビルドスクリプトのあるパッケージの独自の `cfg` は、実行しないと値が決まりません。その値が要るパッケージだけを構文解析にとどめ、診断 `RUST_HIR_PACKAGE_CFG_UNDETERMINED` を出します。ほかのパッケージの意味解析は続け、外したパッケージへの参照は未解決のまま残します。ただし、`use b::Result` や `use b::*` で取り込んだ名前が、標準の名前やほかの依存パッケージの名前と同じときは、その定義に結び付くことがあります。読み込めない外部クレートから取り込んだ名前と同じ、以前からの制限です。`#[cfg(windows)]` のように無効なコードの中の `cfg` は数えません。
- 意味解析の対象が増えるため、rust-analyzer が異常終了するコードに当たることがあります。そのときは意味解析を外して 1 回だけやり直し、構文解析の結果と警告 `rust-hir-syntax-only-fallback` を出します。これまでは Rust の結果がすべて失われ、終了コードは 3 でした。`--strict` では違反として扱います。

## `cdylib` と `staticlib` だけのクレートも意味解析する

- `crate-type` が `cdylib` や `staticlib` だけのクレートも、型と呼び出しの依存関係を出します（#798）。これまでは 1 つあるだけで、ワークスペース全体が構文解析だけになっていました。
- 種類を判別できないターゲットがあるときは、そのターゲットだけを意味解析から外し、診断 `RUST_HIR_TARGET_KIND_UNSUPPORTED` を出します。この結果に `semantic-complete` は付けません。
