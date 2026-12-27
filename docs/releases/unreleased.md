# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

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
