# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## Astro の `<script>` とテンプレートの式から読み込むファイルを使用中と数える

- これまでは `.astro` の frontmatter だけから import を集めていたため、`<script>` の中の import、`<script src="...">`、テンプレートの式の `import()` で読み込むファイルを、診断も出さずに `unused-file` に数えていました（#771）。今後は `.astro` のファイルからの辺を出します。
- `<script>` の本文と `src` の辺は、環境を `browser` に限ります。`package.json` の `exports` が環境ごとに別のファイルを示すときは、ブラウザー用のファイルだけを探して結ぶので、ブラウザー用のファイルしかないパッケージも結びます。`src` の辺は `side_effect_imports`、テンプレートの式の `import()` の辺は `lazy_imports` で、環境を `server` に限ります。プロファイルの `web_environments` がその環境を外しているときは、ほかの辺と同じく、プロファイルにある環境で解決します。
- 対象は Astro が処理するスクリプトだけです。`is:inline` があるもの、`hoist` がなく `type` や `define:vars` など `src` 以外の属性があるもの、式で書いた `src`、`https://` で始まる `src`、`/src/` 以外の `/` で始まる `src` からは、辺を出しません。
- `/` で始まるパスの import は、`astro.config.*` がある最も近いディレクトリと、そのファイルが属するパッケージのルートを、ファイルに近い方から探し、なければこれまでどおりリポジトリのルートから探します。
- frontmatter の前に全角文字を含むコメントがあるファイルも、frontmatter とテンプレートの両方を Astro のコンパイラの結果から読みます。
- `<script>` の本文の構文に誤りがあるときは、`web.unsupported_syntax` の診断を出します。
