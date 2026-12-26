# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## `new URL(…, import.meta.url)`、`import.meta.resolve`、`require.resolve` の参照先を使用中と数える

- `new Worker(new URL("./worker.ts", import.meta.url))` のように、読み込まずにファイルを指す式から、参照先のファイルやパッケージへ `lazy_imports` の辺を出します（#748）。これまでは辺がなく、Worker のファイルなどを `unused-file` と報告していました。影響分析でも、参照先の変更が参照元に届くようになります。
- サイトの種類は `module_url`、`import_meta_resolve`、`require_resolve` です。`import()` の `dynamic_import` とは種類で区別できます。
- `new URL` は、第 2 引数が `import.meta.url` のときだけ対象です。指したファイルがそのままあれば `exact`、なければ `./worker.js` や `./worker` に対する `worker.ts` のような元のファイルを、同じ名前のディレクトリがあるときも `heuristic` で結び付けます。`@/worker.ts` のような alias は使わず、同じディレクトリからの相対パスとして読みます。`https:` や `/` で始まる URL、ディレクトリを指す URL、見つからないファイルのうち `../dist` のように拡張子がなくディレクトリと見分けられない URL は記録しません。
- `import.meta.resolve` と `require.resolve` は、相対パスのファイルがそのままあればそのファイルに、なければ `import` と `require` と同じ規則で解決します。`./tool.js` と `./tool.d.ts` が並んでいるときや、`../bin/cli` のように拡張子がないファイルを指すときも、指したファイルに結び付きます。ただし、`import.meta.resolve` に渡した `https:` などの URL と、`./` のようなディレクトリは記録しません。
- これらの式で別のパッケージのファイルを指すと、解析計画でもそのパッケージへの依存になります。
- どの式でも、自分自身のファイルを指すときは記録しません。
- 引数がリテラルでないとき（`https:` か `/` で始まるか `/` で終わることが分かる `new URL` を除く）、`require.resolve` などに第 2 引数があるとき、参照先のファイルがないとき（`node_modules` の中や、Git が無視するビルド結果を指すときを含む）は、未解決のサイトとして残します。そのため、これまで未解決が 0 件だったリポジトリでも `scan --strict` が失敗することがあります。
- 辺が増えるので、`main.ts` が `worker.ts` を `new URL` で指し、`worker.ts` が `main.ts` を `import` するような組は、`import()` で読み込むときと同じく `depgraph cycles` に出るようになります。
