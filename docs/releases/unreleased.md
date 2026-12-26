# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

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
- `@/logo.svg` や `@/data.json` のように、alias の先のファイルを TypeScript が読み込まないときは、理由 `asset_type_declaration_unavailable` を意味解析の結果に記録します。

## npm、Yarn、Bun の lockfile が指す workspace のパッケージを 1 件に決める

- workspace のパッケージを `^1.0.0` のような普通の範囲で参照しているとき、lockfile がその依存を workspace のディレクトリに結び付けていれば、そのパッケージだけを `resolved`、`exact` にします（#727）。これまでは、実在しない外部パッケージを候補に加えていました。`package.json` の依存の辺と import の辺の両方が変わります。
- 根拠は、npm の `package-lock.json` と `npm-shrinkwrap.json` の `link: true`、Yarn 2 以降の `yarn.lock` で宣言と同じ範囲を持つ項目の `workspace:`、Bun の `bun.lock` の `workspace:` です。npm と Bun では、import 元のパッケージに最も近いインストール先を見ます。
- lockfile がないとき、最も近いインストール先が外部のパッケージのとき、`package.json` の範囲やパッケージの版を変えたあとに lockfile を更新していないときは、これまでどおり候補を残します。ルートの `overrides` か `resolutions` にあるパッケージ、範囲を `catalog:` と書いた依存、Yarn で `peerDependencies` だけに書いたパッケージも同じです。Yarn 1 の `yarn.lock` は workspace のパッケージを記録しないので、対象外です。
- Bun の `workspace:` の項目を、外部パッケージとして扱わなくなりました。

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

## `new URL(…, import.meta.url)`、`import.meta.resolve`、`require.resolve` の参照先を使用中と数える

- `new Worker(new URL("./worker.ts", import.meta.url))` のように、読み込まずにファイルを指す式から、参照先のファイルやパッケージへ `lazy_imports` の辺を出します（#748）。これまでは辺がなく、Worker のファイルなどを `unused-file` と報告していました。影響分析でも、参照先の変更が参照元に届くようになります。
- サイトの種類は `module_url`、`import_meta_resolve`、`require_resolve` です。`import()` の `dynamic_import` とは種類で区別できます。
- `new URL` は、第 2 引数が `import.meta.url` のときだけ対象です。指したファイルがそのままあれば `exact`、なければ `./worker.js` や `./worker` に対する `worker.ts` のような元のファイルを、同じ名前のディレクトリがあるときも `heuristic` で結び付けます。`@/worker.ts` のような alias は使わず、同じディレクトリからの相対パスとして読みます。`https:` や `/` で始まる URL、ディレクトリを指す URL、見つからないファイルのうち `../dist` のように拡張子がなくディレクトリと見分けられない URL は記録しません。
- `import.meta.resolve` と `require.resolve` は、相対パスのファイルがそのままあればそのファイルに、なければ `import` と `require` と同じ規則で解決します。`./tool.js` と `./tool.d.ts` が並んでいるときや、`../bin/cli` のように拡張子がないファイルを指すときも、指したファイルに結び付きます。ただし、`import.meta.resolve` に渡した `https:` などの URL と、`./` のようなディレクトリは記録しません。
- `.astro` のファイルでは、frontmatter のほかに、Astro が処理する `<script>` の本文とテンプレートの式も対象です。環境は `import()` と同じく、`<script>` の本文なら `browser`、テンプレートの式なら `server` に限ります。
- これらの式で別のパッケージのファイルを指すと、解析計画でもそのパッケージへの依存になります。
- どの式でも、自分自身のファイルを指すときは記録しません。
- 引数がリテラルでないとき（`https:` か `/` で始まるか `/` で終わることが分かる `new URL` を除く）、`require.resolve` などに第 2 引数があるとき、参照先のファイルがないとき（`node_modules` の中や、Git が無視するビルド結果を指すときを含む）は、未解決のサイトとして残します。そのため、これまで未解決が 0 件だったリポジトリでも `scan --strict` が失敗することがあります。
- 辺が増えるので、`main.ts` が `worker.ts` を `new URL` で指し、`worker.ts` が `main.ts` を `import` するような組は、`import()` で読み込むときと同じく `depgraph cycles` に出るようになります。
