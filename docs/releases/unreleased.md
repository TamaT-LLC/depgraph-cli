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
- `@/logo.svg` のように、alias の先のファイルを TypeScript が読み込まないときは、理由 `asset_type_declaration_unavailable` を意味解析の結果に記録します。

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

- `import data from "./data.json"` を、意味解析でも `data.json` への確定した依存にします（#751）。JSON の中身をコンパイラーに渡すので、相対パスで import した値の `data.list.map(...)` のような呼び出しも型から読めます。`@/data.json` のような alias やパッケージ名で import した値の呼び出しは、理由 `module_export_not_proven` で未解決になります。`./data` のように拡張子を省いた相対 import は、TypeScript と同じく JSON につなげません。根の `tsconfig.json` は渡しません。`package.json` は、`exports` や `imports` など、ほかの import の解決に影響する項目を除いて渡します。1 ファイル 1 MiB、合わせて 8 MiB、入れ子は 100 段が上限です。1 ファイルの大きさは、元のファイルと、渡すために書き直した中身（空白を除き、`1e20` のような数値を書き下したもの）の両方で確かめます。合計は、書き直した中身で数えます。上限を超えたものと、JSON や UTF-8 として正しくないものは、下の理由で未解決になります。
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
