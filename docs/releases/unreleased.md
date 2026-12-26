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

## tsconfig の `customConditions` で `exports` を読む

- 型の解決と意味解析で、ファイルに適用する設定（`extends` を含む）の `customConditions` にある条件を、`exports` と `imports` の中で成り立つものとして扱います（#743）。`{"@w/source": "./src/index.ts", "types": "./dist/index.d.ts"}` のような workspace のパッケージが、ビルドの前でも後でもソースにつながります。1 つのファイルに適用する設定どうしで条件が違うときや、読んでいない設定が、読めた条件を置き換える可能性があるときは、それぞれの行き先を候補に残し、理由に `custom_conditions_uncertain` を記録します。`node_modules` の公開パッケージの `exports` には、これまでどおり使いません。
- 実行時の import では、`@w/source` のような条件が成り立つかどうかは `--conditions` 次第なので、これまでどおり両方の行き先を候補にします。片方のファイルがないときは、サイト全体を未解決にせず、見つかったファイルを候補（`heuristic`）に残し、理由に `package_export_target_partially_unavailable` を記録します。`package.json` の `imports`（`#lib` など）が同じ形で分かれるときは、これまでどおり未解決です。
- `browser` や `node` のような条件だけで分かれる `exports` で行き先が欠けているときは、これまでどおり未解決です。
- 条件の違うファイルが同じパッケージを import するときや、`import` と `require` で行き先が違うときの呼び出しの型は、`customConditions` を使わない行き先（`dist/index.d.ts` など）から読みます。import の行き先は、ファイルごとの条件で決まります。
