# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## `references` 先の設定と、下位ディレクトリの `tsconfig.json` の `paths` を使う

- import の `compilerOptions.paths` を、ファイルごとに選んだ設定から読みます（#740）。これまでは `package.json` と同じディレクトリの `tsconfig.json` か `jsconfig.json` だけを読んでいたため、create-vue や create-vite の雛形の形では、`@/…` の import がリポジトリ内のファイルに結び付きませんでした。
- まず、ファイルから上へたどって最も近い `tsconfig.json`（なければ `jsconfig.json`）を選びます。パッケージの境界でも止まらないので、設定を持たないパッケージは上位の設定を使います。
- その設定に `references` があれば、設定自身と参照先のうち、`files`、`include`、`exclude` でそのファイルを含むものを使います。どれも含まないときは、最も近い設定を使います。`.vue` などの拡張子や `allowJs` は、含むかどうかの判定に影響しません。参照先がさらに参照する設定は読みません。`exclude` がない設定は、`outDir` と `declarationDir` の中のファイルを含みません。
- 使う設定が複数あり、行き先が違うときや、一部の設定にだけその alias があるときは、見つけたファイルと、alias のない設定での行き先をすべて候補にし、理由に `path_alias_differs_between_projects` を記録します。リポジトリのファイルと外部パッケージが混ざるときは、意味解析の結果にはファイルだけを候補として残します。
- `extends` 先のパッケージのように読んでいない設定が `paths` を決めている可能性があるときは、読めた設定の alias で見つけたファイルも候補にとどめ、理由に `path_alias_config_unresolved` を記録します。
- 参照先がない、リポジトリの外にある、または解釈できないときは、`web.static_config_unresolved` を出し、残りの設定だけで行き先を決めます。その設定を使うパッケージには `syntax-complete` と `semantic-complete` を付けません。
