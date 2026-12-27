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

## npm の lockfile の置き場所から、使うパッケージを 1 件に決める

- `package-lock.json` と `npm-shrinkwrap.json` の `packages` で、import 元のパッケージに最も近い `node_modules` にあるものだけを `exact` にします（#728）。これまでは、同じ版が 2 か所に入っていると、使わないほうの置き場所も候補に残していました。`npm:` の別名の依存も、同じ規則で `exact` になります。
- ルートの `package.json` の `overrides` で、宣言した範囲の外の版に固定した依存も、lockfile にある版に結び付けます。理由は `package_instance_from_lockfile_override` です。これまでは `npm:ms@^2.1.0` のように、宣言の範囲を版にした、実在しないパッケージを出していました。範囲に合う版を選んだときの理由は `package_instance_from_lockfile_importer` です。
- `package.json` の範囲を変えたあとに lockfile を更新していないとき、範囲に合う同じ名前のパッケージが workspace にあるとき、lockfileVersion 1 のときの扱いは変わりません。import 元の依存に届く `overrides` の値があり、どれも lockfile の版と合わなければ、この規則を使いません。`"debug": {"ms": "0.7.1"}` のようにほかのパッケージに向けた値は数えません。`ms@^1.0.0` のように範囲を付けた値は、宣言の範囲と重ならないことが確かなら数えません。`$名前` は、ルートがその名前を宣言していなければ、合わない値として扱います。`<=2` や `1.0.0 - 2.0.0` のように読めない範囲は、合うものとして扱います。

## Bun の lockfile が記録したパッケージを 1 件に決める

- `bun.lock` を構造で読み、`packages` の鍵（`packages/app` の名前が `app` なら `app/is-number`、なければ `is-number`）が指すものだけを `exact` にします（#729）。`catalog:`、`npm:` の別名、`overrides` か `resolutions` で範囲の外の版に固定した依存も 1 件に決まります。これまでは、同じ名前のすべての版を候補にしたり、`bun:ms@^2.1.0` のように実在しないパッケージを出したりしていました。
- `npm:` の別名のロケーターは `bun:num6@npm:is-number@6.0.0` のように、別名、実際の名前、版を並べた形です。
- `overrides` の鍵 `"is-odd@^3"` を、版が `^3` のパッケージとして数えなくなりました。
- `package.json` の範囲か `catalog` を変えたあとに `bun.lock` を更新していないときは、npm と同じく、この規則では決めません。`overrides` と `resolutions` の値も、npm の `overrides` と同じように lockfile の版と比べます。`parent>name`、`parent/name`、`**/name` の形も読みます。ルートが宣言していない `$名前` は、Bun と同じく無視します。親の名前と版は、lockfile ではなく今の `package.json` で比べます。`overrides` の `catalog:` が指す項目がないとき、その値は根拠にしません。
- JSON（コメントと末尾のカンマを許す）として読めない `bun.lock` は、`web.lockfile_invalid` として報告します。

## Yarn の lockfile の項目を、宣言した範囲から 1 件に決める

- `yarn.lock` の見出しにある `is-number@npm:^7.0.0` のような記述子を引き、宣言した範囲に当たる項目だけを `exact` にします（#730）。これまでは名前と版だけで選んでいたので、範囲に合う版が複数あるとすべて候補になりました。Yarn 1 の `yarn.lock` も同じです。
- `catalog:` と `catalog:名前` は `.yarnrc.yml` の `catalog` と `catalogs` から範囲を読みます。そこにない名前と、`{ … }` のように 1 行に並べた書き方は読まず、これまでどおり候補を残します。
- ルートの `resolutions` を当てます。範囲の外の版に固定した依存も lockfile の版に結び付け、理由は `package_instance_from_lockfile_override` です。Yarn 2 以降の鍵は `名前`、`名前@範囲`、`親/名前`、`親/名前@範囲` を読みます。親には `親@workspace:ディレクトリ` の形も使えます。`**/名前` や、範囲に `/` を含む鍵のように Yarn が警告して無視するものは当てません。Yarn 2 と 3 では、`名前@範囲` の範囲が宣言と同じ文字のときだけ当てます。Yarn 1 の `yarn.lock` は、置き換えた範囲も見出しに書くので、npm の `overrides` と同じように、`名前` か `**/` で始まる鍵の値を lockfile の版と比べるだけです。
- `yarn patch` で当てたパッチや、Yarn が `typescript` や `resolve` に自動で当てるパッチがあるときは、パッチ済みの項目だけを指します。相対パスのパッチは、そのパスを書いた `package.json` か `.yarnrc.yml` のディレクトリが lockfile の記録と一致するときだけ当てます。
- 宣言や `resolutions` の範囲を外れた版が書かれた項目は選びません。`file:` と `portal:` のローカルの依存を含む項目は、外部のパッケージの候補にしません。
- `.pnp.data.json` がルートにあるときは、その内容を一覧に使うので、これまでどおり候補から選びます。
- `dependencies` と `devDependencies` の両方に違う範囲で書いた依存は、Yarn 2 以降と同じく `devDependencies` の範囲で引きます。
- `.yarnrc.yml` の変更を Web の設定の変更として扱い、差分スキャンで Web の package をすべて調べ直します。
