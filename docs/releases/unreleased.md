# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## コメントに書いた型の依存 (#753)

- JavaScript のファイルの JSDoc に書いた `@import` (`/** @import { T } from "./a.js" */`) と、ファイルの先頭の `/// <reference path="./globals.d.ts" />` を、型だけの依存 (`type_only`) としてファイル間の辺に出します。これまではどちらの辺も出ず、参照先が `dependents` に出ませんでした。
- 参照先が見つからない `/// <reference path>` は、未解決 (`relative_target_not_found`) に数えます。`./` で始まらない path も、書いたファイルからの相対で探し、指定子には `./` を付けて記録します。path は1つのファイルの名前なので、import のように `.js` を `.ts` へ読み替えたり、フォルダーの `index` を探したりしません。
- `/// <reference types>` と `/// <reference lib>` は、これまでどおり依存に出しません。
