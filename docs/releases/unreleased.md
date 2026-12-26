# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## pnpm の別名の依存を、実際のパッケージに結び付ける

- `pnpm-lock.yaml` の importer が `version: semver@6.3.2` のように「名前@版」で記録した依存を、その名前と版のパッケージ `package://pnpm:semver@6.3.2` に `exact` で結び付けます（#718）。`"semver6": "npm:semver@^6.3.0"` や `"@std/path": "jsr:^1.0.8"` のほか、別名を `catalog:` や `overrides` で指定したときも同じです。これまでは `pnpm:semver6@npm:semver@^6.3.0` や `pnpm:vite@catalog:` という、実在しないパッケージを出していました。
- ノードの名前も実際のパッケージの名前です。`package.json` の依存や import に書いた別名は、サイトの `specifier` に残ります。`depgraph dependents package:semver@6.3.2` は、別名で import したファイルも返します。`node_modules` にあるパッケージの版が lockfile の記録と違うとき（URL や名前付きのレジストリで記録した依存を含む）の import は、これまでどおり別名と `node_modules` の版で出します。
- 別名の依存のパッケージのノードが変わるので、そのノードを指す辺の ID も変わります。別名をポリシーのパターンや `package:semver6` のような selector に書いているときは、実際のパッケージの名前に直してください。同じパッケージの版が複数あるときは、`package:semver@6.3.2` のように版も書きます。
- 同じパッケージを `semver` と `semver6` のように複数の名前で宣言しているとき、`unused-dependency` と `test-only-dependency` は、import に書いた名前の依存だけを使用中とします。`package.json` の `imports` を通した `#name` の import は、どの名前か決められないので、そのすべてを使用中とします。
- lockfile に importer の記録がない別名の扱いは変わりません。`npm:kleur@^4` や `jsr:^1.0.8` の範囲も importer の版と照合し、`3.0.3` のように範囲の外の版の記録は `exact` の根拠にしません。
- importer の記録が範囲と食い違うかどうかを調べるとき、`<=2` を `<3.0.0`、`>2` を `>=3.0.0` と読みます。これまでは `<=2` に対する `2.5.0` を古い記録とみなし、使わないことがありました。
