# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## Yarn、Bun、npm の古い lockfile にあるパッケージを、解析計画でも外部のパッケージとして扱う

- `yarn.lock`、`bun.lock`、`lockfileVersion` 1 の `package-lock.json` と `npm-shrinkwrap.json` にあるパッケージの import は、その `package.json` が宣言していなくても、`analysis-unit-unknown-dependency` の警告を出しません（#735）。pnpm と、`packages` を持つ npm の lockfile では、これまでも出ませんでした。
- lockfile にない名前と、`workspace:`、`file:`、`link:`、`portal:` のように場所を指す項目の名前は、これまでどおり「不明」にします。
- `yarn.lock` と `bun.lock` は、同じ場所にも、それを含む上の場所にも、npm か pnpm の lockfile がないときだけ使います。あるときの判定は変わりません。読めないか 16 MiB を超えるものは、使わずに計画を続けます。
