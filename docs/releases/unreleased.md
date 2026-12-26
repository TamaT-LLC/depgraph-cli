# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## ワークスペースの glob を、pnpm と npm と同じ範囲に一致させる

- `pnpm-workspace.yaml` の `packages` と `package.json` の `workspaces` の glob を、pnpm と npm の結果にそろえます（#713）。これまでは次の書き方でパッケージが抜けるか、除外したパッケージが残っていました。
  - `packages/**` は `packages` 自身にも、`packages/**/app` は `packages/app` にも一致します。`!**/test/**` は `packages/lib/test` 自身も除外します。
  - `{packages,plugins}/{app,lib}` のような2組以上の波かっこと、入れ子の波かっこを展開します。`packages/[al]*` のような文字の組も読みます。
  - `packages//*`、`packages/lib/../*`、`!./packages/lib` のようなパスは、整えてから照合します。
  - `*` と `**` は、`.` で始まる名前のディレクトリに一致しません。`packages/.old` のように書けば一致します。
- パッケージマネージャーやその版で意味が違う書き方（`packages/!(b)` などの拡張 glob、`{1..3}`、`[!a]`、`\`）、`../` でワークスペースの外に出るパターン、`{` が32個を超えるか、波かっこの展開で大きくなりすぎるパターンは使いません。新しい診断 `web.workspace_pattern_unsupported` で、ファイルとパターンを示します。そのパターンが選ぶはずだったかもしれないパッケージの結果も、不完全と示します。
- `packages/**` に `packages` 自身を含めるのは pnpm、npm、Bun の動きです。Yarn は含めませんが、depgraph は区別しません。
