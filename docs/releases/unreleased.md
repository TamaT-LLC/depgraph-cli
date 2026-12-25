# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## go.work の仲間のモジュールを require なしで解決する

- リポジトリ直下の go.work の `use` にあるモジュール同士は、go.mod に `require` がなくても import できます。これまでは `require` がない import と呼び出しをリポジトリの外への依存（`external`）と記録し、`semantic-complete` も付けていました（[#815](https://github.com/TamaT-LLC/depgraph-cli/issues/815)）。今後は仲間のモジュールに `resolved` で結び付けます。
- 直接 import していない仲間のメソッドを、別の仲間が返す値から呼ぶ場合も結び付けます。
- go.work の `use` にないモジュールの扱いは変わりません。
- 別のモジュールの `var _ = register(func() {...})` のような初期化式とその中の関数を、依存する側の解析単位が別の ID で記録し、同じノードが 2 つできていました。`require` があるときも起きていた重複で、今後は 1 つになります。
