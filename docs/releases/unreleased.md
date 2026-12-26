# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## `import.defer()` と `import.source()` をモジュールの読み込みとして扱う

- `import.defer("./x")` と `import.source("./x")` を、`import("./x")` と同じ `lazy_imports` の辺にします（#739）。リテラルでない引数は、`import()` と同じく未解決として残します。
- これまでは `import.defer()` が 1 か所あるだけで、同梱の TypeScript が異常終了し、すべてのファイルの意味解析の辺を失っていました。今後は残ります。
