# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## Python のマニフェストと入口のファイルを未使用と断定しない

- `cleanup` と `health` は、次のファイルを確度 `probable` の `unused-file` にせず、`entry-point` の理由を付けて `indeterminate` にします（#832）。`cleanup --baseline` の既定の判定の対象から外れます。finding ID は変わりません。
  - `pyproject.toml`、`setup.cfg`、`requirements*.txt`
  - `__init__.py`、`__init__.pyi`、`__main__.py`、`setup.py`
  - `pyproject.toml` の `project.scripts`、`project.gui-scripts`、`project.entry-points`、`tool.poetry.scripts`、`tool.poetry.plugins` が指すファイル。反映するには再スキャンが必要です
  - `conftest.py` と、ワーカーがテストと判定した Python と Go のファイル
- `conftest.py` とテスト以外の上のファイルを追加または削除したとき、`audit` が `public-api-change` を報告するようになります。`package.json` や `Cargo.toml` と同じ扱いです。`project.scripts` などの指定を変えて、指すファイルが増減したときも報告します。
- health analyzer は `1.0.5` です。以前の範囲別チェックポイントは再利用しません。finding の fingerprint が変わるので、`cleanup --baseline` は既存の指摘を `changed` と表示します。以前の版で取った比較元のスナップショットは `audit` で比べられず、`incomparable-contract` になります。比較元を再スキャンし、できたスナップショットを `--base-snapshot` で指定してください。
