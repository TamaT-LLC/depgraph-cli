# 未リリース

v0.7.8 以降の変更と互換性は [v0.8.0 リリースノート](v0.8.0.md) に収録しています。

## `conftest.py` に届いた変更で、その下の Python のテストを選ぶ

- Python のテストは import がなくても `conftest.py` を使うため、`affected-tests` は変更の影響が `conftest.py` に届くと、同じディレクトリとその下のテストをすべて選びます（#833）。グラフの辺だけでは届かないか、`conftest.py` を通るほうが近いテストの `match_reason` は、新しい値の `conftest` です。
- グラフにない `conftest.py` を変更したときは、経路を示せないので、適用範囲のテストを `unmapped_test_files` に入れます。変更していないテストも入るようになります。
- `conftest.py`、`.pyi`、テストもクラスも宣言していない `tests/` 以下の補助モジュール（`__init__.py` を含む）は、実行するテストとして出しません。影響を受けた補助モジュールと、適用範囲に選べるテストのない `conftest.py` は、`run_hints` には入れず、`unmapped_test_files` に入れます。
- テキスト出力の `unmapped test:` は、テストでないファイルも並ぶようになったため `unmapped file:` に変えました。
- `pytest_plugins` など、補わない関係は [CLI リファレンス](../reference/cli-behavior.md)に記載します。
