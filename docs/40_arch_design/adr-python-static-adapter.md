# ADR　Python のソースを実行せずに依存関係を抽出する

## 決定と範囲

第1段階では [独立ワーカー](../../workers/python/README.md) が Python のソースと依存宣言を読み、protocol v1.0 のフルスキャンを出力する。Python 3.11 以降の POSIX 環境を対象とする。コアへの登録と配布は次段階で扱う。

## 安全な走査

信頼できる Python を `-I` で起動する。解析対象のモジュールを import せず、`setup.py` も他のソースと同じく UTF-8 の文字列として `ast.parse` に渡す。パッケージのインストール、設定に書かれたコマンドの実行、依存先 URL の取得は行わない。

解析とシリアライズには `ast`、`tomllib`、`configparser`、`pathlib`、`json`、`hashlib` を使う。ワーカー全体では、この6つに加えて標準の `sys` と `os` を使う。`sys` から引数、隔離状態、標準入出力、標準モジュール名の一覧を取得し、バイトコードの書き込みを無効にする。`os` はディレクトリの列挙とファイル記述子を使った入出力を担う。

ルートは起動時に実体パスに変換する。配下では開いた親ディレクトリを基準に各要素を `O_NOFOLLOW` で開く。リンクは内部向けも含めて拒否する。通常ファイルだけを読み、FIFO などは除外する。拒否したリンク名は `diagnostic.properties.entry` に記録する。リンクを指す `diagnostic.path` は Rust 側のルート境界検証に抵触し得るため使わない。

| 対象 | 上限と扱い |
| --- | --- |
| ディレクトリ | ルート直下から32階層。全体で50,000エントリ。列挙途中に上限を超えたディレクトリの内容は採用しない |
| 除外名 | `.git`、`.venv`、`venv`、`.tox`、`__pycache__`、`node_modules` |
| 入力 | 1ファイル 1 MiB、読み込む内容の合計 64 MiB。UTF-8 の BOM は許容する |
| 抽出結果 | 依存宣言、トップレベル定義、import の合計50,000件。名前や import 指定は1,024文字まで。上限を超えるファイルは解析を省略する |

これらの上限はプロセス全体のメモリや時間を保証しない。次段階の起動側でも実行時間と出力量を制限する。

## グラフと精度

- ルート、マニフェストのあるディレクトリ、`__init__.py` または `__init__.pyi` のあるディレクトリを `package_instance` とする。`contains` で親パッケージ、子パッケージ、ファイル、シンボルを結ぶ。構造上の所属にはファイル先頭の位置を使う。
- `pyproject.toml` の `project` と `tool.poetry`、`setup.cfg` の `metadata.name` と `options.install_requires`、`requirements*.txt` の依存名を読む。依存宣言はパッケージから `external_system` への `depends_on` とする。証拠の範囲はマニフェスト全体で、同じ名前の宣言も出現順で区別する。バージョンや環境マーカーは評価せず、別ファイルを参照する `-r` などは診断して除外する。
- `.py` と `.pyi` のトップレベルの関数、非同期関数、クラスは `symbol` の `symbol_kind` を `function` または `class` とする。位置は AST の定義本体に従い、行と UTF-8 バイト列の列番号は1始まり、終端は範囲外とする。`test_*`、`*_test` のファイル名（拡張子を除く）と `tests/` 配下には `file.properties.test=true` を付ける。
- モジュール索引はルート相対パスから先頭の `src/`、拡張子、末尾の `__init__` を取り除いて作る。同名なら相対パスのソート順で最初のファイルを採用する。相対 import は現在のパッケージを基準にする。`from a import b` は `a.b` を優先し、見つからなければ `a` に結ぶ。
- `from . import b` では子モジュールを優先する。子がなく、`__init__.py` または `__init__.pyi` の直下に名前 `b` の単純代入、型注釈、関数・クラス定義、明示的な import があれば、その初期化ファイルに結ぶ。初期化ファイル自身の同名の `from . import b` は属性の存在を示す根拠から除く。どちらも確認できない場合は未解決とする。条件分岐内の定義や動的な属性生成は追跡しない。
- ローカルに一致すれば `resolved` とする。絶対 import の先頭名が標準モジュール名、または最寄りのマニフェスト群の依存名と一致すれば `external` とする。配布名は小文字化し、連続するピリオド、ハイフン、下線をハイフン1個にまとめる。配布名と import 名が異なる場合の対応表や、実行時の検索パス変更は扱わない。
- `importlib.import_module` と `__import__` の直接呼び出しで文字列リテラルを解決する。前者はリテラルのパッケージを伴う相対指定にも対応する。非リテラルなど対象を確定できない呼び出しには `dynamic_import` 診断を付ける。別名の追跡や変数の評価は行わない。

依存の精度は静的な推定を表す `heuristic`、所属関係は `exact`、いずれも `phase=source` とする。分岐条件を評価せず全出現を拾う。各 import には `dependency_site` と同じ証拠を持つ `imports` 辺が1本ある。外部の端点は `external_system`、未解決の端点は `unknown_target` とし、未解決サイトには理由を付ける。

## ID と完了条件

`stable_id_from_value` と同じく、オブジェクトのキーを再帰的にソートし、配列順を保った空白なしの UTF-8 JSON を SHA-256 でハッシュする。ID は `<namespace>:sha256:<小文字16進数>` で、絶対ルートとスキャン ID を含めない。

- プロファイルは言語と解決方式、通常ノードは言語と locator、シンボルは `canonical_identity` を入力とする。名前付き定義の `resolver_identity` は相対パス、名前、同名定義の出現順から作る。
- サイトはソース、プロファイル、種別、指定名、相対パス、位置、出現番号を使う。辺は種別、両端、プロファイル、該当する場合はサイト ID を使う。診断は ID を除いた診断内容を使う。

`scan_started`、`profile_declared` の後にノード、サイト、辺、診断と `file_completed` を出す。証拠はサイトと辺に埋め込む。構文エラーはファイル単位で診断し、`files_skipped` と `unsupported_syntax` に加算して続行する。`profile_completed` と `scan_completed` に同じ集計を載せる。診断がなければ `syntax-complete` とし、未解決数は別に集計する。意味解析の完全性は宣言しない。

## 次段階のコア統合契約

単体テスト（`python3 -I -m unittest discover -s workers/python/tests -v`）と実出力の検証（`cargo run -p depgraph-protocol --example validate_ndjson -- --safe`）は、次段階の `depgraph-core` 統合（Part 2）で CI に組み込む。

次段階で `AdapterKind::Python` から信頼済みのインタープリタを `-IB`、`PYTHONDONTWRITEBYTECODE=1` で起動し、`--root` と `--scan-id` を渡す。コアでは終了コード、要求した ID、`adapter=python` を確認し、標準出力を `validate_safe_ndjson` に渡す。途中終了や検証失敗を成功として保存しない。部分結果では診断とカバレッジを保持し、テスト選択にはファイルの `test` 属性と `imports` の逆方向の到達関係を利用する。
