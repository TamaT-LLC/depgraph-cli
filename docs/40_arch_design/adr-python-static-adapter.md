# ADR　Python のソースを実行せずに依存関係を抽出する

## 決定と範囲

`depgraph-core` は [Python ワーカー](../../workers/python/depgraph_python_worker.py) を実行ファイルに埋め込む。ワーカーは Python のソースと依存宣言を読み、protocol v1.0 のフルスキャンを出力する。POSIX 環境で Python 3.11 以降の 3 系を使う。

## 安全な走査

コアは解析対象の外から `python3` を解決し、ルート外の作業ディレクトリで `-I -B -S` を指定して起動する。環境変数を消去し、`PYTHONDONTWRITEBYTECODE=1` を設定する。`-I` はこの環境変数も無視するため、`-B` でバイトコードの書き込みを止める。`-S` は起動時の `site` の読み込みを防ぐ。解析対象のモジュールを import せず、`setup.py` も他のソースと同じく UTF-8 の文字列として `ast.parse` に渡す。パッケージのインストール、設定に書かれたコマンドの実行、依存先 URL の取得は行わない。

解析とシリアライズには `ast`、`tomllib`、`configparser`、`pathlib`、`json`、`hashlib`、`urllib.parse` を使う。ワーカー全体では、この7つに加えて標準の `sys` と `os` を使う。`sys` から引数、隔離状態、標準入出力、標準モジュール名の一覧を取得し、バイトコードの書き込みを無効にする。`os` はディレクトリの列挙とファイル記述子を使った入出力を担う。

ルートは起動時に実体パスに変換する。配下では開いた親ディレクトリを基準に各要素を `O_NOFOLLOW` で開く。リンクは内部向けも含めて拒否する。通常ファイルだけを読み、FIFO などは除外する。拒否したリンク名は `diagnostic.properties.entry` に記録する。リンクを指す `diagnostic.path` は Rust 側のルート境界検証に抵触し得るため使わない。

| 対象 | 上限と扱い |
| --- | --- |
| ディレクトリ | ルート直下から32階層。除外名はエントリ数に含めない |
| コアと共通の除外名 | `.cache`、`.depgraph`、`.git`、`.hg`、`.next`、`.output`、`.svn`、`.turbo`、`.astro`、`node_modules`、`target` |
| Python の検出と解析で追加する除外名 | `build`、`dist`、`.venv`、`venv`、`.tox`、`__pycache__` |
| コアから渡す一覧 | JSON は64 MiB まで。対象ファイルとその親ディレクトリを重複なく数え、50,000エントリを超えると一覧を拒否する |
| 一覧を指定しない単独実行 | 列挙は全体で50,000エントリまで。途中で上限を超えたディレクトリは `entry_limit` を記録し、その内容を採用しない |
| 入力 | 1ファイル 1 MiB、読み込む内容の合計 64 MiB。UTF-8 の BOM は許容する |
| 抽出結果 | 依存宣言、トップレベル定義、import の合計50,000件。名前や import 指定は1,024文字まで。上限を超えるファイルは解析を省略する。1つの依存に取得元が64件、パッケージの置き場所が64件、`tool.uv.workspace` の `members` と `exclude` が合計1,024件を超えるマニフェストも省略する |
| パッケージ属性の索引 | 抽出結果とは別に、初期化ファイルごとに重複を除いた属性名を全体で50,000件、各1,024文字まで保持する。どちらの上限でも、解析を省略したファイルの属性は登録しない |

コアは他のワーカーと同じプロセス監視を使う。`[scan]` の `worker_timeout_seconds` と `max_worker_memory_bytes` で実行を制限し、標準出力は `max_protocol_bytes`、各行は `max_protocol_line_bytes`、標準エラーの保持量は `max_stderr_bytes` で制限する。

## グラフと精度

- ルート、マニフェストのあるディレクトリ、`__init__.py` または `__init__.pyi` のあるディレクトリを `package_instance` とする。`contains` で親パッケージ、子パッケージ、ファイル、シンボルを結ぶ。構造上の所属にはファイル先頭の位置を使う。
- `pyproject.toml` の `project` と `tool.poetry`、`setup.cfg` の `metadata.name` と `options.install_requires`、requirements ファイルの依存名を読む。依存宣言はパッケージから `external_system` への `depends_on` とする。証拠の範囲はマニフェスト全体で、同じ名前の宣言も出現順で区別する。1つのディレクトリに複数のマニフェストを置けるため、`package_instance` に `manifest_path` は付けず、宣言したマニフェストは証拠のパスで示す。バージョンや環境マーカーは評価せず、別ファイルを参照する `-r` と `-c`、`-e`、URL やパスだけの行、読めない行は `unsupported_requirement` を診断して除外する。
- requirements ファイルとするのは、拡張子が `.txt` か `.in` で、名前が `requirements` で始まるか `-requirements` か `_requirements` で終わるもの、または `requirements/` 直下にあるものとする。直下のものは、そのディレクトリを持つパッケージの宣言として扱う。`constraints` で始まるものは依存を増やさないので、直下にあっても読まない。行は pip と同じく、末尾の `\` でつないでからコメントを除く。`--hash` など依存ごとの指定は無視し、`--index-url`、`--no-index`、`--pre` など依存を表さない全体の指定の行は診断しない。
- extra とグループの依存も `depends_on` として読み、import の照合に使う。読むのは、`project.optional-dependencies`、`dependency-groups`、`tool.poetry.group.<名前>.dependencies`、`tool.poetry.dev-dependencies`、`tool.uv.dev-dependencies`、`setup.cfg` の `options.extras_require` とする。サイトの種別は extra が `package_extra_dependency`、グループが `package_group_dependency` で、証拠の `properties` に `{"scope": "extra", "extra": "<名前>"}` か `{"scope": "group", "group": "<名前>"}` を残す。`include-group` は取り込む先のグループの側で読む。`自分の名前[extra]` は extra をまとめる書き方なので、依存にしない。`build-system.requires`、`tool.pdm.dev-dependencies`、`tool.hatch.envs` は読まない。`project.dynamic` に `dependencies` か `optional-dependencies` があれば `dynamic_dependencies` を診断する。Poetry の表か、`tool.setuptools.dynamic` が指す同じパッケージの requirements ファイルから読めるときは診断しない。
- 取得元がリポジトリの中だと書かれた依存は、`external_system` ではなくその `package_instance` に `resolved` で結ぶ。対象は、`tool.uv.sources` の `workspace` と `path`、`tool.poetry.dependencies` と Poetry のグループの `path`、`名前 @ file:...` とする。`path` と `file:` は `pyproject.toml` か `setup.cfg` のあるディレクトリを指すものだけを受け付ける。`workspace = true` は、`tool.uv.workspace` の `members` に一致し `exclude` に一致しないパッケージとルートのうち、同じ名前のものが1つだけのときに結ぶ。`tool.uv.sources` は同じディレクトリの `setup.cfg` にも、workspace のルートのものは同じ名前の指定を持たないメンバーにも効く。取得元が複数あれば `candidates` として並べる。見つからないもの、ルートの外を指すもの、絶対パスは `local_dependency_not_found` を診断し、ほかに候補がなければ未解決とする。取得元を書いていない依存は、同じ名前のパッケージがリポジトリにあっても `pypi` の外部依存のままにする。`git`、`url`、`index` 、`.whl` や `.tar.gz` などの配布物、`setup.py` だけのディレクトリ、宣言したパッケージ自身を指すものも同じ扱いとする。
- `.py` と `.pyi` のトップレベルの関数、非同期関数、クラスは `symbol` の `symbol_kind` を `function` または `class` とする。位置は AST の定義本体に従い、行と UTF-8 バイト列の列番号は1始まり、終端は範囲外とする。`test_*`、`*_test` のファイル名（拡張子を除く）と `tests/` 配下には `file.properties.test=true` を付ける。
- `pyproject.toml` の `project.scripts`、`project.gui-scripts`、`project.entry-points`、`tool.poetry.scripts`、`tool.poetry.plugins` が指すファイルには `file.properties.entry_point=true` を付ける。`モジュール:属性` のモジュールを、マニフェストのあるディレクトリとその `src/`、設定した置き場所のすべてを基準に探す。複数にあれば、どれをビルドが使うか決められないのですべてに付ける。Poetry の `type = "file"` の `reference` は、マニフェストのあるディレクトリからの相対パスとして読む。見つからない指定は無視する。`setup.cfg` と `setup.py` のエントリポイントは読まない。
- 絶対 import は、`pyproject.toml` か `setup.cfg` のあるディレクトリとスキャンのルートをそれぞれ1つのプロジェクトとし、プロジェクトのディレクトリと直下の `src/` を起点に探す。同じ名前は、`src/` の中のファイルからは `src/`、ほかのファイルからは前者を優先する。設定した置き場所は、そのどちらよりも優先する。`app.config` の `app` は、`app.py` のような単独のファイルには結ばない。道具の設定だけを書いたファイルは、`setup.py` が隣にない限りプロジェクトに数えない。`src.settings` のように `src` を名前に含む書き方でも引ける。`from a import b` は `a.b` を優先し、見つからなければ `a` に結ぶ。同じ場所を表すファイルは `__init__.py`、`__init__.pyi`、`.py`、`.pyi` の順に選ぶ。`..py` のように識別子にならない名前のファイルは解析するが、import からは引けない。
- パッケージの置き場所の設定も起点に加える。読むのは、uv の `tool.uv.build-backend.module-root`、setuptools の `tool.setuptools.package-dir` と `tool.setuptools.packages.find.where`（`setup.cfg` の `package_dir` と `where` も同じ）、Hatch の `packages` と `sources`（`tool.hatch.build.targets.wheel` にあればそれ、なければ `tool.hatch.build`）、Poetry の `packages` の `from`（`format` が `wheel` を含むもの）、PDM の `tool.pdm.build.package-dir`、maturin の `tool.maturin.python-source` とする。`"acme.plug" = "vendor/plugin"` のように名前を付け替える指定、想定と違う型、スキャンのルートの外は `unsupported_source_root` を診断し、その指定だけを除く。`setup.cfg` の `where` は setuptools と同じく最初の要素だけを使う。`setup.py` の `package_dir` は読まない。
- 探す順は、import を書いたファイルの最寄りのプロジェクト、宣言した依存のうちリポジトリ内のパッケージに結んだもの、ルートのプロジェクトとする。先頭の名前の通常のパッケージかモジュールは、初期化ファイルのない名前空間パッケージより優先し、ほかのプロジェクトにある同じ名前とは合わせない。ルートは、先頭の名前が自分のプロジェクトにも依存先にもないときだけ探す。標準モジュールと同じ名前は、プロジェクト直下に通常のパッケージかモジュールがあるときだけローカルに結ぶ。どれにも当たらなければ、ほかのプロジェクトに同じ名前があっても結ばない。
- 依存先は、`src/` か設定した置き場所にある名前ならその中だけから、なければディレクトリ直下から探す。直下の `tests/`、`docs/`、`conftest.py` など、配布物に入らないのが普通のものは、依存先の名前と同じでない限り引かない。複数の依存先で見つかるか、依存の取得元に外部の候補もあれば `candidates` とする。候補が64件を超えれば結ばない。
- 相対 import は、書かれたファイルのディレクトリから先頭の `.` の数で決まる階層を上がり、`<パス>/__init__.py`、`<パス>/__init__.pyi`、`<パス>.py`、`<パス>.pyi` の順に探す。上のディレクトリの名前は結果に影響しないので、`my-plugin/` や `foo-stubs/` の中、ルートや `src/` の直下でも使える。スキャンのルートより上を指す場合は未解決とする。
- `from . import b` では子モジュールを優先する。子がなく、`__init__.py` または `__init__.pyi` の直下に名前 `b` の単純代入、型注釈、関数・クラス定義、明示的な import があれば、その初期化ファイルに結ぶ。初期化ファイル自身の同名の `from . import b` は属性の存在を示す根拠から除く。どちらも確認できない場合は未解決とする。条件分岐内の定義や動的な属性生成は追跡しない。
- ローカルに一致すれば `resolved` とする。絶対 import の先頭名が標準モジュール名、または最寄りのマニフェスト群の依存名と一致すれば `external` とする。リポジトリ内のパッケージに結んだ依存の名前と一致すれば、依存宣言と同じ対象と状態にする。配布名と import 名を照合するときは小文字化し、連続するピリオド、ハイフン、下線をハイフン1個にまとめる。両端の区切りは残すため、`_requests` と `requests_` は `requests` に一致しない。配布名と import 名が異なる場合の対応表や、実行時の検索パス変更は扱わない。
- `importlib.import_module` と `__import__` の直接呼び出しで文字列リテラルを解決する。前者はリテラルのパッケージを伴う相対指定にも対応する。非リテラルなど対象を確定できない呼び出しには `dynamic_import` 診断を付ける。別名の追跡や変数の評価は行わない。

依存の精度は静的な推定を表す `heuristic`、所属関係は `exact`、いずれも `phase=source` とする。分岐条件を評価せず全出現を拾う。各 import には `dependency_site` と同じ証拠を持つ `imports` 辺が1本ある。外部の端点は `external_system`、未解決の端点は `unknown_target` とし、未解決サイトには理由を付ける。

## ID と完了条件

`stable_id_from_value` と同じく、オブジェクトのキーを再帰的にソートし、配列順を保った空白なしの UTF-8 JSON を SHA-256 でハッシュする。ID は `<namespace>:sha256:<小文字16進数>` で、絶対ルートとスキャン ID を含めない。

- プロファイルは言語と解決方式、通常ノードは言語と locator、シンボルは `canonical_identity` を入力とする。名前付き定義の `resolver_identity` は相対パス、名前、同名定義の出現順から作る。
- サイトはソース、プロファイル、種別、指定名、相対パス、位置、出現番号を使う。辺は種別、両端、プロファイル、該当する場合はサイト ID を使う。診断は ID を除いた診断内容を使う。

`scan_started`、`profile_declared` の後にノード、サイト、辺、診断と `file_completed` を出す。証拠はサイトと辺に埋め込む。構文エラーはファイル単位で診断し、`files_skipped` と `unsupported_syntax` に加算して続行する。`profile_completed` と `scan_completed` に同じ集計を載せる。診断がなければ `syntax-complete` とし、未解決数は別に集計する。意味解析の完全性は宣言しない。

## コアへの統合

`worker::detect_adapters` はリポジトリのファイル一覧を調べる。`.py`、`.pyi`、`pyproject.toml`、`setup.cfg`、名前で分かる requirements ファイルのいずれかが上記の除外ディレクトリの外にあれば `worker::repository::AdapterKind::Python` を選ぶ。要件を書いた文書を置くこともあるので、`requirements/` にあることだけでは選ばない。該当しないスキャンでは Python のバージョン確認も解析も行わない。

分割計画が扱う `worker::AdapterKind` は Rust、Go、Web の3種類を維持する。Python は他言語の処理後に `python:repository` の1単位で起動し、`--root`、`--scan-id`、`--inventory-file` を渡す。コアは検出に使った一覧から Python の入力だけを抽出し、`depgraph-repository-file-inventory-v1` 形式で渡す。ワーカーは一覧にないファイルを探索しない。絶対パス、空のパス要素、`.`、`..`、バックスラッシュ、NUL を含むパスは拒否する。

スナップショット全体のキャッシュキーは、上記の Python 入力を含むファイルの内容、ワーカーのソースのハッシュとバージョン応答、`python3` の実行ファイルのハッシュとバージョンを反映する。解析前後で照合し、実行環境を確認できなければキャッシュを使わない。Go や Web のワーカーが `analysis-source-batch-v1` に対応している場合は従来どおり解析単位ごとに再利用を判定する。Python の解析単位の分割、差分実行、チェックポイント再利用には対応しない。

既定では埋め込んだソースを `-c` で渡す。この起動方法に限り、起動済みの実行ファイルがスキャンルート内にあっても許可する。`python3` は引き続きルート外から選ぶ。開発時は `DEPGRAPH_PYTHON_WORKER` でルート外のスクリプトを指定できる。配布マニフェストがある場合は既存の検証を通し、上書きを使わない。コアはプロセスの終了状態と、イベントのスキャン ID、アダプタ名、ルート、安全モードを検査する。異常終了やプロトコル違反のある試行を成功として昇格させない。構文エラーはワーカーが診断とカバレッジに記録し、通常スキャンでは他のファイルのグラフを保存する。

通常の混在スキャンで Python の実行環境や指定ワーカーが見つからない場合は、`python-worker-unavailable` の警告を残して他言語の解析を続ける。他言語の解析が成功して Python ワーカーだけが異常終了した場合は、Python の出力を破棄し、`python-worker-failed` の警告と他言語の結果を保存する。どちらの場合もスナップショット全体をキャッシュに保存しない。Python だけのスキャンと厳格モードでは起動失敗や異常終了を `worker-failure` として扱う。安全ポリシー違反は警告に降格しない。

`doctor` は `toolchains` の `python3` にインタープリタのバージョン、`python-worker` にワーカーのプロトコル確認結果を載せる。確認に失敗した項目は `unavailable` になる。`AgentDoctor` の `workers` は最大3件のため既存の3言語を維持する。

## 検証

- `python3 -I -m unittest discover -s workers/python/tests -v` でワーカー単体の抽出結果、生成物の除外、一覧のパス検証を確認する。
- `cargo test -p depgraph-core --test python_adapter_e2e` で、検出、SQLite への保存、`impact` と `why` の依存経路、プロジェクトコードの非実行、環境診断、起動時の安全境界、混在時の部分的な失敗、キャッシュの再利用と無効化を確認する。
