# Python 静的解析ワーカー

POSIX 環境で Python 3.11 以降の 3 系を使います。外部パッケージやプロジェクトの仮想環境は不要です。`depgraph scan` は Python のソースや依存宣言を検出すると、実行ファイルに埋め込んだワーカーを `python3 -I -B -S` で起動します。ワーカー単独でも実行できます。

## 使用する標準モジュールと安全な走査

ワーカー本体が直接読み込む標準モジュールは次の9つです。

- `ast`、`tomllib`、`configparser`、`pathlib`、`json`、`hashlib`、`urllib.parse` でソースや依存宣言の解析、パスの処理、NDJSON の生成、ID の計算を行います。
- `sys` で CLI 引数、隔離状態、標準入出力、標準モジュール名の一覧を取得し、バイトコードの書き込みを無効にします。
- `os` で POSIX 環境を確認し、ディレクトリの列挙と安全な入出力を行います。ルート配下では親ディレクトリのファイル記述子と `O_NOFOLLOW` を使い、シンボリックリンクを拒否します。

`setup.py` を含むプロジェクトの Python コードは `ast.parse` で解析し、実行も import もしません。

## 実行

リポジトリのルートから、信頼できる Python で起動します。

```sh
python3 -I workers/python/depgraph_python_worker.py --version
PYTHONDONTWRITEBYTECODE=1 python3 -IB workers/python/depgraph_python_worker.py \
  --root workers/python --scan-id local
```

スキャンの標準出力は protocol v1.0 の NDJSON です。`--version` は他のワーカーと同様にテキストを1行返します。引数やルートが不正な場合は標準エラーに理由を出し、終了コード 2 を返します。

スキャンが終了コード 0 でも、一部の解析を省略した場合があります。末尾の `scan_completed.coverage` で `files_skipped`、`unresolved`、`reasons` を確認してください。リンクの拒否など、ファイルとして受け入れる前の除外は `diagnostic` に記録します。

## `file` ノードの `content_hash`

`file` ノードの `content_hash` は、ファイルの生のバイト列から計算した `sha256:<小文字の16進数64桁>` です。Go、Rust、Web のワーカーと同じ形式で、`depgraph deleted-impact` は Python ファイルの移動と削除をこの値で見分けます。

構文エラーや UTF-8 でないファイルにも付きます。サイズの上限を超えて読み切れなかったファイル（`file_limit`、`byte_limit`）には付きません。ノードの ID には含まれないため、内容を編集しても ID は変わりません。

## 検証

```sh
python3 -I -m unittest discover -s workers/python/tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -IB workers/python/depgraph_python_worker.py \
  --root workers/python --scan-id verify |
  cargo run -p depgraph-protocol --example validate_ndjson -- --safe
```

`-I` は環境変数 `PYTHONDONTWRITEBYTECODE` も無視するため、起動時からバイトコードの書き込みを止めるには `-B` を併用してください。解析範囲、入力上限、ID と未解決サイトの扱いは [設計 ADR](../../docs/40_arch_design/adr-python-static-adapter.md) に記載しています。
