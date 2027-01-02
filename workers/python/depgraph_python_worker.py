#!/usr/bin/env -S python3 -IB
"""depgraph protocol v1.0 用の Python ソース解析。"""

import sys

if __name__ == "__main__" and not sys.flags.isolated:
    raise SystemExit("python3 -I を指定してください。")
sys.dont_write_bytecode = True

import ast
import configparser
import hashlib
import json
from pathlib import PurePosixPath
import tomllib


VERSION = "0.1.0"
SOURCE = (".py", ".pyi")
# repository_inventory::GENERATED_DIRECTORIES と Python 固有の生成物・仮想環境。
EXCLUDED = {".cache", ".depgraph", ".git", ".hg", ".next", ".output", ".svn",
            ".turbo", ".astro", "node_modules", "target", "dist", "build",
            ".venv", "venv", ".tox", "__pycache__"}
INVENTORY_VERSION = "depgraph-repository-file-inventory-v1"
MAX_ENTRIES = 50_000
MAX_DEPTH = 32
MAX_FILE = 1 << 20
MAX_TOTAL = 64 << 20
MAX_FACTS = 50_000
ALWAYS = {"op": "all", "conditions": []}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def stable_id(namespace, value):
    return namespace + ":sha256:" + hashlib.sha256(canonical(value)).hexdigest()


PROFILE = {"language": "python", "properties": {"module_resolution": "static-safe"}}
PROFILE_ID = stable_id("profile", PROFILE)


def content_hash(raw):
    # 他のワーカーと同じく、復号や改行の正規化をする前のバイト列から計算する。
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def span(node):
    # AST の列は UTF-8 バイト数。終端は範囲に含めない。
    return dict(start_line=node.lineno, start_column=node.col_offset + 1,
                end_line=node.end_lineno, end_column=node.end_col_offset + 1)


def file_span(text):
    return dict(start_line=1, start_column=1, end_line=text.count("\n") + 1,
                end_column=len(text.rpartition("\n")[2].encode()) + 1)


def distribution_name(value):
    """バージョン、extras、URL、マーカーはグラフに取り込まない。"""
    if not isinstance(value, str):
        raise ValueError
    value = value.strip()
    for i, char in enumerate(value):
        if not (char.isascii() and (char.isalnum() or char in "._-")):
            if char not in " \t[(@=<>!~;":
                return None
            value = value[:i]
            break
    if not value or not value[0].isalnum() or not value[-1].isalnum():
        return None
    return value


def normalized(name):
    result = []
    for char in name.lower():
        if char in "._-":
            if not result or result[-1] != "-":
                result.append("-")
        else:
            result.append(char)
    return "".join(result)


def table(value, *keys):
    """入れ子のテーブルを読む。途中がテーブルでなければ空とみなす。"""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def entry_paths(data):
    """宣言されたエントリポイントを探す場所ごとに、ファイルの候補をマニフェストからの相対パスで優先順に返す。"""
    groups = [table(data, "project", "scripts"), table(data, "project", "gui-scripts"),
              table(data, "tool", "poetry", "scripts"),
              *(table(group) for groups in (table(data, "project", "entry-points"),
                                            table(data, "tool", "poetry", "plugins"))
                for group in groups.values())]
    for reference in (value for group in groups for value in group.values()):
        is_file = False
        if isinstance(reference, dict):
            is_file = reference.get("type") == "file"
            reference = reference.get("reference", reference.get("callable"))
        if not isinstance(reference, str):
            continue
        if is_file:
            yield (reference,)
            continue
        parts = reference.partition(":")[0].partition("[")[0].strip().split(".")
        if all(part.isidentifier() for part in parts):
            module = "/".join(parts)
            # どちらの配置をビルドが使うかは分からないので、別々に探す。
            for base in ("src/", ""):
                yield f"{base}{module}/__init__.py", f"{base}{module}.py"


def manifest(filename, text):
    name = None
    entries = []
    if filename == "pyproject.toml":
        data = tomllib.loads(text)
        project = data.get("project", {})
        poetry = data.get("tool", {}).get("poetry", {})
        name = project.get("name") or poetry.get("name")
        requirements = project.get("dependencies", [])
        if not isinstance(requirements, list):
            raise ValueError
        requirements.extend(key for key in poetry.get("dependencies", {}).keys()
                            if key.lower() != "python")
        entries = sorted(set(entry_paths(data)))
    elif filename == "setup.cfg":
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read_string(text)
        name = cfg.get("metadata", "name", fallback=None)
        requirements = cfg.get("options", "install_requires", fallback="").splitlines()
    else:
        requirements = text.splitlines()
    dependencies = []
    unsupported = False
    for item in requirements:
        if not isinstance(item, str):
            raise ValueError
        if not item.strip() or item.lstrip().startswith("#"):
            continue
        dependency = distribution_name(item)
        if dependency:
            dependencies.append(dependency)
        else:
            unsupported = True
    if name is not None and (not isinstance(name, str) or distribution_name(name) != name):
        raise ValueError
    return name, dependencies, entries, unsupported


def module_parts(path):
    # 「..py」の拡張子を除いた「.」をパスとして解釈し直さない。
    parts = (*path.parts[:-1], path.stem)
    if parts[0] == "src" and len(parts) > 1:
        parts = parts[1:]
    return parts[:-1] if parts[-1] == "__init__" else parts


def literal_argument(call, index, keyword):
    arg = call.args[index] if len(call.args) > index else next(
        (kw.value for kw in call.keywords if kw.arg == keyword), None)
    return arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else None


def dynamic_module(call, library):
    name = literal_argument(call, 0, "name")
    if not name:
        return None
    if library and name.startswith("."):
        package = literal_argument(call, 1, "package")
        if not package:
            return None
        parts = package.split(".")
        suffix = name.lstrip(".")
        level = len(name) - len(suffix)
        if level > len(parts):
            return None
        prefix = ".".join(parts[:len(parts) - level + 1])
        name = prefix + "." + suffix if suffix else prefix
    if not library and (len(call.args) > 4 or any(k.arg == "level" for k in call.keywords)):
        return None
    return name if all(part.isidentifier() for part in name.split(".")) else None


def imports(tree):
    """(種別, 表記, 相対 import の階層, モジュール名, from の対象, 位置) を出現ごとに返す。"""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield "import", alias.name, 0, alias.name, None, span(alias)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            prefix = "." * node.level + base
            for alias in node.names:
                spec = prefix + ("." if node.module else "") + alias.name
                yield "from_import", spec, node.level, base, alias.name, span(alias)
        elif isinstance(node, ast.Call):
            fn = node.func
            builtin = isinstance(fn, ast.Name) and fn.id == "__import__"
            library = (isinstance(fn, ast.Attribute) and fn.attr == "import_module"
                       and isinstance(fn.value, ast.Name) and fn.value.id == "importlib")
            if not (builtin or library):
                continue
            name = dynamic_module(node, library)
            yield "dynamic_import", name or "<dynamic>", 0, name, None, span(node)


class Stream:
    def __init__(self, scan_id, output, stdlib):
        self.stdlib = stdlib
        self.output = output
        self.scan_id = scan_id
        self.seq = 0
        self.nodes = set()
        self.reasons = set()
        self.counts = dict(profiles=1, files_discovered=0, files_analyzed=0,
                           files_skipped=0, dependency_sites=0, resolved=0, candidates=0,
                           external=0, unresolved=0, unsupported_syntax=0,
                           project_code_executed=False)

    def emit(self, event, **payload):
        self.seq += 1
        self.output.write(canonical(dict(protocol_version="1.0", adapter="python",
                                         adapter_version=VERSION, scan_id=self.scan_id,
                                         seq=self.seq, event=event, **payload)) + b"\n")

    def diagnostic(self, code, message, path=None, **fields):
        self.reasons.add(code)
        if path is not None:
            fields["path"] = str(path)
        data = dict(code=code, message=message, severity="warning",
                    profile_id=PROFILE_ID, **fields)
        self.emit("diagnostic", diagnostic=dict(id=stable_id("diagnostic", data), **data))

    def node(self, kind, locator, name, **properties):
        identity = properties.get("canonical_identity", {"language": "python", "locator": locator})
        key = stable_id(kind, identity)
        if key not in self.nodes:
            self.nodes.add(key)
            self.emit("node_upsert", node=dict(id=key, kind=kind, locator=locator,
                      display_name=name, properties=dict(language="python",
                                                         profile_id=PROFILE_ID, **properties)))
        return key

    def relation(self, source, target, kind, path, position, *, status="resolved",
                 occurrence=None, reason=None):
        evidence = dict(kind="source", extractor="depgraph-python-worker",
                        extractor_version=VERSION, path=str(path), **position)
        common = dict(source=source, profile_id=PROFILE_ID, condition=ALWAYS,
                      resolution_status=status, precision="heuristic" if occurrence else "exact",
                      evidence=[evidence])
        link = dict(kind=kind, source=source, target=target, profile_id=PROFILE_ID)
        if occurrence:
            site_kind, spec, ordinal = occurrence
            identity = dict(source=source, profile_id=PROFILE_ID, kind=site_kind,
                            specifier=spec, path=str(path), span=position, ordinal=ordinal)
            site_id = stable_id("site", identity)
            site = dict(id=site_id, kind=site_kind, specifier=spec, target_ids=[target], **common)
            if reason:
                site["reason"] = reason
            self.emit("dependency_site", site=site)
            self.counts["dependency_sites"] += 1
            self.counts[status] += 1
            link["site_id"] = site_id
            common["site_id"] = site_id
        self.emit("edge_upsert", edge=dict(id=stable_id("edge", link), kind=kind,
                  target=target, phase="source", generated=False, **common))

    def completed(self, path, sites, error=None):
        self.counts["files_discovered"] += 1
        self.counts["files_skipped" if error else "files_analyzed"] += 1
        self.emit("file_completed", path=str(path), discovered_sites=sites,
                  emitted_sites=sites, skipped_sites=0, skipped=bool(error),
                  **({"reason": error} if error else {}))

    def finish(self):
        coverage = dict(**self.counts, reasons=sorted(self.reasons),
                        completeness=[] if self.reasons else ["syntax-complete"])
        self.emit("profile_completed", profile_id=PROFILE_ID, coverage=coverage)
        self.emit("scan_completed", coverage=coverage)


def nearest(path, mapping):
    return next(parent for parent in path.parents if parent in mapping)


def package_attributes(tree):
    """初期化ファイルの直下で定義または再公開された名前を集める。"""
    for item in tree.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield item.name
        elif isinstance(item, (ast.Import, ast.ImportFrom)):
            for alias in item.names:
                # 同じパッケージへの問い合わせ自体を、属性が存在する根拠にしない。
                if (isinstance(item, ast.ImportFrom) and item.level == 1 and item.module is None
                        and alias.asname in (None, alias.name)):
                    continue
                if alias.name != "*":
                    yield alias.asname or alias.name.partition(".")[0]
        elif isinstance(item, (ast.Assign, ast.AnnAssign)):
            targets = item.targets if isinstance(item, ast.Assign) else [item.target]
            yield from (target.id for target in targets if isinstance(target, ast.Name))


class Graph:
    def __init__(self, stream):
        self.stream = stream
        self.files = {}
        self.modules = {}
        # 拡張子を除いたパスの要素から引く。パッケージはディレクトリからも引ける。
        self.locations = {}
        self.attributes = {}
        self.packages = {}
        self.dependencies = {}
        self.remaining = MAX_FACTS
        self.remaining_attributes = MAX_FACTS

    def external(self, name, ecosystem):
        return self.stream.node("external_system", f"{ecosystem}://{name}", name,
                                ecosystem=ecosystem)

    def index(self, files, manifests):
        root = PurePosixPath(".")
        anchors = {root: min(files)}
        names = {}
        entry_files = set()
        self.dependencies[root] = {}
        for path in sorted(files):
            if path in manifests:
                anchors.setdefault(path.parent, path)
                name, deps, entries = manifests[path]
                if name:
                    names.setdefault(path.parent, name)
                declared = self.dependencies.setdefault(path.parent, {})
                for dep in deps:
                    declared[normalized(dep)] = self.external(normalized(dep), "pypi")
                for entry in entries:
                    found = [target for candidate in entry
                             if (target := path.parent / candidate) in files]
                    entry_files.update(found[:1])
            elif path.name in ("__init__.py", "__init__.pyi"):
                anchors[path.parent] = path
        # パスの辞書順に依存せず、ルートから親、子の順で登録する。
        for directory in sorted(anchors, key=lambda p: (len(p.parts), p)):
            anchor = anchors[directory]
            locator = f"package://python/{directory}"
            name = names.get(directory, directory.name or ".")
            package = self.stream.node("package_instance", locator, name,
                                       package_locator=locator, path=str(directory))
            self.packages[directory] = package
            if directory != root:
                owner = self.packages[nearest(directory, self.packages)]
                self.stream.relation(owner, package, "contains", anchor, file_span(""))
        for path in sorted(files):
            directory = nearest(path, self.packages)
            owner = self.packages[directory]
            source = path.name.endswith(SOURCE)
            test = source and ("tests" in path.parts[:-1] or path.stem.startswith("test_")
                               or path.stem.endswith("_test"))
            digest = files[path][2]
            key = self.stream.node("file", f"file://{path}", str(path), path=str(path),
                                   package_id=owner, package_locator=f"package://python/{directory}",
                                   test=test, **({"entry_point": True} if path in entry_files else {}),
                                   **({"content_hash": digest} if digest else {}))
            self.files[path] = key
            self.stream.relation(owner, key, "contains", path, file_span(""))
            if source:
                parts = module_parts(path)
                if parts and all(part.isidentifier() for part in parts):
                    self.modules.setdefault(".".join(parts), key)
        # 同じ場所を表すファイルは、パッケージ、.py、.pyi の順に選ぶ。
        for path in sorted(self.files, key=lambda p: (p.stem != "__init__", p.suffix)):
            if path.name.endswith(SOURCE):
                parts = (*path.parts[:-1], path.stem)
                self.locations.setdefault(parts, self.files[path])
                if path.stem == "__init__":
                    self.locations.setdefault(parts[:-1], self.files[path])

    def resolve_relative(self, directory, base, member):
        """import したファイルからの位置で決まるので、上のディレクトリの名前は関係しない。"""
        module = (*directory.parts, *(base.split(".") if base else ()))
        if (*module, member) in self.locations:
            return self.locations[*module, member]
        target = self.locations.get(module)
        # 「from . import 名前」は、初期化ファイルにその名前があるときだけ結ぶ。
        if base or member == "*" or member in self.attributes.get(target, ()):
            return target
        return None

    def resolve(self, path, spec, level, base, member):
        if level:
            # parents の末尾はスキャンのルートを表す「.」。それより上は探さない。
            target = (self.resolve_relative(path.parents[level - 1], base, member)
                      if level <= len(path.parents) else None)
            if target:
                return target, "resolved"
        elif base:
            if member and f"{base}.{member}" in self.modules:
                return self.modules[f"{base}.{member}"], "resolved"
            if base in self.modules:
                return self.modules[base], "resolved"
            top = base.partition(".")[0]
            if top in self.stream.stdlib:
                return self.external(top, "stdlib"), "external"
            declared = self.dependencies[nearest(path, self.dependencies)]
            if normalized(top) in declared:
                return declared[normalized(top)], "external"
        return self.stream.node("unknown_target", "unknown://python/" + spec, spec), "unresolved"

    def collect(self, path, tree):
        """ファイル全体が上限に収まる場合だけ属性を登録する。AST は保持しない。"""
        symbols = []
        for item in tree.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if len(item.name) > 1024 or len(symbols) >= self.remaining:
                    return None
                kind = "class" if isinstance(item, ast.ClassDef) else "function"
                symbols.append((item.name, kind, span(item)))
        occurrences = []
        for item in imports(tree):
            if len(item[1]) > 1024 or len(occurrences) + len(symbols) >= self.remaining:
                return None
            occurrences.append(item)
        if path.name in ("__init__.py", "__init__.pyi"):
            names = set()
            for name in package_attributes(tree):
                names.add(name)
                if len(name) > 1024 or len(names) > self.remaining_attributes:
                    return None
            self.attributes[self.files[path]] = names
            self.remaining_attributes -= len(names)
        self.remaining -= len(symbols) + len(occurrences)
        return symbols, occurrences

    def emit_source(self, path, symbols, occurrences):
        source = self.files[path]
        locator = f"package://python/{nearest(path, self.packages)}"
        seen = {}
        for name, kind, position in symbols:
            index = seen.get(name, 0)
            seen[name] = index + 1
            resolver = f"{path}#{name}:{index}"
            identity = dict(language="python", package_locator=locator, symbol_kind=kind,
                            identity_kind="named", resolver_identity=resolver)
            symbol = self.stream.node("symbol", "symbol://python/" + resolver, name,
                                      canonical_identity=identity, symbol_kind=kind,
                                      package_locator=locator, path=str(path), **position)
            self.stream.relation(source, symbol, "contains", path, position)
        duplicates = {}
        for kind, spec, level, base, member, position in occurrences:
            anchor = (kind, spec, tuple(position.values()))
            ordinal = duplicates.get(anchor, 0)
            duplicates[anchor] = ordinal + 1
            target, status = self.resolve(path, spec, level, base, member)
            reason = None
            if status == "unresolved":
                reason = "module_not_found"
                if kind == "dynamic_import" and not base:
                    reason = "dynamic_import"
                    self.stream.diagnostic(reason, "動的 import の対象を特定できません。", path, **position)
            self.stream.relation(source, target, "imports", path, position, status=status,
                                 occurrence=(kind, spec, ordinal), reason=reason)


def parse_source(text):
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, OverflowError, MemoryError):
        return None


def scan(stream, files):
    graph = Graph(stream)
    manifests = {}
    errors = {}
    for path, (text, error, _) in sorted(files.items()):
        if error:
            errors[path] = error
        elif not path.name.endswith(SOURCE):
            try:
                name, deps, entries, unsupported = manifest(path.name, text)
            except (ValueError, AttributeError, TypeError, RecursionError, configparser.Error):
                errors[path] = "invalid_manifest"
                continue
            if (len(deps) > graph.remaining or len(name or "") > 1024
                    or any(len(dep) > 1024 for dep in deps)):
                errors[path] = "fact_limit"
                continue
            if unsupported:
                stream.diagnostic("unsupported_requirement", "未対応の依存指定を除外しました。", path)
            graph.remaining -= len(deps)
            manifests[path] = name, deps, entries
    if files:
        graph.index(files, manifests)
    # 参照元が初期化ファイルより先に並んでも、採用済みの属性だけで解決する。
    sources = {}
    for path, (text, _, _) in sorted(files.items()):
        if path in errors or path in manifests:
            continue
        tree = parse_source(text)
        if tree is None:
            stream.counts["unsupported_syntax"] += 1
            errors[path] = "syntax_error"
            continue
        facts = graph.collect(path, tree)
        if facts is None:
            errors[path] = "fact_limit"
        else:
            sources[path] = facts
    for path, (text, _, _) in sorted(files.items()):
        before = stream.counts["dependency_sites"]
        error = errors.get(path)
        if path in manifests:
            position = file_span(text)
            for index, dep in enumerate(manifests[path][1]):
                target = graph.dependencies[path.parent][normalized(dep)]
                stream.relation(graph.packages[path.parent], target, "depends_on", path, position,
                                status="external", occurrence=("package_dependency", dep, index))
        elif not error:
            graph.emit_source(path, *sources[path])
        if error:
            stream.diagnostic(error, "ファイルの解析をスキップしました。", path)
        stream.completed(path, stream.counts["dependency_sites"] - before, error)
    stream.finish()


def python_input(name):
    return (name.endswith(SOURCE) or name in ("pyproject.toml", "setup.cfg")
            or (name.startswith("requirements") and name.endswith(".txt")))


def inventory_tree(filename):
    """コアの入力一覧をディレクトリ単位に分ける。パスを直接 open しない。"""
    with open(filename, "rb") as file:
        raw = file.read(MAX_TOTAL + 1)
    if len(raw) > MAX_TOTAL:
        raise ValueError
    data = json.loads(raw)
    if (not isinstance(data, dict) or data.get("contract_version") != INVENTORY_VERSION
            or not isinstance(data.get("paths"), list)):
        raise ValueError
    tree = {}
    remaining = MAX_ENTRIES
    for path in data["paths"]:
        if not isinstance(path, str) or "\x00" in path or "\\" in path:
            raise ValueError
        parts = path.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError
        if not python_input(parts[-1]) or EXCLUDED.intersection(parts):
            continue
        branch = tree
        for part in parts[:MAX_DEPTH + 1]:
            if part not in branch:
                if not remaining:
                    raise ValueError
                remaining -= 1
                branch[part] = {}
            branch = branch[part]
    return tree


def inventory(stream, root_fd, tree=None):
    """開いた親ディレクトリを基準に、各要素をリンク追跡なしで開く。"""
    import os

    # POSIX のファイル種別ビット。リンク先を stat しない。
    type_mask, regular, folder, symlink = 0o170000, 0o100000, 0o040000, 0o120000
    files = {}
    entries_left = MAX_ENTRIES
    bytes_left = MAX_TOTAL

    def rejected(code, path):
        # ルート外リンク自体を protocol の path に入れてはいけない。
        stream.diagnostic(code, "走査対象から除外しました。", properties={"entry": str(path)})

    def read_file(parent_fd, path):
        nonlocal bytes_left
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with open(path.name, "rb", opener=lambda name, _: os.open(name, flags, dir_fd=parent_fd)) as f:
            info = os.fstat(f.fileno())
            if info.st_mode & type_mask != regular:
                raise OSError
            if info.st_size > MAX_FILE:
                return "", "file_limit", None
            if info.st_size > bytes_left:
                return "", "byte_limit", None
            raw = f.read(min(MAX_FILE, bytes_left) + 1)
        if len(raw) > min(MAX_FILE, bytes_left):
            return "", "file_limit", None
        bytes_left -= len(raw)
        digest = content_hash(raw)
        try:
            text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
            return text, None, digest
        except UnicodeDecodeError:
            return "", "invalid_utf8", digest

    def walk(fd, directory, branch):
        nonlocal entries_left
        if branch is not None:
            names = branch.keys()
        else:
            names = []
            with os.scandir(fd) as entries:
                for entry in entries:
                    if entry.name in EXCLUDED:
                        continue
                    if not entries_left:
                        rejected("entry_limit", directory)
                        return
                    entries_left -= 1
                    names.append(entry.name)
        for name in sorted(names):
            path = directory / name
            try:
                name.encode()
            except UnicodeEncodeError:
                rejected("invalid_filename", directory)
                continue
            try:
                mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode & type_mask
                if mode == symlink:
                    rejected("symlink_rejected", path)
                elif mode == folder:
                    if len(path.parts) > MAX_DEPTH:
                        rejected("depth_limit", path)
                        continue
                    child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=fd)
                    try:
                        walk(child, path, None if branch is None else branch[name])
                    finally:
                        os.close(child)
                elif python_input(name) and (branch is None or not branch[name]):
                    if mode == regular:
                        files[path] = read_file(fd, path)
                    else:
                        rejected("special_file", path)
            except OSError:
                rejected("io_error", path)

    walk(root_fd, PurePosixPath("."), tree)
    return files


def main():
    import os
    from pathlib import Path

    args = sys.argv[1:]
    if args == ["--version"]:
        print(f"depgraph-python-worker {VERSION} (protocol 1.0)")
        return 0
    if os.name != "posix":
        print("POSIX 環境で python3 -I を指定してください。", file=sys.stderr)
        return 2
    expected = {"--root", "--scan-id"}
    if len(args) == 6:
        expected.add("--inventory-file")
    if len(args) != len(expected) * 2 or set(args[::2]) != expected:
        print("usage: depgraph-python-worker --root DIR --scan-id ID [--inventory-file FILE]",
              file=sys.stderr)
        return 2
    options = dict(zip(args[::2], args[1::2]))
    scan_id = options["--scan-id"]
    try:
        if not options["--root"] or not scan_id.strip() or len(scan_id.encode()) > 4096:
            raise ValueError
        root = Path(options["--root"]).resolve(strict=True)
        str(root).encode()
        tree = inventory_tree(options["--inventory-file"]) if "--inventory-file" in options else None
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, ValueError, RuntimeError):
        print("ルート、スキャン ID またはファイル一覧が不正です。", file=sys.stderr)
        return 2
    stream = Stream(scan_id, sys.stdout.buffer, sys.stdlib_module_names)
    stream.emit("scan_started", root=str(root), safe_mode=True, project_code_executed=False)
    stream.emit("profile_declared", profile=dict(id=PROFILE_ID, **PROFILE))
    try:
        files = inventory(stream, fd, tree)
    finally:
        os.close(fd)
    scan(stream, files)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
