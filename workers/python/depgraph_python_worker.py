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
from urllib.parse import unquote


VERSION = "0.1.0"
SOURCE = (".py", ".pyi")
ARCHIVES = (".whl", ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tar.xz", ".txz",
            ".tar.lz", ".tlz", ".tar.lzma", ".tar.zst")
# 配布物に入らないのが普通の、プロジェクト直下のディレクトリとファイル。
NOT_DISTRIBUTED = {"benchmarks", "conftest", "docs", "examples", "noxfile", "scripts", "setup",
                   "test", "tests", "tools"}
# 依存を表さない、requirements ファイル全体への指定。
REQUIREMENTS_OPTIONS = {"-i", "--index-url", "--extra-index-url", "--no-index", "-f",
                        "--find-links", "--no-binary", "--only-binary", "--prefer-binary",
                        "--require-hashes", "--pre", "--all-releases", "--only-final",
                        "--trusted-host", "--use-feature"}
PROJECT_MANIFESTS = ("pyproject.toml", "setup.cfg")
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
MAX_SOURCES = 64
MAX_WORKSPACE_PATTERNS = 1024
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
            if value[i:].lstrip()[:1] not in tuple("[(@=<>!~;#"):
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


def package_root(path, package):
    """「a.b」か「a/b」が「lib/a/b」にあれば lib を返す。名前を付け替える指定では None。"""
    if not isinstance(path, str) or not isinstance(package, str):
        return None
    parts, names = PurePosixPath(path).parts, PurePosixPath(package.replace(".", "/")).parts
    start = len(parts) - len(names)
    return "/".join(parts[:start]) if parts[start:] == names else None


def distinct_roots(roots):
    return {str(PurePosixPath(root)) if isinstance(root, str) else None for root in roots}


def list_items(value):
    """リストの要素を返す。リストでなければ、読めない要素が1つあるとみなす。"""
    return value if isinstance(value, list) else [None]


def package_dir_roots(value):
    return [package_root(path, package) for package, path in value.items()] if isinstance(
        value, dict) else [None]


def pyproject_source_roots(data):
    """パッケージの置き場所の設定から、モジュール名の起点を返す。読めない設定は None にする。"""
    tool = table(data, "tool")
    for settings, key in ((table(tool, "uv", "build-backend"), "module-root"),
                          (table(tool, "pdm", "build"), "package-dir"),
                          (table(tool, "maturin"), "python-source")):
        if key in settings:
            yield settings[key]
    setuptools = table(tool, "setuptools")
    yield from package_dir_roots(setuptools.get("package-dir", {}))
    yield from list_items(table(setuptools, "packages", "find").get("where", []))
    for entry in list_items(table(tool, "poetry").get("packages", [])):
        # to は配布物の中の置き場所を変える。
        if not isinstance(entry, dict) or "to" in entry:
            yield None
        elif "wheel" in entry.get("format", "wheel"):
            yield entry.get("from", ".")
    yield from hatch_source_roots(table(tool, "hatch", "build"))


def hatch_source_roots(build):
    wheel = table(build, "targets", "wheel")
    packages, sources = (wheel.get(key, build.get(key, [])) for key in ("packages", "sources"))
    if isinstance(sources, dict):
        sources = [package_root(path, name) for path, name in sources.items()]
    else:
        sources = list_items(sources)
    yield from sources
    for path in list_items(packages):
        if not isinstance(path, str):
            yield None
        elif not any(isinstance(source, str) and PurePosixPath(path).is_relative_to(source)
                     for source in sources):
            # sources に当たらなければ、最後の要素だけを残して配布物に入れる。
            yield str(PurePosixPath(path).parent)


def setup_cfg_source_roots(cfg):
    def items(section, option):
        value = cfg.get(section, option, fallback="")
        return [item.strip() for item in value.replace(",", "\n").splitlines() if item.strip()]

    pairs = (item.partition("=") for item in items("options", "package_dir"))
    yield from package_dir_roots({name.strip(): path.strip() for name, _, path in pairs})
    # setuptools は where の最初の要素だけを使う。
    yield from items("options.packages.find", "where")[:1]


def entry_references(data):
    """宣言されたエントリポイントを、(ファイルの指定か, パスの要素) で返す。"""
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
            yield True, PurePosixPath(reference).parts
            continue
        parts = reference.partition(":")[0].partition("[")[0].strip().split(".")
        if all(part.isidentifier() for part in parts):
            yield False, tuple(parts)


def file_url_path(requirement):
    """「名前 @ file:...」が指すパスを返す。絶対パスは「/」で始まり、ほかの指定では None。"""
    rest = requirement.strip().removeprefix(distribution_name(requirement)).lstrip()
    if rest.startswith("["):
        rest = rest.partition("]")[2].lstrip()
    if not rest.startswith("@"):
        return None
    url = rest.removeprefix("@").replace("\t", " ")
    # 環境マーカーとコメントを除く。
    for end in (";", " #"):
        url = url.partition(end)[0]
    url, _, fragment = url.strip().partition("#")
    if not url.startswith("file:"):
        return None
    path = url.removeprefix("file:")
    if path.startswith("//localhost/"):
        path = path.removeprefix("//localhost")
    path = path.removeprefix("//")
    path = path.removeprefix("/${PROJECT_ROOT}/").removeprefix("${PROJECT_ROOT}/")
    for option in fragment.split("&"):
        if option.startswith("subdirectory=") and not path.endswith(ARCHIVES):
            path += "/" + option.removeprefix("subdirectory=")
    return unquote(path)


def local_path(path):
    """配布物のファイルはパッケージのディレクトリではないので、外から取る依存と同じに扱う。"""
    return None if path.endswith(ARCHIVES) else ("path", path)


def local_sources(value):
    """依存の取得元を並べる。(種別, パス) か、リポジトリの外から取るときは None。"""
    for source in value if isinstance(value, list) else [value]:
        source = source if isinstance(source, dict) else {}
        workspace = source.get("workspace")
        if isinstance(source.get("path"), str):
            yield local_path(source["path"])
        elif workspace is True or isinstance(workspace, str):
            # パスは別の workspace のルートを指す。
            yield "workspace", None if workspace is True else workspace
        else:
            yield None


def poetry_names(dependencies, standard):
    """標準の一覧にもある名前は、同じ依存への追加の指定なので除く。"""
    declared = {normalized(distribution_name(item) or "") for item in standard
                if isinstance(item, str)}
    return [key for key in dependencies
            if key.lower() != "python" and normalized(key) not in declared]


def optional_requirements(data):
    """extra とグループの依存指定を、((範囲の種類, 名前), 依存指定) で返す。"""
    for name, items in table(data, "project", "optional-dependencies").items():
        yield from ((("extra", name), item) for item in list_items(items))
    uv = table(data, "tool", "uv")
    groups = {}
    for name, items in (*table(data, "dependency-groups").items(),
                        ("dev", uv.get("dev-dependencies", []))):
        # 取り込むグループの依存は、そのグループの側で読む。
        items = [item for item in list_items(items)
                 if not (isinstance(item, dict) and isinstance(item.get("include-group"), str))]
        groups.setdefault(normalized(name), []).extend(items)
        yield from ((("group", name), item) for item in items)
    for name, dependencies in poetry_groups(data):
        yield from ((("group", name), key) for key in
                    poetry_names(dependencies, groups.get(normalized(name), [])))


def poetry_groups(data):
    poetry = table(data, "tool", "poetry")
    yield "dev", table(poetry, "dev-dependencies")
    for name, group in table(poetry, "group").items():
        yield name, table(group, "dependencies")


def has_dynamic_dependencies(data):
    """ビルド時に決まる依存のうち、ほかの表や requirements ファイルから読めないものがあるか。"""
    dynamic = list_items(table(data, "project").get("dynamic", []))
    poetry = table(data, "tool", "poetry")
    settings = table(data, "tool", "setuptools", "dynamic")

    def is_readable(setting):
        files = setting.get("file") if isinstance(setting, dict) else None
        return all(isinstance(file, str) and is_requirements_file(path := PurePosixPath(file))
                   and manifest_directory(path) == PurePosixPath(".")
                   for file in (files if isinstance(files, list) else [files]))

    extras = table(settings, "optional-dependencies")
    return ("dependencies" in dynamic and "dependencies" not in poetry
            and not is_readable(settings.get("dependencies"))
            or "optional-dependencies" in dynamic and "extras" not in poetry
            and not (extras and all(map(is_readable, extras.values()))))


def requirements_lines(text):
    """pip と同じく継続行をつなぎ、コメントと、依存を表さない指定を除く。"""
    joined = ""
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            # コメントの行は、「\\」で終わっていても次の行に続かない。
            line = ""
        elif line.endswith("\\"):
            joined += line.strip("\\")
            continue
        yield from requirement_line(joined + line)
        joined = ""
    yield from requirement_line(joined)


def requirement_line(line):
    line = line.replace("\t", " ").partition(" #")[0].strip()
    if line.startswith("-"):
        options = {word.partition("=")[0] for word in line.split() if word.startswith("-")}
        if not options <= REQUIREMENTS_OPTIONS:
            yield line
    elif line:
        # 依存ごとの指定は名前の後に続く。
        yield line.partition(" --")[0].partition(" -C")[0]


def setup_cfg_requirements(value):
    """setuptools と同じく、1行だけで書いた一覧は「;」で区切る。"""
    return value.splitlines() if "\n" in value else value.split(";")


def manifest(filename, text):
    name = None
    entries = []
    workspace = None
    is_project = False
    source_roots = set()
    sources = {}
    optional = []
    is_dynamic = False
    if filename == "pyproject.toml":
        data = tomllib.loads(text)
        project = data.get("project", {})
        poetry = data.get("tool", {}).get("poetry", {})
        name = project.get("name") or poetry.get("name")
        requirements = project.get("dependencies", [])
        if not isinstance(requirements, list) or not all(
                isinstance(item, str) for item in requirements):
            raise ValueError
        declared = poetry.get("dependencies", {})
        requirements.extend(poetry_names(declared, requirements))
        uv = table(data, "tool", "uv")
        uv_sources = {normalized(key): list(local_sources(value)) or [None]
                      for key, value in table(uv, "sources").items()}
        if isinstance(uv.get("workspace"), dict):
            workspace = dict(sources=uv_sources, **{key: glob_patterns(uv["workspace"].get(key))
                                                    for key in ("members", "exclude")})
        # Poetry は project.dependencies にある依存の取得元も tool.poetry.dependencies に書く。
        for dependencies in (declared, *(group for _, group in poetry_groups(data))):
            for key, value in dependencies.items():
                if any(found := list(local_sources(value))):
                    known = sources.setdefault(normalized(key), [])
                    known.extend(source for source in found if source not in known)
        sources.update(uv_sources)
        source_roots = distinct_roots(pyproject_source_roots(data))
        is_project = bool(project or poetry or workspace or source_roots
                          or "build-system" in data or "dependency-groups" in data)
        optional = optional_requirements(data)
        is_dynamic = has_dynamic_dependencies(data)
        entries = sorted(set(entry_references(data)))
    elif filename == "setup.cfg":
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read_string(text)
        source_roots = distinct_roots(setup_cfg_source_roots(cfg))
        is_project = cfg.has_section("metadata") or cfg.has_section("options")
        name = cfg.get("metadata", "name", fallback=None)
        requirements = setup_cfg_requirements(
            cfg.get("options", "install_requires", fallback=""))
        if cfg.has_section("options.extras_require"):
            optional = [(("extra", name), item)
                        for name, items in cfg.items("options.extras_require")
                        for item in setup_cfg_requirements(items)]
    else:
        requirements = requirements_lines(text)
    dependencies = []
    unsupported = False
    for scope, item in (*((None, item) for item in requirements), *optional):
        if not isinstance(item, str):
            unsupported = True
            continue
        if not item.strip() or item.lstrip().startswith("#"):
            continue
        dependency = distribution_name(item)
        if dependency:
            path = file_url_path(item)
            dependencies.append((dependency, [local_path(path)] if path else None, scope))
        else:
            unsupported = True
    if name is not None and (not isinstance(name, str) or distribution_name(name) != name):
        raise ValueError
    return dict(name=name, dependencies=dependencies, entries=entries, unsupported=unsupported,
                workspace=workspace, is_project=is_project, sources=sources,
                source_roots=source_roots, is_dynamic=is_dynamic)


def glob_patterns(value):
    patterns = [pattern for pattern in value if isinstance(pattern, str)] if isinstance(
        value, list) else []
    return [[part for part in pattern.split("/") if part not in ("", ".")] for pattern in patterns]


def matches_glob(parts, pattern):
    """パスの要素ごとに比べる。「**」は0個以上の要素に一致する。"""
    ends = {0}
    for glob in pattern:
        if glob == "**":
            ends = set(range(min(ends), len(parts) + 1)) if ends else ends
        else:
            ends = {end + 1 for end in ends
                    if end < len(parts) and PurePosixPath(parts[end]).match(glob)}
    return len(parts) in ends


def is_workspace_member(directory, root, workspace):
    parts = directory.relative_to(root).parts
    return not parts or (any(matches_glob(parts, pattern) for pattern in workspace["members"])
                         and not any(matches_glob(parts, pattern) for pattern in workspace["exclude"]))


def repository_path(directory, relative):
    """ルートの中のパスに直す。リンクは追わず、外を指すときは None を返す。"""
    if relative.startswith("/"):
        return None
    parts = list(directory.parts)
    for part in relative.split("/"):
        if part == "..":
            if not parts:
                return None
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return PurePosixPath(*parts)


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

    def relation(self, source, targets, kind, path, position, *, status="resolved",
                 occurrence=None, reason=None, properties=None):
        evidence = dict(kind="source", extractor="depgraph-python-worker",
                        extractor_version=VERSION, path=str(path), **position,
                        **({"properties": properties} if properties else {}))
        common = dict(source=source, profile_id=PROFILE_ID, condition=ALWAYS,
                      resolution_status=status, precision="heuristic" if occurrence else "exact",
                      evidence=[evidence])
        link = dict(kind=kind, source=source, profile_id=PROFILE_ID)
        if occurrence:
            site_kind, spec, ordinal = occurrence
            identity = dict(source=source, profile_id=PROFILE_ID, kind=site_kind,
                            specifier=spec, path=str(path), span=position, ordinal=ordinal)
            site_id = stable_id("site", identity)
            site = dict(id=site_id, kind=site_kind, specifier=spec, target_ids=targets, **common)
            if reason:
                site["reason"] = reason
            self.emit("dependency_site", site=site)
            self.counts["dependency_sites"] += 1
            self.counts[status] += 1
            link["site_id"] = site_id
            common["site_id"] = site_id
        for target in targets:
            self.emit("edge_upsert", edge=dict(id=stable_id("edge", dict(link, target=target)),
                      kind=kind, target=target, phase="source", generated=False, **common))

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


def prefer_local(outside_sources, other):
    """依存先の表に別の宣言を足す。一方でもリポジトリの中と決まっていれば、そちらを採る。"""
    for project, outside in other.items():
        known = outside_sources.get(project, outside)
        outside_sources[project] = None if outside is None else known


def nearest(path, mapping, *default):
    return next((parent for parent in path.parents if parent in mapping), *default)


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
        # 拡張子を除いたパスの要素から引く。パッケージはディレクトリからも引ける。
        self.locations = {}
        # パッケージとモジュールの名前から、それを直下に持つディレクトリへの表。
        # 初期化ファイルのない名前空間パッケージも含む。
        self.package_roots = {}
        self.projects = set()
        # プロジェクトごとの、設定で決まるモジュール名の起点。
        self.configured_roots = {}
        self.known_source_roots = {}
        # マニフェストのディレクトリごとの、リポジトリ内の依存先から外部の候補への表。
        # 候補がなく、リポジトリの中と決まっていれば None。
        self.outside_sources = {}
        self.known_owners = {}
        self.known_dependencies = {}
        self.known_providers = {}
        self.attributes = {}
        self.packages = {}
        # ディレクトリごとの、マニフェストに書かれた名前。
        self.names = {}
        # マニフェストのディレクトリごとの、依存名から (対象, 状態) への表。
        self.dependencies = {}
        # マニフェストごとの (依存名, 範囲, 対象, 状態, 見つからない取得元があるか) の一覧。
        self.declarations = {}
        self.remaining = MAX_FACTS
        self.remaining_attributes = MAX_FACTS

    def external(self, name, ecosystem):
        return self.stream.node("external_system", f"{ecosystem}://{name}", name,
                                ecosystem=ecosystem)

    def unknown(self, name):
        return self.stream.node("unknown_target", "unknown://python/" + name, name)

    def declare(self, files, manifests):
        """依存宣言の対象を決める。取得元がリポジトリの中なら、そのパッケージに結ぶ。"""
        projects = {path.parent for path in manifests if path.name in PROJECT_MANIFESTS}
        workspaces = {path.parent: data["workspace"] for path, data in manifests.items()
                      if data["workspace"] is not None}

        unread = {path.parent for path in files if path.name == "setup.py"} - projects
        # メンバーとルート自身のディレクトリから、workspace のルートを引く。
        workspace_roots = {}
        for directory in projects:
            root = nearest(directory / "pyproject.toml", workspaces, None)
            if root is not None and is_workspace_member(directory, root, workspaces[root]):
                workspace_roots[directory] = root
        members = {}
        for directory, name in self.names.items():
            root = workspace_roots.get(directory)
            if root is not None:
                members.setdefault((root, normalized(name)), []).append(directory)

        def locate(directory, key, source):
            kind, relative = source
            if kind == "path":
                location = repository_path(directory, relative)
                # 自分自身と、setup.py だけのディレクトリは、結ぶパッケージがない。
                if location == directory or location in unread:
                    return "external"
                return location if location in projects else None
            root = repository_path(directory, relative) if relative else workspace_roots.get(directory)
            found = members.get((root, key), [])
            return found[0] if len(found) == 1 else None

        def resolve(directory, key, sources):
            """(対象, 状態, 見つからない取得元があるか) を返す。"""
            located = [locate(directory, key, source) if source else "external"
                       for source in sources]
            found = {self.packages[location] for location in located
                     if location not in (None, "external")}
            if "external" in located:
                found.add(self.external(key, "pypi"))
            status = ("unresolved" if not found else "candidates" if len(found) > 1 else
                      "external" if "external" in located else "resolved")
            return sorted(found) or [self.unknown(key)], status, None in located

        # 表にある取得元は、同じ名前を何度宣言しても一度だけ調べる。
        from_table = {}
        directories = {package: directory for directory, package in self.packages.items()}
        rank = {"unresolved": 0, "external": 1}
        for path, data in sorted(manifests.items()):
            directory = manifest_directory(path)
            # 同じ名前の指定は、workspace のルートより同じディレクトリのものを使う。
            tables = {}
            if path.name in PROJECT_MANIFESTS:
                own = manifests.get(directory / "pyproject.toml", data)
                root = workspace_roots.get(directory)
                tables = {directory: own["sources"]}
                if root is not None:
                    tables.setdefault(root, workspaces[root]["sources"])
            declared = self.dependencies.setdefault(directory, {})
            self.declarations[path] = []
            own_name = normalized(self.names.get(directory, ""))
            for name, sources, scope in data["dependencies"]:
                key = normalized(name)
                # 「自分の名前[extra]」は、自分の extra をまとめる書き方。
                if scope and key == own_name:
                    continue
                if sources:
                    found = resolve(directory, key, sources)
                else:
                    base = next((base for base, table in tables.items() if key in table), None)
                    if (base, key) not in from_table:
                        from_table[base, key] = resolve(base, key, tables[base][key] if base else [None])
                    found = from_table[base, key]
                self.declarations[path].append((name, scope, *found))
                local = [directories[target] for target in found[0] if target in directories]
                outside = next((target for target in found[0] if target not in directories), None)
                prefer_local(self.outside_sources.setdefault(directory, {}),
                             dict.fromkeys(local, outside))
                # 同じ依存を別のファイルでも宣言していれば、リポジトリの中、外、未解決の順に選ぶ。
                declared[key] = max(declared.get(key, found[:2]), found[:2],
                                    key=lambda item: rank.get(item[1], 2))

    def configure_roots(self, path, source_roots):
        roots = {root if root is None else repository_path(path.parent, root)
                 for root in source_roots}
        if None in roots:
            self.stream.diagnostic("unsupported_source_root",
                                   "パッケージの置き場所の設定を一部読めませんでした。", path)
        self.configured_roots.setdefault(path.parent, []).extend(
            sorted(root.parts for root in roots if root is not None))

    def entry_files(self, directory, entries, paths):
        for is_file, parts in entries:
            # どの配置をビルドが使うかは分からないので、起点ごとに探す。
            places = [[(*directory.parts, *parts)]] if is_file else [
                [(*root, *parts, "__init__.py"), (*root, *parts[:-1], parts[-1] + ".py")]
                for root in self.source_roots(directory)]
            for candidates in places:
                yield from [paths[place] for place in candidates if place in paths][:1]

    def index(self, files, manifests):
        root = PurePosixPath(".")
        anchors = {root: min(files)}
        names = self.names
        entry_files = set()
        # 道具の設定だけのファイルは、プロジェクトの境界にしない。
        self.projects = {root, *(path.parent for path in files if path.name in PROJECT_MANIFESTS
                                 and (path not in manifests or manifests[path]["is_project"]
                                      or path.with_name("setup.py") in files))}
        self.dependencies[root] = {}
        for path in sorted(files):
            if path in manifests:
                anchors.setdefault(manifest_directory(path), path)
                if manifests[path]["name"]:
                    names.setdefault(path.parent, manifests[path]["name"])
                self.configure_roots(path, manifests[path]["source_roots"])
            elif path.name in ("__init__.py", "__init__.pyi"):
                anchors[path.parent] = path
        paths = {path.parts: path for path in files}
        for path, data in manifests.items():
            entry_files.update(self.entry_files(path.parent, data["entries"], paths))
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
                self.stream.relation(owner, [package], "contains", anchor, file_span(""))
        self.declare(files, manifests)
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
            self.stream.relation(owner, [key], "contains", path, file_span(""))
        # 同じ場所を表すファイルは、パッケージ、.py、.pyi の順に選ぶ。
        for path in sorted(self.files, key=lambda p: (p.stem != "__init__", p.suffix)):
            if path.name.endswith(SOURCE):
                parts = (*path.parts[:-1], path.stem)
                self.locations.setdefault(parts, self.files[path])
                if path.stem == "__init__":
                    self.locations.setdefault(parts[:-1], self.files[path])
                # 登録済みのディレクトリより上は、すでに登録してある。
                while parts and parts[:-1] not in (roots := self.package_roots.setdefault(
                        parts[-1], set())):
                    roots.add(parts[:-1])
                    parts = parts[:-1]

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

    def owners(self, directory):
        """(プロジェクト, 最寄りのマニフェストのディレクトリ) を返す。"""
        if directory not in self.known_owners:
            self.known_owners[directory] = (nearest(directory / "module", self.projects),
                                            nearest(directory / "module", self.dependencies))
        return self.known_owners[directory]

    def find_module(self, roots, base, member):
        """起点ごとの対象を返す。「from a import b」は、どこかに a.b があれば a に結ばない。"""
        for module in ([(*base, member)] if member else []) + [tuple(base)]:
            found = {root: self.locations[*root, *module] for root in roots
                     if (*root, *module) in self.locations}
            if found:
                return found
        return {}

    def source_roots(self, project):
        """モジュール名の起点になるディレクトリを、パスの要素で返す。"""
        if project not in self.known_source_roots:
            self.known_source_roots[project] = tuple(dict.fromkeys(
                (*self.configured_roots.get(project, ()), project.parts, (*project.parts, "src"))))
        return self.known_source_roots[project]

    def has_package(self, root, top):
        return root in self.package_roots.get(top, ())

    def distributed_roots(self, project, top):
        """配布物に入るモジュールの起点を返す。

        設定した置き場所か src/ にある名前は、その外からは探さない。
        """
        flat, source = project.parts, (*project.parts, "src")
        layouts = self.configured_roots.get(project, [])
        # src/ 自体がパッケージなら、起点ではない。
        if not layouts and self.has_package(flat, "src") and source not in self.locations:
            layouts = [source]
        found = [root for root in layouts if root != flat and self.has_package(root, top)]
        is_own_name = normalized(top) == normalized(self.names.get(project, ""))
        if found or top in NOT_DISTRIBUTED and not is_own_name:
            return found
        if layouts and flat not in layouts:
            return [flat] if (*flat, top) in self.locations else []
        return [flat] if self.has_package(flat, top) else []

    def providers(self, project, manifest_directory, top):
        """リポジトリ内の依存先のうち先頭の名前を持つものを、起点から外部の候補への表で返す。"""
        owners = project, manifest_directory
        if owners not in self.known_dependencies:
            outside = dict(self.outside_sources.get(project, {}))
            prefer_local(outside, self.outside_sources.get(manifest_directory, {}))
            self.known_dependencies[owners] = {root: (dependency, target)
                                               for dependency, target in outside.items()
                                               for root in self.source_roots(dependency)}
        dependencies = self.known_dependencies[owners]
        if (*owners, top) not in self.known_providers:
            named = dict(dependencies[root] for root in self.package_roots.get(top, ())
                         if root in dependencies)
            self.known_providers[*owners, top] = {root: target for dependency, target in named.items()
                                                  for root in self.distributed_roots(dependency, top)}
        return self.known_providers[*owners, top]

    def project_roots(self, project, path, base):
        """プロジェクトの中で先頭の名前を探す起点と、それが通常のパッケージかを返す。"""
        top = base[0]
        # src/ の中のファイルからは、プロジェクト直下の起動用スクリプトなどより src/ を先に探す。
        roots = sorted((root for root in self.source_roots(project) if self.has_package(root, top)),
                       key=lambda root: root != project.parts and path.parts[:len(root)] == root
                       and -len(root))
        # 「a.b」の a は、単独のファイルではなくパッケージでなければならない。
        location = (top,) if len(base) == 1 else (top, "__init__")
        regular = [root for root in roots if (*root, *location) in self.locations]
        if top in self.stream.stdlib:
            # 標準モジュールより先に見つかるのは、プロジェクト直下の通常のパッケージだけ。
            return [root for root in regular if root == project.parts], True
        # 通常のパッケージは、名前空間パッケージより優先し、ほかの場所の同じ名前と合わさらない。
        return regular[:1] or roots, bool(regular)

    def resolve_absolute(self, path, base, member):
        """自分のプロジェクト、リポジトリ内の依存先、スキャンのルートの順に探す。"""
        project, manifest_directory = self.owners(path.parent)
        top = base[0]
        own, is_regular = self.project_roots(project, path, base)
        providers = {} if is_regular else self.providers(project, manifest_directory, top)
        if not own and not providers and top not in self.stream.stdlib:
            # 先頭の名前がルートにしかないときだけ、ルートから探す。
            own, _ = self.project_roots(PurePosixPath("."), path, base)
        provided = [root for root in providers if (*root, top) in self.locations]
        found = {} if provided else self.find_module(own, base, member)
        if found:
            return list(found.values())[:1]
        found = self.find_module(provided or providers, base, member)
        targets = {*found.values(), *(providers[root] for root in found)} - {None}
        return sorted(targets) if len(targets) <= MAX_SOURCES else []

    def resolve(self, path, spec, level, base, member):
        if level:
            # parents の末尾はスキャンのルートを表す「.」。それより上は探さない。
            target = (self.resolve_relative(path.parents[level - 1], base, member)
                      if level <= len(path.parents) else None)
            if target:
                return [target], "resolved"
        elif base:
            targets = self.resolve_absolute(path, base.split("."), member)
            if targets:
                return targets, "resolved" if len(targets) == 1 else "candidates"
            top = base.partition(".")[0]
            if top in self.stream.stdlib:
                return [self.external(top, "stdlib")], "external"
            declared = self.dependencies[self.owners(path.parent)[1]]
            targets, status = declared.get(normalized(top), ([], "unresolved"))
            if status != "unresolved":
                return targets, status
        return [self.unknown(spec)], "unresolved"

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
            self.stream.relation(source, [symbol], "contains", path, position)
        duplicates = {}
        for kind, spec, level, base, member, position in occurrences:
            anchor = (kind, spec, tuple(position.values()))
            ordinal = duplicates.get(anchor, 0)
            duplicates[anchor] = ordinal + 1
            targets, status = self.resolve(path, spec, level, base, member)
            reason = None
            if status == "unresolved":
                reason = "module_not_found"
                if kind == "dynamic_import" and not base:
                    reason = "dynamic_import"
                    self.stream.diagnostic(reason, "動的 import の対象を特定できません。", path, **position)
            self.stream.relation(source, targets, "imports", path, position, status=status,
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
                data = manifest(path.name, text)
            except (ValueError, AttributeError, TypeError, RecursionError, configparser.Error):
                errors[path] = "invalid_manifest"
                continue
            names = [data["name"] or "", *(name for name, _, _ in data["dependencies"]),
                     *(scope[1] for _, _, scope in data["dependencies"] if scope)]
            facts = len(data["dependencies"]) + sum(map(len, data["sources"].values()))
            patterns = sum(len(data["workspace"][key]) for key in ("members", "exclude")
                           ) if data["workspace"] else 0
            if (facts > graph.remaining or patterns > MAX_WORKSPACE_PATTERNS
                    or any(len(name) > 1024 for name in names)
                    or any(len(sources) > MAX_SOURCES for sources in
                           (data["source_roots"], *data["sources"].values()))):
                errors[path] = "fact_limit"
                continue
            if data["unsupported"]:
                stream.diagnostic("unsupported_requirement", "未対応の依存指定を除外しました。", path)
            if data["is_dynamic"]:
                stream.diagnostic("dynamic_dependencies",
                                  "ビルド時に決まる依存は、宣言から読めません。", path)
            graph.remaining -= facts
            manifests[path] = data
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
            for index, (name, scope, targets, status, missing) in enumerate(
                    graph.declarations[path]):
                missing_target = "local_dependency_not_found"
                if missing:
                    stream.diagnostic(missing_target, "リポジトリ内の依存先を特定できません。", path,
                                      properties={"dependency": name})
                # 実行時の依存と違う種別にして、使われていない依存の検査から外す。
                site_kind = f"package_{scope[0]}_dependency" if scope else "package_dependency"
                stream.relation(graph.packages[manifest_directory(path)], targets, "depends_on",
                                path, position,
                                status=status, occurrence=(site_kind, name, index),
                                properties=scope and {"scope": scope[0], scope[0]: scope[1]},
                                reason=missing_target if status == "unresolved" else None)
        elif not error:
            graph.emit_source(path, *sources[path])
        if error:
            stream.diagnostic(error, "ファイルの解析をスキップしました。", path)
        stream.completed(path, stream.counts["dependency_sites"] - before, error)
    stream.finish()


def is_requirements_file(path):
    return path.suffix in (".txt", ".in") and (
        path.stem.startswith("requirements") or path.stem.endswith(("-requirements", "_requirements"))
        or path.parent.name == "requirements" and not path.stem.startswith("constraints"))


def manifest_directory(path):
    """requirements/ の中のファイルは、そのディレクトリを持つパッケージの依存を書く。"""
    return path.parent.parent if (path.parent.name == "requirements"
                                  and is_requirements_file(path)) else path.parent


def python_input(path):
    return (path.name.endswith(SOURCE) or path.name in PROJECT_MANIFESTS
            or is_requirements_file(path))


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
        if not python_input(PurePosixPath(path)) or EXCLUDED.intersection(parts):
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
                elif python_input(path) and (branch is None or not branch[name]):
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
