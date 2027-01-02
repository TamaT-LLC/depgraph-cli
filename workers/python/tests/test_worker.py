import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


WORKER = Path(__file__).resolve().parents[1] / "depgraph_python_worker.py"


class WorkerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        self.root.mkdir()

    def put(self, path, text=""):
        file = self.root / path
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_text(text, encoding="utf-8")

    def invoke(self, *args, code=0):
        result = subprocess.run(
            [sys.executable, "-I", str(WORKER), *args], cwd=self.root,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(self.root)),
            capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, code, result.stderr)
        return result.stdout

    def scan(self, scan_id="test"):
        data = self.invoke("--root", ".", "--scan-id", scan_id)
        events = [json.loads(line) for line in data.splitlines()]
        self.assertEqual([e["seq"] for e in events], list(range(1, len(events) + 1)))
        self.assertEqual({e["scan_id"] for e in events}, {scan_id})
        self.assertEqual({e["protocol_version"] for e in events}, {"1.0"})
        self.assertEqual([e["event"] for e in events[:2]], ["scan_started", "profile_declared"])
        self.assertTrue(events[0]["safe_mode"])
        self.assertFalse(events[0]["project_code_executed"])
        self.assertEqual([e["event"] for e in events[-2:]], ["profile_completed", "scan_completed"])
        self.coverage = events[-1]["coverage"]
        self.assertEqual(events[-2]["coverage"], self.coverage)
        self.nodes = {e["node"]["id"]: e["node"] for e in events if "node" in e}
        self.sites = [e["site"] for e in events if "site" in e]
        self.edges = [e["edge"] for e in events if "edge" in e]
        self.diagnostics = [e["diagnostic"] for e in events if "diagnostic" in e]
        self.files = {e["path"]: e for e in events if e["event"] == "file_completed"}
        self.assertEqual(len(self.files), self.coverage["files_discovered"])
        self.assertEqual(sum(f["emitted_sites"] for f in self.files.values()), len(self.sites))
        self.assertEqual(self.coverage["dependency_sites"], len(self.sites))
        self.assertEqual(len({s["id"] for s in self.sites}), len(self.sites))
        self.assertEqual({(s["id"], s["target_ids"][0]) for s in self.sites},
                         {(e["site_id"], e["target"]) for e in self.edges if "site_id" in e})
        return data

    def targets(self):
        return {s["specifier"]: (s["resolution_status"], self.nodes[s["target_ids"][0]]["display_name"])
                for s in self.sites if s["kind"] != "package_dependency"}

    def test_package_before_dot_in_lexical_order(self):
        self.put("-pkg/__init__.py")
        self.put("-pkg/child/__init__.py")
        self.scan()
        packages = {n["id"]: n["properties"]["path"] for n in self.nodes.values()
                    if n["kind"] == "package_instance"}
        self.assertEqual(list(packages.values()), [".", "-pkg", "-pkg/child"])
        self.assertEqual([(packages[e["source"]], packages[e["target"]]) for e in self.edges
                          if e["kind"] == "contains" and e["target"] in packages],
                         [(".", "-pkg"), ("-pkg", "-pkg/child")])

    def test_relative_package_attributes(self):
        self.put("pkg/__init__.py", "value = 1\nclass C: pass\ndef f(): pass\n"
                 "from .other import item as public\nmod = 2")
        self.put("pkg/other.py", "item = 3")
        self.put("pkg/mod.py")
        self.put("pkg/Consumer.py", "from . import value, C, f, public, mod, missing")
        self.scan()
        init = ("resolved", "pkg/__init__.py")
        self.assertEqual(self.targets(), {
            ".value": init, ".C": init, ".f": init, ".public": init,
            ".mod": ("resolved", "pkg/mod.py"), ".missing": ("unresolved", ".missing"),
            ".other.item": ("resolved", "pkg/other.py"),
        })

    def test_relative_star_import_targets_package_initializer(self):
        self.put("pkg/__init__.pyi")
        self.put("pkg/sub/__init__.py")
        self.put("pkg/sub/user.py", "from . import *\nfrom .. import *")
        self.scan()
        self.assertEqual(self.targets(), {
            ".*": ("resolved", "pkg/sub/__init__.py"),
            "..*": ("resolved", "pkg/__init__.pyi"),
        })

    def test_skipped_initializers_never_supply_attributes(self):
        self.put("pkg/__init__.py", "def " + "x" * 1025 + "(): pass\nvalue = 1")
        self.put("pkg/Consumer.py", "from . import value")
        self.put("stub/__init__.pyi", "y" * 1025 + ": int\nother: int")
        self.put("stub/user.py", "from . import other")
        self.scan()
        self.assertEqual([(d["path"], d["code"]) for d in self.diagnostics],
                         [("pkg/__init__.py", "fact_limit"), ("stub/__init__.pyi", "fact_limit")])
        self.assertEqual(self.targets(), {".value": ("unresolved", ".value"),
                                          ".other": ("unresolved", ".other")})
        self.assertEqual(self.coverage["files_skipped"], 2)

    def test_package_attribute_limit_is_shared_and_file_atomic(self):
        self.put("a/__init__.py", "".join(f"v{i}=1\n" for i in range(49_999)))
        self.put("b/__init__.py", "one=1\ntwo=2")
        self.put("b/use.py", "from . import one")
        self.put("c/__init__.py", "last=1")
        self.put("c/use.py", "from . import last")
        self.scan()
        self.assertEqual([(d["path"], d["code"]) for d in self.diagnostics],
                         [("b/__init__.py", "fact_limit")])
        self.assertEqual(self.targets(), {".one": ("unresolved", ".one"),
                                          ".last": ("resolved", "c/__init__.py")})

    def test_dot_stem_does_not_abort_scan_or_shadow_package(self):
        self.put("..py")
        self.put("pkg/..pyi")
        self.put("main.py", "import os, pkg")
        self.scan()
        self.assertEqual(set(self.files), {"..py", "pkg/..pyi", "main.py"})
        self.assertEqual(self.coverage["files_analyzed"], 3)
        self.assertEqual(self.targets(), {"os": ("external", "os"), "pkg": ("unresolved", "pkg")})

    def test_initializer_import_does_not_define_its_own_target(self):
        self.put("pkg/__init__.py", "from . import missing")
        self.scan()
        self.assertEqual(self.targets(), {".missing": ("unresolved", ".missing")})

    def test_modules_and_relative_imports(self):
        self.put("src/pkg/__init__.py")
        self.put("src/pkg/util.py", "def run(): pass")
        self.put("src/pkg/sub/__init__.py")
        self.put("src/pkg/sub/types.pyi", "class T: ...")
        self.put("src/pkg/sub/a.py", "from . import types\nfrom .. import util\n"
                 "from ..sub import types\nfrom ...pkg import util")
        self.put("main.py", "import pkg.util, pkg.sub.types\nfrom pkg.util import run")
        self.scan()
        self.assertEqual(self.targets(), {
            ".types": ("resolved", "src/pkg/sub/types.pyi"),
            "..util": ("resolved", "src/pkg/util.py"),
            "..sub.types": ("resolved", "src/pkg/sub/types.pyi"),
            "...pkg.util": ("resolved", "src/pkg/util.py"),
            "pkg.util": ("resolved", "src/pkg/util.py"),
            "pkg.sub.types": ("resolved", "src/pkg/sub/types.pyi"),
            "pkg.util.run": ("resolved", "src/pkg/util.py"),
        })
        self.assertEqual({n["display_name"] for n in self.nodes.values()
                          if n["kind"] == "package_instance"}, {".", "pkg", "sub"})
        self.assertEqual(len([e for e in self.edges if e["kind"] == "contains"]), 10)

    def test_relative_imports_ignore_the_names_of_outer_directories(self):
        for package in ("plugins/my-plugin/core", "plugins/my_plugin/core"):
            self.put(f"{package}/__init__.py")
            self.put(f"{package}/b.py", "x = 1")
            self.put(f"{package}/a.py", "from .b import x")
        self.put("__init__.py", "version = 1")
        self.put("nodes.py")
        self.put("loader.py", "from .nodes import N\nfrom . import version\nfrom . import *\n"
                 "from .. import above\nfrom ..nodes import above")
        self.put("src/__init__.py")
        self.put("src/config.py")
        self.put("src/app.py", "from .config import v")
        self.put("foo-stubs/types.pyi")
        self.put("foo-stubs/__init__.pyi", "from .types import T")
        self.scan()
        self.assertEqual(
            {(s["evidence"][0]["path"], s["specifier"]):
             self.nodes[s["target_ids"][0]]["display_name"] for s in self.sites},
            {("plugins/my-plugin/core/a.py", ".b.x"): "plugins/my-plugin/core/b.py",
             ("plugins/my_plugin/core/a.py", ".b.x"): "plugins/my_plugin/core/b.py",
             ("loader.py", ".nodes.N"): "nodes.py",
             ("loader.py", ".version"): "__init__.py",
             ("loader.py", ".*"): "__init__.py",
             ("loader.py", "..above"): "..above",
             ("loader.py", "..nodes.above"): "..nodes.above",
             ("src/app.py", ".config.v"): "src/config.py",
             ("foo-stubs/__init__.pyi", ".types.T"): "foo-stubs/types.pyi"})
        self.assertEqual(self.coverage["unresolved"], 2)

    def test_relative_imports_stay_beside_the_importing_file(self):
        # src/ を外した名前が同じでも、隣のファイルへ結ぶ。
        for root in ("pkg", "src/pkg"):
            self.put(f"{root}/__init__.py")
            self.put(f"{root}/util.py")
        self.put("src/pkg/app.py", "from .util import run\nfrom . import util")
        # パッケージ、.py、.pyi の順に選ぶ。
        for path in ("one/__init__.pyi", "one.py", "two.py", "two.pyi"):
            self.put("src/pkg/" + path)
        self.put("src/pkg/order.py", "from .one import a\nfrom .two import b\n"
                 "from .__init__ import c")
        self.scan()
        self.assertEqual(self.targets(), {
            ".util.run": ("resolved", "src/pkg/util.py"), ".util": ("resolved", "src/pkg/util.py"),
            ".one.a": ("resolved", "src/pkg/one/__init__.pyi"), ".two.b": ("resolved", "src/pkg/two.py"),
            ".__init__.c": ("resolved", "src/pkg/__init__.py"),
        })

    def test_manifests_and_external(self):
        self.put("pyproject.toml", '[project]\nname="demo"\ndependencies=["Foo-Bar[cli]>=1", "Foo-Bar"]')
        self.put("setup.cfg", "[metadata]\nname=demo\n[options]\ninstall_requires =\n    dep>=2")
        self.put("requirements-dev.txt", "# comment\npytest==7\n-r outside.txt")
        self.put("app.py", "import foo_bar, dep, pytest, os, missing")
        self.put("other/pyproject.toml", '[tool.poetry]\nname="app"\n[tool.poetry.dependencies]\n'
                 'python="^3.11"\nrequests="*"')
        self.put("other/app.py", "from requests import get")
        self.scan()
        self.assertEqual(self.targets(), {
            "foo_bar": ("external", "foo-bar"), "dep": ("external", "dep"),
            "pytest": ("external", "pytest"), "os": ("external", "os"),
            "missing": ("unresolved", "missing"), "requests.get": ("external", "requests")})
        self.assertEqual(self.coverage["external"], 10)
        self.assertEqual({n["display_name"] for n in self.nodes.values()
                          if n["kind"] == "package_instance"}, {"demo", "app"})
        self.assertIn("unsupported_requirement", self.coverage["reasons"])

    def test_dynamic_imports(self):
        self.put("target.py")
        self.put("app.py", 'importlib.import_module("target")\n__import__("target")\n'
                 'importlib.import_module(name)\n__import__(get_name())')
        self.scan()
        self.assertEqual(self.targets(), {"target": ("resolved", "target.py"),
                                          "<dynamic>": ("unresolved", "<dynamic>")})
        self.assertEqual((self.coverage["resolved"], self.coverage["unresolved"]), (2, 2))
        self.assertEqual([d["code"] for d in self.diagnostics], ["dynamic_import"] * 2)

    def test_distribution_matching_preserves_leading_and_trailing_separators(self):
        self.put("requirements.txt", "requests\nFoo.-_Bar")
        self.put("main.py", "import _requests, requests_, foo__bar, foo_bar")
        self.scan()
        self.assertEqual(self.targets(), {
            "_requests": ("unresolved", "_requests"), "requests_": ("unresolved", "requests_"),
            "foo__bar": ("external", "foo-bar"), "foo_bar": ("external", "foo-bar"),
        })

    def test_deep_expression_skips_only_the_affected_file(self):
        self.put("deep.py", "-" * 100000 + "1")
        self.put("ok.py", "import os")
        self.scan()
        self.assertEqual(self.files["deep.py"]["reason"], "syntax_error")
        self.assertTrue(self.files["deep.py"]["skipped"])
        self.assertFalse(self.files["ok.py"]["skipped"])
        self.assertEqual(self.targets(), {"os": ("external", "os")})
        self.assertEqual([(d["path"], d["code"]) for d in self.diagnostics],
                         [("deep.py", "syntax_error")])

    def test_errors_and_symbols(self):
        self.put("bad.py", "def (")
        self.put("pyproject.toml", "broken = [")
        self.put("tests/data.py", "async def f():\n    pass\nclass 猫:\n    def inner(self): pass")
        self.put("test_unit.py")
        self.put("unit_test.py")
        self.scan()
        self.assertEqual(self.coverage["files_skipped"], 2)
        self.assertEqual(self.coverage["unsupported_syntax"], 1)
        self.assertEqual(self.coverage["completeness"], [])
        self.assertEqual({d["path"] for d in self.diagnostics}, {"bad.py", "pyproject.toml"})
        self.assertEqual({n["display_name"] for n in self.nodes.values() if n["properties"].get("test")},
                         {"tests/data.py", "unit_test.py", "test_unit.py"})
        self.assertEqual([(n["display_name"], p["symbol_kind"], p["start_line"], p["start_column"],
                           p["end_line"], p["end_column"]) for n in self.nodes.values()
                          if n["kind"] == "symbol" for p in [n["properties"]]],
                         [("f", "function", 1, 1, 2, 9), ("猫", "class", 3, 1, 4, 26)])

    def test_boundary(self):
        marker = self.root / "executed"
        for path in ("setup.py", "sitecustomize.py", "json.py", "pkg/__init__.py"):
            self.put(path, 'open("executed", "w").close()')
        self.put("run.py", "import pkg")
        for directory in (".git", ".venv", "venv", ".tox", "__pycache__", "node_modules",
                          ".cache", ".depgraph", ".hg", ".next", ".output", ".svn",
                          ".turbo", ".astro", "target", "dist", "build"):
            self.put(directory + "/bad.py", "invalid syntax")
        outside = self.root.parent / "secret.py"
        outside.write_text("import should_never_appear")
        (self.root / "escape.py").symlink_to(outside)
        (self.root / "escape").symlink_to(self.root.parent)
        self.put("huge.py", "#" * (2**20 + 1))
        data = self.scan()
        self.assertFalse(marker.exists())
        self.assertFalse(list(self.root.rglob("*.pyc")))
        self.assertNotIn(b"should_never_appear", data)
        self.assertEqual(len(self.files), 6)
        self.assertEqual(self.files["huge.py"]["reason"], "file_limit")
        self.assertEqual({d["properties"]["entry"] for d in self.diagnostics
                          if d["code"] == "symlink_rejected"}, {"escape", "escape.py"})

    def test_generated_files_do_not_spend_inventory_budget(self):
        self.put("target/debug/ignored.py")
        self.put("ignored.py")
        self.put("z/app.py")
        listing = self.root.parent / "inventory.json"
        paths = [f"target/debug/{i}.py" for i in range(50_001)]
        paths.extend(["target/debug/ignored.py", "z/app.py"])
        listing.write_text(json.dumps(dict(contract_version="depgraph-repository-file-inventory-v1",
                                           paths=paths)))
        output = self.invoke("--root", ".", "--scan-id", "test", "--inventory-file", listing)
        events = [json.loads(line) for line in output.splitlines()]
        self.assertEqual([e["path"] for e in events if e["event"] == "file_completed"], ["z/app.py"])
        self.assertEqual(events[-1]["coverage"]["reasons"], [])

    def test_inventory_cannot_follow_links_or_escape(self):
        self.put("main.py")
        (self.root / "link").symlink_to(self.root.parent)
        listing = self.root.parent / "inventory.json"
        def write(paths):
            listing.write_text(json.dumps(dict(contract_version="depgraph-repository-file-inventory-v1",
                                               paths=paths)))
        args = ("--root", ".", "--scan-id", "test", "--inventory-file", listing)
        write(["link/secret.py", "main.py"])
        events = [json.loads(line) for line in self.invoke(*args).splitlines()]
        self.assertEqual(events[-1]["coverage"]["reasons"], ["symlink_rejected"])
        self.assertEqual(events[-1]["coverage"]["files_analyzed"], 1)
        write(["../secret.py"])
        self.assertEqual(self.invoke(*args, code=2), b"")

    def test_determinism(self):
        self.put("日本.py", "import os\nimport os")
        self.put("a.py", "import 日本")
        first = self.scan()
        self.assertEqual(self.scan(), first)
        nodes, edges, sites = self.nodes, self.edges, self.sites
        self.scan("another")
        self.assertEqual((self.nodes, self.edges, self.sites), (nodes, edges, sites))
        self.assertEqual(self.coverage["completeness"], ["syntax-complete"])

    def test_file_nodes_carry_the_hash_of_their_raw_bytes(self):
        contents = {
            "abc.py": b"abc",
            "empty.py": b"",
            "bom_crlf.py": b"\xef\xbb\xbfx = 1\r\n",
            "lf.py": b"x = 1\n",
            "broken.py": b"def (",
            "latin.py": b"# \xe9\n",
            "pyproject.toml": b"[project]\nname = 'demo'\n",
        }
        for path, raw in contents.items():
            (self.root / path).write_bytes(raw)
        self.put("huge.py", "#" * (2**20 + 1))
        self.scan()
        files = {n["properties"]["path"]: n for n in self.nodes.values() if n["kind"] == "file"}
        self.assertEqual(self.files["latin.py"]["reason"], "invalid_utf8")
        # 上限を超えて読み切れないファイルには、不完全なハッシュを付けない。
        self.assertEqual(self.files["huge.py"]["reason"], "file_limit")
        self.assertNotIn("content_hash", files.pop("huge.py")["properties"])
        # 既存の Go / Rust / Web ワーカーと同じ値を固定する。
        self.assertEqual(files["abc.py"]["properties"]["content_hash"],
                         "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual({path: n["properties"]["content_hash"] for path, n in files.items()},
                         {path: "sha256:" + hashlib.sha256(raw).hexdigest()
                          for path, raw in contents.items()})

    def test_content_changes_update_the_hash_but_not_the_file_id(self):
        def file():
            self.scan()
            node, = [n for n in self.nodes.values() if n["kind"] == "file"]
            return node["id"], node["properties"]["content_hash"]
        self.put("a.py", "def run():\n    return 1\n")
        before = file()
        self.put("a.py", "def run():\n    return 2\n")
        after = file()
        self.assertEqual(before[0], after[0])
        self.assertNotEqual(before[1], after[1])

    def test_limits_and_special_files(self):
        self.put("d/" * 33 + "nested.py")
        self.put("root.py")
        os.mkfifo(self.root / "pipe.py")
        self.scan()
        self.assertEqual(set(self.files), {"root.py"})
        self.assertEqual(self.coverage["reasons"], ["depth_limit", "special_file"])

    def test_literal_relative_and_missing_module(self):
        self.put("pkg/__init__.py")
        self.put("pkg/mod.py")
        self.put("pkg/user.py", 'importlib.import_module(".mod", package="pkg")\n'
                 'from . import missing')
        self.scan()
        self.assertEqual(self.targets(), {"pkg.mod": ("resolved", "pkg/mod.py"),
                                          ".missing": ("unresolved", ".missing")})

    def test_stable_ids_and_unicode_span(self):
        self.put("日本.py", "def 猫(): pass")
        self.scan()
        symbol, = [n for n in self.nodes.values() if n["kind"] == "symbol"]
        identity = symbol["properties"]["canonical_identity"]
        encoded = json.dumps(identity, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        self.assertEqual(symbol["id"], "symbol:sha256:" + hashlib.sha256(encoded.encode()).hexdigest())
        self.assertEqual(symbol["properties"]["end_column"], 16)

    def test_config_and_duplicate_declarations(self):
        self.put("setup.cfg", "[metadata]\nname=from-cfg\n[options]\ninstall_requires = lib")
        self.put("requirements.txt", "lib")
        self.put("main.py", "import lib")
        self.scan()
        self.assertEqual(self.targets(), {"lib": ("external", "lib")})
        self.assertEqual([self.nodes[s["source"]]["display_name"] for s in self.sites
                          if s["kind"] == "package_dependency"], ["from-cfg", "from-cfg"])

    def test_entry_points_mark_the_module_file_of_each_manifest(self):
        self.put("pyproject.toml", """
[project.scripts]
run = "app.cli:main"
missing = "app.missing:main"
[project.gui-scripts]
window = "flat:Window.open [gui]"
[project.entry-points."app.plugins"]
plugin = "app.plugins [gui]"
nameless = ":main"
invalid = 1
[tool.poetry.scripts]
short = "app.poetry:main"
long = {reference = "app.table:main", type = "console"}
old = {callable = "app.callable:main", extras = ["cli"]}
file = {reference = "tools/run.py", type = "file"}
outside = {reference = "../outside.py", type = "file"}
broken = {type = "file"}
[tool.poetry.plugins."app.plugins"]
poetry = "app.poetry_plugin:Plugin"
""")
        self.put("nested/pyproject.toml", "[project.scripts]\nrun = 'app.cli:main'")
        self.put("broken/pyproject.toml", "[project]\nscripts = 1\ndependencies = ['lib']")
        for path in ("src/app/cli.py", "src/app/plugins/__init__.py", "src/app/poetry.py",
                     "src/app/table.py", "src/app/callable.py", "src/app/poetry_plugin.py",
                     "src/app/plugins.py", "src/app/other.py", "src/__init__.py", "app/cli.py", "flat.py",
                     "tools/run.py", "tools/other.py", "nested/app/cli.py"):
            self.put(path)
        self.scan()
        self.assertEqual(
            {n["display_name"] for n in self.nodes.values() if n["properties"].get("entry_point")},
            {"src/app/cli.py", "app/cli.py", "src/app/plugins/__init__.py", "src/app/poetry.py",
             "src/app/table.py", "src/app/callable.py", "src/app/poetry_plugin.py", "flat.py",
             "tools/run.py", "nested/app/cli.py"})
        self.assertIn("lib", {s["specifier"] for s in self.sites})

    def test_cli(self):
        self.assertIn(b"protocol 1.0", self.invoke("--version"))
        self.assertEqual(self.invoke("--root", "missing", "--scan-id", "test", code=2), b"")
        self.assertEqual(self.invoke("--unknown", code=2), b"")
        self.scan()
        self.assertEqual(self.coverage["files_discovered"], 0)


if __name__ == "__main__":
    unittest.main()
