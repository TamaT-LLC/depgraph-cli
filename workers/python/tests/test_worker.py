import hashlib
import json
import os
from pathlib import Path, PurePosixPath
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
        self.assertEqual({(s["id"], target) for s in self.sites for target in s["target_ids"]},
                         {(e["site_id"], e["target"]) for e in self.edges if "site_id" in e})
        return data

    def imported_files(self):
        """import を (書かれたファイル, 表記) から (状態, 対象) への表にする。"""
        return {(s["evidence"][0]["path"], s["specifier"]):
                (s["resolution_status"], *sorted(self.nodes[t]["display_name"]
                                                 for t in s["target_ids"]))
                for s in self.sites if not s["kind"].startswith("package_")}

    def targets(self):
        return {specifier: target for (_, specifier), target in self.imported_files().items()}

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

    def declared(self):
        """依存宣言を (宣言元, 依存名) から (状態, 対象の locator) への表にする。"""
        return {(self.nodes[s["source"]]["properties"]["path"], s["specifier"]):
                (s["resolution_status"], *(self.nodes[t]["locator"] for t in s["target_ids"]))
                for s in self.sites if s["kind"] == "package_dependency"}

    def test_uv_sources_point_to_packages_of_the_repository(self):
        self.put("pyproject.toml", """
[project]
name = "app"
dependencies = ["core", "Lib_X[extra]>=1", "plain", "twin", "missing", "remote", "split"]
[tool.uv.workspace]
members = ["packages/*", "nested/**/deep"]
exclude = ["packages/old*"]
[tool.uv.sources]
core = { workspace = true }
lib-x = { path = "libs/x", editable = true }
twin = { workspace = true }
missing = { path = "../outside" }
remote = { git = "https://example.test/remote" }
split = [{ path = "libs/x", marker = "a" }, { path = "packages/core", marker = "b" },
         { index = "private", marker = "c" }]
""")
        for path, name in (("packages/core", "Core"), ("libs/x", "lib.x"), ("packages/plain", "plain"),
                           ("packages/one", "twin"), ("packages/two", "twin"),
                           # メンバーでないものは、同じ名前でも数えない。
                           ("packages/old-core", "core"), ("examples/core", "core")):
            self.put(path + "/pyproject.toml", f'[project]\nname = "{name}"')
        # メンバーには、workspace のルートにある取得元も効く。
        self.put("packages/member/pyproject.toml", """
[project]
name = "member"
dependencies = ["core", "lib-x", "other"]
[tool.uv.sources]
lib-x = { path = "../plain" }
other = { workspace = "../../elsewhere" }
""")
        self.put("packages/member/requirements.txt", "core\nlib-x")
        self.put("packages/member/use.py", "import core, lib_x")
        self.put("elsewhere/pyproject.toml", "[tool.uv.workspace]\nmembers = ['./other/', 'core']")
        for path in ("nested/deep", "nested/a/b/deep", "nested/a", "packages/old-app"):
            self.put(path + "/pyproject.toml", '[project]\ndependencies = ["core"]')
        self.put("elsewhere/other/pyproject.toml", '[project]\nname = "other"')
        self.put("elsewhere/core/pyproject.toml", '[project]\nname = "core"')
        self.scan()
        package = "package://python/"
        core, x = package + "packages/core", package + "libs/x"
        declared = self.declared()
        split = declared.pop((".", "split"))
        self.assertEqual(split[0], "candidates")
        self.assertEqual(set(split[1:]), {core, x, "pypi://split"})
        self.assertEqual(declared, {
            (".", "core"): ("resolved", core), (".", "Lib_X"): ("resolved", x),
            (".", "plain"): ("external", "pypi://plain"),
            (".", "twin"): ("unresolved", "unknown://python/twin"),
            (".", "missing"): ("unresolved", "unknown://python/missing"),
            (".", "remote"): ("external", "pypi://remote"),
            # requirements.txt には uv の取得元が効かない。
            ("packages/member", "core"): ("external", "pypi://core"),
            ("packages/member", "lib-x"): ("external", "pypi://lib-x"),
            ("packages/member", "other"): ("resolved", package + "elsewhere/other"),
            ("nested/deep", "core"): ("resolved", core), ("nested/a/b/deep", "core"): ("resolved", core),
            ("nested/a", "core"): ("external", "pypi://core"),
            ("packages/old-app", "core"): ("external", "pypi://core"),
        })
        self.assertEqual([self.nodes[s["target_ids"][0]]["locator"] for s in self.sites
                          if s["evidence"][0]["path"] == "packages/member/pyproject.toml"],
                         [core, package + "packages/plain", package + "elsewhere/other"])
        self.assertEqual(self.targets(), {"core": ("resolved", "Core"), "lib_x": ("resolved", "plain")})
        self.assertEqual([(d["code"], d["path"], d["properties"]["dependency"])
                          for d in self.diagnostics],
                         [("local_dependency_not_found", "pyproject.toml", name)
                          for name in ("twin", "missing")])

    def test_poetry_paths_and_file_urls_point_to_packages_of_the_repository(self):
        self.put("app/pyproject.toml", """
[project]
name = "app"
dependencies = ["both", "url @ file:../libs/b ; python_version > '3'",
                "rooted @ file:///${PROJECT_ROOT}/lib", "absolute @ file:///libs/b",
                "web @ https://example.test/web.whl", "above @ file:../../libs/b"]
[tool.poetry.dependencies]
python = { path = "../libs/b" }
both = { path = "../libs/b", develop = true }
url = { develop = true }
plain = "*"
archive = { path = "../libs/archive.whl" }
absent = { path = "../libs/absent" }
""")
        self.put("app/lib/setup.cfg", "[metadata]\nname = rooted")
        self.put("libs/b/pyproject.toml", '[project]\nname = "b"')
        self.put("requirements.txt", "b @ file:./libs/b")
        self.put("app/requirements.txt", "commented==1  # fork @ file:../libs/b\n"
                 "extra [one,two] @ file:../libs/b\nhashed @ file:../libs/b \\\n"
                 "  --hash=sha256:0\nitself @ file:.\ninner @ file:../libs#subdirectory=b\n"
                 "packed @ file:b.tar.gz#subdirectory=b\nlegacy @ file:../legacy")
        self.put("legacy/setup.py")
        self.scan()
        b = ("resolved", "package://python/libs/b")
        self.assertEqual(self.declared(), {
            ("app", "both"): b, ("app", "url"): b, (".", "b"): b,
            ("app", "rooted"): ("resolved", "package://python/app/lib"),
            ("app", "absolute"): ("unresolved", "unknown://python/absolute"),
            ("app", "above"): ("unresolved", "unknown://python/above"),
            ("app", "web"): ("external", "pypi://web"), ("app", "plain"): ("external", "pypi://plain"),
            ("app", "archive"): ("external", "pypi://archive"),
            ("app", "absent"): ("unresolved", "unknown://python/absent"),
            ("app", "commented"): ("external", "pypi://commented"),
            ("app", "extra"): b, ("app", "hashed"): b, ("app", "inner"): b,
            ("app", "itself"): ("external", "pypi://itself"),
            ("app", "packed"): ("external", "pypi://packed"),
            ("app", "legacy"): ("external", "pypi://legacy"),
        })
        self.assertEqual({d["code"] for d in self.diagnostics}, {"local_dependency_not_found"})

    def test_file_urls_drop_comments_fragments_and_percent_encoding(self):
        self.put("libs/my lib/pyproject.toml", '[project]\nname = "b"')
        self.put("requirements.txt", "b @ file:./libs/my%20lib  # local\n"
                 "c @ file:libs/my%20lib#egg=c\nd@file:libs/my lib\n"
                 "e @ file:libs/my lib --config-settings=x=y\nf @ file:localhost-f\n"
                 "g @ file://localhost/libs/my lib")
        self.put("localhost-f/pyproject.toml")
        self.scan()
        target = ("resolved", "package://python/libs/my lib")
        self.assertEqual(self.declared(), {
            **{(".", name): target for name in "bcde"},
            (".", "f"): ("resolved", "package://python/localhost-f"),
            (".", "g"): ("unresolved", "unknown://python/g")})

    def test_sources_beside_the_manifest_win_over_the_workspace_root(self):
        self.put("pyproject.toml", '[tool.uv.workspace]\nmembers = ["*"]\n[tool.uv.sources]\n'
                 'core = { workspace = true }\nother = { workspace = true }\n'
                 '[tool.poetry.dependencies]\nroot-only = { path = "core" }')
        for name in ("core", "other"):
            self.put(f"{name}/pyproject.toml", f'[project]\nname = "{name}"')
        self.put("member/pyproject.toml", '[project]\ndependencies = ["core"]\n'
                 '[tool.poetry.dependencies]\nboth = { path = "../core" }\n'
                 '[tool.uv.sources]\ncore = { git = "https://example.test/core" }\n'
                 'both = { index = "private" }\nlocal = { path = "../core" }')
        # 動的な依存にも uv の取得元が効く。
        self.put("member/setup.cfg", "[options]\ninstall_requires =\n    local\n    other\n    root-only")
        self.scan()
        self.assertEqual(self.declared(), {
            ("member", "core"): ("external", "pypi://core"),
            ("member", "both"): ("external", "pypi://both"),
            ("member", "local"): ("resolved", "package://python/core"),
            ("member", "other"): ("resolved", "package://python/other"),
            # Poetry の取得元は uv のメンバーに効かない。
            ("member", "root-only"): ("external", "pypi://root-only"),
            (".", "root-only"): ("resolved", "package://python/core"),
        })

    def test_a_manifest_with_too_many_sources_of_a_dependency_is_skipped(self):
        for path, count in (("most", 64), ("over", 65)):
            sources = ",".join(['{ path = "x" }'] * count)
            self.put(path + "/pyproject.toml",
                     f'[project]\ndependencies = ["a"]\n[tool.uv.sources]\na = [{sources}]')
            self.put(path + "/x/pyproject.toml")
        self.scan()
        self.assertEqual(self.declared(), {("most", "a"): ("resolved", "package://python/most/x")})
        self.assertEqual([(d["code"], d["path"]) for d in self.diagnostics],
                         [("fact_limit", "over/pyproject.toml")])

    def test_imports_use_the_best_declaration_of_a_dependency(self):
        self.put("pyproject.toml", '[project]\ndependencies = ["far", "near"]')
        self.put("requirements-dev.txt", "far @ file:../far\nnear @ file:near")
        self.put("requirements.txt", "near")
        self.put("near/pyproject.toml", '[project]\nname = "near"')
        self.put("broken/pyproject.toml", "[project")
        self.put("requirements-broken.txt", "broken @ file:broken")
        self.put("use.py", "import far\nimport near\nimport broken")
        self.scan()
        self.assertEqual(self.targets(), {"far": ("external", "far"), "near": ("resolved", "near"),
                                          "broken": ("unresolved", "broken")})
        self.assertEqual({d["code"] for d in self.diagnostics},
                         {"local_dependency_not_found", "invalid_manifest"})

    def test_absolute_imports_start_at_the_project_of_the_file(self):
        # 独立した2つのプロジェクトが、同じ名前のパッケージを持つ。
        for project in ("", "services/billing/"):
            self.put(project + "app/__init__.py")
            self.put(project + "app/config.py")
        self.put("app/root_only.py")
        self.put("services/billing/setup.cfg", "[metadata]\nname = billing")
        self.put("services/billing/app/main.py", "from app.config import NAME\n"
                 "import app.root_only\nimport shared\nimport services.billing.app.config")
        self.put("services/mail/pyproject.toml", '[project]\nname = "mail"')
        # 道具の設定だけのファイルは、プロジェクトを分けない。
        self.put("services/mail/tests/setup.cfg", "[flake8]\nmax-line-length = 99")
        self.put("services/mail/tests/pyproject.toml", "[tool.ruff]")
        self.put("services/mail/src/mailer/send.py")
        self.put("services/mail/src/tests/helper.py")
        self.put("services/mail/tests/test_send.py",
                 "from mailer.send import send\nimport app.config\nimport src.mailer.send")
        self.put("shared.py")
        self.put("src/settings.py")
        self.put("tests/test_settings.py", "from src.settings import X\nimport settings\n"
                 "import mailer.send")
        self.scan()
        billing, mail, root = ("services/billing/app/main.py", "services/mail/tests/test_send.py",
                               "tests/test_settings.py")
        self.assertEqual(self.imported_files(), {
            (billing, "app.config.NAME"): ("resolved", "services/billing/app/config.py"),
            # 自分のプロジェクトの app に隠れるので、ルートの app には結ばない。
            (billing, "app.root_only"): ("unresolved", "app.root_only"),
            (billing, "shared"): ("resolved", "shared.py"),
            (billing, "services.billing.app.config"): ("resolved", "services/billing/app/config.py"),
            (mail, "mailer.send.send"): ("resolved", "services/mail/src/mailer/send.py"),
            (mail, "app.config"): ("resolved", "app/config.py"),
            (mail, "src.mailer.send"): ("resolved", "services/mail/src/mailer/send.py"),
            (root, "src.settings.X"): ("resolved", "src/settings.py"),
            (root, "settings"): ("resolved", "src/settings.py"),
            # ほかのプロジェクトにだけある名前は結ばない。
            (root, "mailer.send"): ("unresolved", "mailer.send"),
        })

    def test_absolute_imports_reach_the_declared_projects_of_the_repository(self):
        self.put("pyproject.toml", '[tool.uv.workspace]\nmembers = ["packages/*"]')
        sources = "".join(f"{name} = {{ workspace = true }}\n" for name in ("seeds-core", "flat", "acme-a"))
        sources += 'acme-b = [{ workspace = true, marker = "a" }, { index = "private", marker = "b" }]'
        self.put("packages/feeder/pyproject.toml", '[project]\nname = "feeder"\ndependencies = '
                 f'["seeds-core", "flat", "acme-a", "acme-b"]\n[tool.uv.sources]\n{sources}')
        for name in ("seeds-core", "acme-a", "acme-b", "undeclared"):
            self.put(f"packages/{name}/pyproject.toml", f'[project]\nname = "{name}"')
        self.put("packages/seeds-core/src/seeds/bar.py")
        self.put("packages/seeds-core/src/tools/fmt.py")
        self.put("packages/seeds-core/src/logging.py")
        self.put("packages/seeds-core/tests/helper.py")
        self.put("packages/seeds-core/conftest.py")
        self.put("packages/flat/pyproject.toml", '[project]\nname = "flat"')
        self.put("packages/flat/flat/__init__.py")
        self.put("packages/flat/docs/conf.py")
        self.put("tools/fmt.py")
        self.put("packages/undeclared/src/undeclared/x.py")
        # 名前空間パッケージは、宣言した依存先どうしで合わさる。
        for name in ("a", "b"):
            self.put(f"packages/acme-{name}/src/acme/{name}.py")
            self.put(f"packages/acme-{name}/src/acme/both.py")
            self.put(f"packages/acme-{name}/src/legacy/__init__.py")
        self.put("packages/acme-a/src/legacy/only_a.py")
        self.put("packages/feeder/src/acme/own.py")
        self.put("acme/root_only.py")
        self.put("packages/feeder/requirements.txt", "requests")
        self.put("packages/feeder/src/feeder/main.py", "from seeds.bar import sow\nimport acme.a\n"
                 "from acme import b, both, own\nimport acme.root_only\nimport undeclared.x\n"
                 "import tests.helper, conftest, tools.fmt, flat, docs.conf\n"
                 "from legacy import only_a\nimport seeds_core\nimport requests\nimport logging")
        # 下のマニフェストが取得元を決めていれば、外部の候補を足さない。
        self.put("packages/feeder/src/inner/requirements.txt", "acme-b @ file:../../../acme-b")
        self.put("packages/feeder/src/inner/use.py", "import acme.b as inner_b")
        self.scan()
        imported = self.imported_files()
        self.assertEqual(imported.pop(("packages/feeder/src/inner/use.py", "acme.b")),
                         ("resolved", "packages/acme-b/src/acme/b.py"))
        self.assertEqual({spec: target for (_, spec), target in imported.items()}, {
            "logging": ("external", "logging"),
            "seeds.bar.sow": ("resolved", "packages/seeds-core/src/seeds/bar.py"),
            "acme.a": ("resolved", "packages/acme-a/src/acme/a.py"),
            # 環境によって外から取る依存は、外部のパッケージも候補にする。
            "acme.b": ("candidates", "acme-b", "packages/acme-b/src/acme/b.py"),
            "acme.both": ("candidates", "acme-b", "packages/acme-a/src/acme/both.py",
                          "packages/acme-b/src/acme/both.py"),
            "acme.own": ("resolved", "packages/feeder/src/acme/own.py"),
            "acme.root_only": ("unresolved", "acme.root_only"),
            "undeclared.x": ("unresolved", "undeclared.x"),
            "tests.helper": ("unresolved", "tests.helper"), "conftest": ("unresolved", "conftest"),
            "docs.conf": ("unresolved", "docs.conf"),
            "tools.fmt": ("resolved", "packages/seeds-core/src/tools/fmt.py"),
            "flat": ("resolved", "packages/flat/flat/__init__.py"),
            "legacy.only_a": ("resolved", "packages/acme-a/src/legacy/only_a.py"),
            # ファイルが見つからなければ、依存宣言と同じパッケージに結ぶ。
            "seeds_core": ("resolved", "seeds-core"),
            "requests": ("external", "requests"),
        })

    def test_absolute_imports_follow_the_order_of_the_module_search_path(self):
        self.put("libs/shared/pyproject.toml", '[project]\nname = "shared"')
        self.put("libs/shared/src/shared/__init__.py")
        self.put("libs/shared/src/shared/config.py")
        self.put("libs/tools/pyproject.toml", '[project]\nname = "tools"')
        self.put("libs/tools/tools/fmt.py")
        self.put("tools/fmt.py")
        self.put("libs/mix/pyproject.toml", '[project]\nname = "mix"')
        self.put("libs/mix/mix/__init__.py")
        self.put("libs/mix/helpers/x.py")
        self.put("libs/mix/src/build_ext.py")
        self.put("svc/pyproject.toml", '[project]\ndependencies = ["shared", "tools", "mix"]\n'
                 + "[tool.uv.sources]\n" + "".join(f'{name} = {{ path = "../libs/{name}" }}\n'
                                                   for name in ("shared", "tools", "mix")))
        self.put("svc/shared/config.py")
        self.put("svc/app/__init__.py")
        self.put("svc/src/app/__init__.py")
        self.put("svc/src/app/only.py")
        self.put("svc/src/types.py")
        self.put("svc/email/message.py")
        self.put("svc/queue.py")
        self.put("json.py")
        # ルートから探すときも、通常のパッケージを優先する。
        self.put("common/config.py")
        self.put("src/common/__init__.py")
        self.put("src/common/config.py")
        self.put("svc/main.py", "import common.config\nimport app.only\n"
                 "import shared.config\nimport tools.fmt\nimport mix\nimport helpers.x\n"
                 "from app import public\nimport types\nfrom email.message import Message\n"
                 "import queue\nimport json")
        self.scan()
        self.assertEqual(self.targets(), {
            # 名前空間パッケージの svc/shared より、依存先の通常のパッケージを優先する。
            "shared.config": ("resolved", "libs/shared/src/shared/config.py"),
            "tools.fmt": ("resolved", "libs/tools/tools/fmt.py"),
            "mix": ("resolved", "libs/mix/mix/__init__.py"),
            "helpers.x": ("unresolved", "helpers.x"),
            # src/app は svc/app に隠れる。
            "app.only": ("unresolved", "app.only"), "app.public": ("resolved", "svc/app/__init__.py"),
            "common.config": ("resolved", "src/common/config.py"),
            # 標準モジュールより先に見つかるのは、プロジェクト直下のモジュールだけ。
            "types": ("external", "types"), "email.message.Message": ("external", "email"),
            "queue": ("resolved", "svc/queue.py"), "json": ("external", "json"),
        })

    def test_a_launcher_does_not_hide_the_package_in_src(self):
        self.put("app.py", "from app.config import X")
        self.put("src/app/__init__.py")
        self.put("src/app/config.py")
        self.put("src/app/main.py", "from app import config\nimport app.config\nimport app")
        self.put("tests/test_app.py", "import app.config\nimport app")
        self.scan()
        config, package = ("resolved", "src/app/config.py"), ("resolved", "src/app/__init__.py")
        self.assertEqual(self.imported_files(), {
            ("app.py", "app.config.X"): config,
            ("src/app/main.py", "app.config"): config, ("src/app/main.py", "app"): package,
            ("tests/test_app.py", "app.config"): config,
            ("tests/test_app.py", "app"): ("resolved", "app.py"),
        })

    def test_configured_source_roots_are_searched(self):
        settings = {
            "uv": '[tool.uv.build-backend]\nmodule-root = "lib/"',
            "pdm": '[tool.pdm.build]\npackage-dir = "./lib"',
            "maturin": '[tool.maturin]\npython-source = "lib"',
            "find": '[tool.setuptools.packages.find]\nwhere = ["lib"]',
            "dir": '[tool.setuptools.package-dir]\n"" = "lib"',
            "named": '[tool.setuptools.package-dir]\n"pkg_named" = "lib/pkg_named"',
            "poetry": '[tool.poetry]\npackages = [{ include = "pkg_poetry", from = "lib" }]',
            "hatch": '[tool.hatch.build.targets.wheel]\npackages = ["lib/pkg_hatch"]',
            "sources": '[tool.hatch.build]\nsources = ["lib"]',
            "mapping": '[tool.hatch.build.targets.wheel.sources]\n"lib" = ""',
            "same": '[tool.hatch.build.targets.wheel.sources]\n"lib/pkg_same" = "pkg_same"',
            # 同じ起点になる指定は、いくつあっても1つと数える。
            "many": "[tool.poetry]\npackages = [" + '{ include = "a" }, ' * 65
                    + '{ include = "pkg_many", from = "lib" }]',
        }
        for name, text in settings.items():
            self.put(f"{name}/pyproject.toml", text + f'\n[project.scripts]\nrun = "pkg_{name}.cli:main"')
        for name, text in {"cfg_dir": "[options]\npackage_dir =\n    = lib",
                           "cfg_find": "[options.packages.find]\nwhere =\n    lib\n    other"}.items():
            settings[name] = text
            self.put(f"{name}/setup.cfg", "[metadata]\nname = x\n" + text)
        for name in settings:
            self.put(f"{name}/lib/pkg_{name}/__init__.py")
            self.put(f"{name}/lib/pkg_{name}/cli.py")
            self.put(f"{name}/use.py", f"from pkg_{name}.cli import main")
        # 置き場所は、隣の setup.cfg で決めてもよい。ディレクトリの外も指せる。
        self.put("pair/pyproject.toml", '[project.scripts]\nrun = "pkg_pair.cli:main"')
        self.put("pair/setup.cfg", "[options]\npackage_dir = =lib")
        self.put("pair/lib/pkg_pair/cli.py")
        self.put("crates/ext/pyproject.toml", '[tool.maturin]\npython-source = "../../python"\n'
                 '[project.scripts]\nrun = "pkg_up.cli:main"')
        self.put("python/pkg_up/cli.py")
        # 推測した src/ より、設定した起点を優先する。
        self.put("uv/src/pkg_uv/cli.py")
        # リポジトリ内の依存先でも、設定した起点から探す。
        self.put("user/pyproject.toml", '[project]\ndependencies = ["uv @ file:../uv"]')
        self.put("user/use.py", "import pkg_uv.cli")
        self.scan()
        self.assertEqual(self.imported_files(), {
            ("user/use.py", "pkg_uv.cli"): ("resolved", "uv/lib/pkg_uv/cli.py"),
            **{(f"{name}/use.py", f"pkg_{name}.cli.main"): ("resolved", f"{name}/lib/pkg_{name}/cli.py")
               for name in settings}})
        self.assertEqual({n["display_name"] for n in self.nodes.values()
                          if n["properties"].get("entry_point")},
                         {*(f"{name}/lib/pkg_{name}/cli.py" for name in settings if "cfg" not in name),
                          # どちらをビルドが使うかは決められない。
                          "uv/src/pkg_uv/cli.py", "pair/lib/pkg_pair/cli.py", "python/pkg_up/cli.py"})
        self.assertEqual(self.diagnostics, [])

    def test_configured_source_roots_follow_the_rules_of_each_tool(self):
        # packages の親ではなく、sources にある起点だけを使う。
        self.put("hatch/pyproject.toml", '[project]\ndependencies = ["redis"]\n'
                 '[tool.hatch.build]\nsources = ["old"]\npackages = ["old/pkg"]\n'
                 '[tool.hatch.build.targets.wheel]\npackages = ["src/acme/plug"]\nsources = ["src"]')
        self.put("hatch/src/acme/redis/__init__.py")
        self.put("hatch/src/acme/plug/use.py", "import redis\nimport acme.plug.use\nimport pkg")
        self.put("hatch/old/pkg/__init__.py")
        # 設定した起点を、プロジェクトのディレクトリより優先する。
        self.put("nested/app/pyproject.toml", '[tool.maturin]\npython-source = "lib"')
        self.put("nested/app/lib/pkg/__init__.py")
        self.put("nested/app/pkg/__init__.py")
        self.put("nested/app/use.py", "import pkg")
        self.put("flat/pyproject.toml", '[tool.poetry]\nname = "flat"\npackages = [{ include = "flat" }, '
                 '{ include = "other", from = "lib" }, '
                 '{ include = "helpers", from = "tests", format = "sdist" }]')
        self.put("flat/flat/core.py")
        self.put("flat/lib/other/core.py")
        self.put("flat/tests/helpers/__init__.py")
        self.put("user/pyproject.toml", '[project]\ndependencies = ["flat @ file:../flat"]')
        self.put("user/use.py", "import flat.core, other.core, tests.helpers, helpers")
        self.scan()
        self.assertEqual(self.imported_files(), {
            ("hatch/src/acme/plug/use.py", "redis"): ("external", "redis"),
            ("hatch/src/acme/plug/use.py", "acme.plug.use"): ("resolved", "hatch/src/acme/plug/use.py"),
            ("hatch/src/acme/plug/use.py", "pkg"): ("unresolved", "pkg"),
            ("nested/app/use.py", "pkg"): ("resolved", "nested/app/lib/pkg/__init__.py"),
            ("user/use.py", "flat.core"): ("resolved", "flat/flat/core.py"),
            ("user/use.py", "other.core"): ("resolved", "flat/lib/other/core.py"),
            ("user/use.py", "tests.helpers"): ("unresolved", "tests.helpers"),
            ("user/use.py", "helpers"): ("unresolved", "helpers"),
        })

    def test_unsupported_source_roots_fall_back_to_the_default_layout(self):
        settings = {
            "renamed": '[tool.setuptools.package-dir]\n"acme.plug" = "vendor/plugin"',
            "moved": '[[tool.poetry.packages]]\ninclude = "pkg"\nto = "acme"',
            "mapped": '[tool.hatch.build.targets.wheel.sources]\n"lib" = "acme"',
            "typed": "[tool.maturin]\npython-source = 1",
            "listed": '[tool.setuptools.packages.find]\nwhere = "lib"',
            "outside": '[tool.uv.build-backend]\nmodule-root = "../../lib"',
        }
        for name, text in settings.items():
            self.put(f"{name}/pyproject.toml", text)
            self.put(f"{name}/src/pkg/__init__.py")
            self.put(f"{name}/use.py", "import pkg")
        self.scan()
        self.assertEqual(self.imported_files(), {
            (f"{name}/use.py", "pkg"): ("resolved", f"{name}/src/pkg/__init__.py") for name in settings})
        self.assertEqual({(d["code"], d["path"]) for d in self.diagnostics},
                         {("unsupported_source_root", f"{name}/pyproject.toml") for name in settings})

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

    def scopes(self):
        """依存宣言を (宣言元, 依存名, サイトの種別, 範囲の区別) の一覧にする。"""
        return sorted((self.nodes[s["source"]]["properties"]["path"], s["specifier"], s["kind"],
                       *s["evidence"][0].get("properties", {}).items())
                      for s in self.sites if s["kind"].startswith("package_"))

    def test_extras_and_groups_are_declarations_with_their_scope(self):
        extra, group = "package_extra_dependency", "package_group_dependency"
        self.put("std/pyproject.toml", """[project]
name = "Demo.Std"
dependencies = ["requests"]
[project.optional-dependencies]
cli = ["click>=8", "requests[socks]"]
all = ["demo-std[cli]"]
[dependency-groups]
test = ["pytest"]
dev = [{ include-group = "test" }, "rich", "demo_std[all]"]
[tool.uv]
dev-dependencies = ["tomlkit"]
""")
        self.put("std/src/demo/__init__.py", "import requests, click, pytest, rich, tomlkit, other")
        self.put("poetry/pyproject.toml", """[tool.poetry.dependencies]
python = "^3.11"
requests = "^2"
[dependency-groups]
docs = ["sphinx"]
[tool.poetry.group.Docs.dependencies]
Sphinx = { version = "*" }
furo = "*"
[tool.poetry.group.test]
optional = true
[tool.poetry.group.test.dependencies]
pytest = "*"
python = "^3.12"
[tool.poetry.dev-dependencies]
rich = "*"
""")
        self.put("poetry/demo/__init__.py", "import requests, pytest, rich, sphinx, furo")
        self.put("cfg/setup.cfg", "[metadata]\nname = cfg\n[options]\ninstall_requires = requests; six\n"
                 "[options.extras_require]\ntest =\n  pytest\n  # note\nall = cfg[test]\n"
                 "lint = ruff>=1; black")
        self.put("cfg/use.py", "import pytest")
        self.scan()
        self.assertEqual(self.scopes(), [
            ("cfg", "black", extra, ("extra", "lint"), ("scope", "extra")),
            ("cfg", "pytest", extra, ("extra", "test"), ("scope", "extra")),
            ("cfg", "requests", "package_dependency"),
            ("cfg", "ruff", extra, ("extra", "lint"), ("scope", "extra")),
            ("cfg", "six", "package_dependency"),
            ("poetry", "furo", group, ("group", "Docs"), ("scope", "group")),
            ("poetry", "pytest", group, ("group", "test"), ("scope", "group")),
            ("poetry", "requests", "package_dependency"),
            ("poetry", "rich", group, ("group", "dev"), ("scope", "group")),
            ("poetry", "sphinx", group, ("group", "docs"), ("scope", "group")),
            ("std", "click", extra, ("extra", "cli"), ("scope", "extra")),
            ("std", "pytest", group, ("group", "test"), ("scope", "group")),
            ("std", "requests", "package_dependency"),
            ("std", "requests", extra, ("extra", "cli"), ("scope", "extra")),
            ("std", "rich", group, ("group", "dev"), ("scope", "group")),
            ("std", "tomlkit", group, ("group", "dev"), ("scope", "group")),
        ])
        self.assertEqual(self.imported_files(), {
            **{("std/src/demo/__init__.py", name): ("external", name)
               for name in ("requests", "click", "pytest", "rich", "tomlkit")},
            ("std/src/demo/__init__.py", "other"): ("unresolved", "other"),
            **{("poetry/demo/__init__.py", name): ("external", name)
               for name in ("requests", "pytest", "rich", "sphinx", "furo")},
            ("cfg/use.py", "pytest"): ("external", "pytest"),
        })
        self.assertEqual(self.diagnostics, [])

    def test_extras_and_groups_use_the_sources_of_the_manifest(self):
        for name in ("one", "two"):
            self.put(f"{name}/pyproject.toml", f'[project]\nname = "{name}"')
            self.put(f"{name}/{name}/__init__.py")
        self.put("uv/pyproject.toml", '[dependency-groups]\ndev = ["one"]\n'
                 '[tool.uv.sources]\none = { path = "../one" }')
        self.put("uv/use.py", "import one")
        self.put("poetry/pyproject.toml", '[tool.poetry.dependencies]\ntwo = "1"\n'
                 '[tool.poetry.group.dev.dependencies]\ntwo = { path = "../two", develop = true }')
        self.put("poetry/use.py", "import two")
        # グループごとに取得元が違えば、どちらも候補にする。
        self.put("fork/pyproject.toml", '[project]\nname = "one"')
        self.put("fork/one/__init__.py")
        self.put("both/pyproject.toml", '[tool.poetry.dependencies]\none = { path = "../one" }\n'
                 '[tool.poetry.group.dev.dependencies]\none = { path = "../fork" }')
        self.put("both/use.py", "import one")
        self.scan()
        self.assertEqual(self.imported_files(), {
            ("uv/use.py", "one"): ("resolved", "one/one/__init__.py"),
            ("poetry/use.py", "two"): ("resolved", "two/two/__init__.py"),
            ("both/use.py", "one"): ("candidates", "fork/one/__init__.py", "one/one/__init__.py"),
        })
        self.assertEqual({s["resolution_status"] for s in self.sites}, {"resolved", "candidates"})

    def test_unreadable_or_dynamic_declarations_are_diagnosed(self):
        self.put("bad/pyproject.toml", '[project]\ndependencies = ["kept"]\n'
                 '[project.optional-dependencies]\na = "text"\n[dependency-groups]\n'
                 'b = [1, { other = "x" }, "also-kept"]')
        self.put("dynamic/pyproject.toml", '[project]\ndynamic = ["version", "dependencies"]')
        self.put("extras/pyproject.toml", '[project]\ndynamic = ["optional-dependencies"]')
        self.put("file/pyproject.toml", '[project]\ndynamic = ["dependencies"]\n'
                 '[tool.setuptools.dynamic]\ndependencies = { file = ["deps.txt"] }')
        # 次の3つは、別の場所から読める。
        self.put("poetry/pyproject.toml", '[project]\ndynamic = ["dependencies"]\n'
                 '[tool.poetry.dependencies]\npython = ">=3.11"')
        self.put("requirements/pyproject.toml", '[project]\ndynamic = ["dependencies"]\n'
                 '[tool.setuptools.dynamic]\ndependencies = { file = "requirements.txt" }')
        self.put("requirements/dev/pyproject.toml", '[project]\ndynamic = ["optional-dependencies"]\n'
                 '[tool.setuptools.dynamic]\n'
                 'optional-dependencies.dev = { file = ["requirements-dev.txt"] }')
        self.put("version/pyproject.toml", '[project]\ndynamic = ["version"]')
        self.scan()
        self.assertEqual([(d["path"], d["code"]) for d in self.diagnostics], [
            ("bad/pyproject.toml", "unsupported_requirement"),
            ("dynamic/pyproject.toml", "dynamic_dependencies"),
            ("extras/pyproject.toml", "dynamic_dependencies"),
            ("file/pyproject.toml", "dynamic_dependencies"),
        ])
        self.assertEqual([s["specifier"] for s in self.sites], ["kept", "also-kept"])

    def test_requirements_files_follow_the_line_rules_of_pip(self):
        self.put("good/requirements.txt", """# uv export
--index-url https://example.test/simple
--pre --no-index
packaging==26.4 \\
    --hash=sha256:81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2 \\
    --hash=sha256:c4b671c41ddb9bf26e543c37723610d28fb6bf7affc4da17cf048d419d2c062a
    # via demo
rich --config-settings="--a=b"
al\\
pha # note
beta \\
  # a comment ends the line
gamma\\""")
        self.put("good/use.py", "import packaging, rich, alpha, beta, gamma")
        for name, line in {"include": "-r other.txt", "constraint": "--constraint=c.txt",
                           "editable": "--pre -e .", "url": "https://example.test/a.whl",
                           "path": "./local", "option": "--unknown", "text": "some words"}.items():
            self.put(f"{name}/requirements.txt", f"known\n{line}\n")
        self.scan()
        self.assertEqual([s["specifier"] for s in self.sites if s["kind"] == "package_dependency"],
                         [*["known"] * 2, "packaging", "rich", "alpha", "beta", "gamma",
                          *["known"] * 5])
        self.assertEqual({status for status, _ in self.targets().values()}, {"external"})
        self.assertEqual([(d["path"].partition("/")[0], d["code"]) for d in self.diagnostics],
                         [(name, "unsupported_requirement") for name in
                          ("constraint", "editable", "include", "option", "path", "text", "url")])

    def test_requirements_files_have_many_names(self):
        for path in ("requirements/base.txt", "requirements/dev.in", "requirements.in",
                     "dev-requirements.txt", "test_requirements.txt", "api/requirements/prod.txt"):
            self.put(path, PurePosixPath(path).parts[-1].replace(".", "-"))
        for path in ("requirements/constraints.txt", "constraints.txt", "notes.txt",
                     "requirements/deep/notes.txt", "requirements/README.md", "myrequirements.txt"):
            self.put(path, "unread")
        self.put("use.py", "import dev_in")
        self.put("dynamic/pyproject.toml", '[project]\ndynamic = ["dependencies"]\n'
                 '[tool.setuptools.dynamic]\ndependencies = { file = "requirements/base.txt" }')
        self.put("dynamic/requirements/base.txt", "base-txt")
        self.scan()
        self.assertEqual(self.declared(), {
            # requirements/ の中のファイルは、その親のパッケージの宣言になる。
            **{(".", name): ("external", f"pypi://{name.replace('_', '-')}") for name in (
                "base-txt", "dev-in", "requirements-in", "dev-requirements-txt",
                "test_requirements-txt")},
            ("api", "prod-txt"): ("external", "pypi://prod-txt"),
            ("dynamic", "base-txt"): ("external", "pypi://base-txt"),
        })
        self.assertEqual(self.targets(), {"dev_in": ("external", "dev-in")})
        self.assertEqual(len(self.files), 9)
        self.assertEqual(self.diagnostics, [])
        self.assertEqual({n["properties"]["path"] for n in self.nodes.values()
                          if n["kind"] == "package_instance"}, {".", "api", "dynamic"})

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
