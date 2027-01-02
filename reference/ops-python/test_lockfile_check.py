"""Unit tests for lockfile_check.py. Packages, versions and advisories are invented; no network."""
from __future__ import annotations

import contextlib
import io
import itertools
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest

import lockfile_check
from lockfile_check import NPM, PYPI, Affected, npm_key, package_name, pypi_key

BAD = "1.14.1"


def advisory(*versions: str, name: str = "shop-http", ecosystem: str = NPM, ranges: object = (), **more: object) -> dict:
    return {"id": "MAL-2099-1", "modified": "2099-01-01T00:00:00Z", "affected": [
        {"package": {"ecosystem": ecosystem, "name": name}, "versions": list(versions), "ranges": list(ranges)}]} | more


def events(*pairs: tuple[str, str], kind: str = "SEMVER") -> dict:
    return {"type": kind, "events": [{key: value} for key, value in pairs]}


def npm3(**packages: object) -> str:
    entries = {f"node_modules/{name}": {"version": version} for name, version in packages.items()}
    return json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "shop"}} | entries})


class InFolder(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, lockfile_check.full_path(folder))
        self.folder = pathlib.Path(folder)
        self.project = self.folder / "project"
        self.project.mkdir()

    def write(self, name: str, content: str | bytes) -> pathlib.Path:
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    def run_tool(self, record: object = None, *projects: object) -> tuple[int, str]:
        self.write("advisory.json", json.dumps(advisory(BAD) if record is None else record))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = lockfile_check.main([str(self.folder / "advisory.json"), *map(str, projects or [self.project])])
        return code, out.getvalue()

    def check_lock(self, file: str, text: str | bytes, ecosystem: str = NPM, **more: object) -> tuple[int, str]:
        for old in self.project.iterdir():
            old.unlink()
        self.write(f"project/{file}", text)
        return self.run_tool(advisory(BAD, ecosystem=ecosystem, **more))


class TestVersions(unittest.TestCase):
    def test_npm_versions_sort_as_semver_says(self) -> None:
        versions = ["0.9.10", "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
                    "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "10.0.0"]
        for low, high in itertools.combinations(versions, 2):
            self.assertLess(npm_key(low), npm_key(high), f"{low} < {high}")
        self.assertEqual(npm_key("1.0.0+build.5"), npm_key("v1.0.0"))

    def test_python_versions_sort_as_pep_440_says(self) -> None:
        versions = ["0.9", "1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0a1.post1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1.dev1",
                    "1.0.post1", "1.0.1", "1.2", "1.10", "2024.1", "1!0.1"]
        for low, high in itertools.combinations(versions, 2):
            self.assertLess(pypi_key(low), pypi_key(high), f"{low} < {high}")
        for one, same in (("1.0", "1.0.0"), ("1.0-BETA.2", "1.0b2"), ("1.0c1", "1.0rc1"), ("1.0-1", "1.0.post1"), ("v2.1+cu118", "2.1")):
            self.assertEqual(pypi_key(one), pypi_key(same), one)

    def test_what_is_no_version_has_no_place_in_the_order(self) -> None:
        for text in ("", "latest", "1.2", "1.2.3.4", "^1.2.3", "１.２.３", "1.2.3\n", "file:../x", "https://git.example.com/x"):
            self.assertIsNone(npm_key(text), text)
        for text in ("", "latest", "1.*", "１.０", "2004d", "git+https://git.example.com/x"):
            self.assertIsNone(pypi_key(text), text)

    def answer(self, version: object, *ranges: dict, versions: tuple[str, ...] = (), ecosystem: str = NPM) -> bool | None:
        return Affected("MAL-2099-1", list(versions), list(ranges)).includes(ecosystem, version)

    def test_ranges(self) -> None:
        fixed = events(("introduced", "1.0.0"), ("fixed", "1.2.0"))
        for version, expected in (("0.9.9", False), ("1.0.0", True), ("1.1.9", True), ("1.2.0-rc.1", True), ("1.2.0", False), ("2.0.0", False)):
            self.assertIs(self.answer(version, fixed), expected, version)
        last = events(("introduced", "0"), ("last_affected", "1.2.0"))
        for version, expected in (("0.0.1-0", True), ("1.2.0", True), ("1.2.1", False)):
            self.assertIs(self.answer(version, last), expected, version)
        one = events(("introduced", BAD), ("last_affected", BAD))
        self.assertIs(self.answer(BAD, one), True)
        self.assertIs(self.answer("1.14.2", one), False)
        mixed = events(("fixed", "3.1.0"), ("introduced", "3.0.0"), ("fixed", "1.2.0"), ("introduced", "1.0.0"))
        for version, expected in (("1.1.0", True), ("2.0.0", False), ("3.0.5", True), ("3.1.0", False)):
            self.assertIs(self.answer(version, mixed), expected, version)
        self.assertIs(self.answer("1.0", events(("introduced", "0"), ("fixed", "1.0.0"), kind="ECOSYSTEM"), ecosystem=PYPI), False)
        self.assertIs(self.answer("5.0.0", events(("introduced", "0"))), True)
        self.assertIs(self.answer("2.0", versions=("2.0.0",), ecosystem=PYPI), True)  # another spelling of the same version
        self.assertIs(self.answer(BAD, versions=(f"v{BAD}",)), True)

    def test_what_cannot_be_compared_is_unknown_and_not_harmless(self) -> None:
        for version in (None, "", "latest", "file:../x", 1, ["1.0.0"], "1." + "9" * 500 + ".0"):
            self.assertIsNone(self.answer(version, versions=(BAD,)), version)
        for odd in ({"type": "GIT", "events": [{"introduced": "0"}]}, {"type": "NEW", "events": [{"introduced": "0"}]}, {"type": "SEMVER"},
                    events(("fixed", "1.0.0")), events(("introduced", "soon")), events(("introduced", "0"), ("limit", "2.0.0")),
                    {"type": "SEMVER", "events": [{"introduced": "0", "fixed": "1.0.0"}]}, {"type": "SEMVER", "events": [None]}):
            self.assertIsNone(self.answer("1.0.0", odd), odd)
        self.assertIsNone(self.answer("1.0.0"))  # the advisory names no version at all
        # Another range may still give the answer, and a list of versions beside a git range is complete
        self.assertIs(self.answer("1.0.0", {"type": "NEW"}, events(("introduced", "0"))), True)
        self.assertIs(self.answer("1.0.0", {"type": "GIT", "events": []}, versions=(BAD,)), False)

    def test_names(self) -> None:
        self.assertEqual(package_name(PYPI, "Shop_Http.Client"), "shop-http-client")
        self.assertEqual(package_name(NPM, "JSONStream"), "JSONStream")  # npm has both spellings, as two packages


class TestLockFiles(InFolder):
    def assert_found(self, file: str, text: str | bytes, ecosystem: str = NPM, **more: object) -> None:
        text = text if isinstance(text, bytes) else text.encode()
        code, out = self.check_lock(file, text, ecosystem, **more)
        self.assertEqual(code, 1, out)
        self.assertIn(f"{BAD}: 잠금 파일에만 있음", out)
        code, out = self.check_lock(file, text.replace(BAD.encode(), b"1.14.0"), ecosystem, **more)
        self.assertEqual(code, 0, out)

    def test_npm(self) -> None:
        self.assert_found("package-lock.json", npm3(**{"shop-http": BAD}))
        self.assert_found("npm-shrinkwrap.json", npm3(**{"@a/b/node_modules/shop-http": BAD}))
        self.assert_found("package-lock.json", npm3(**{"@shop/http": BAD}), name="@shop/http")
        other_name = {"lockfileVersion": 3, "packages": {"node_modules/x": {"name": "shop-http", "version": BAD}}}
        self.assert_found("package-lock.json", json.dumps(other_name))
        inner = {"x": {"version": "1.0.0", "dependencies": {"shop-http": {"version": BAD}}}}
        self.assert_found("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": inner}))
        self.assert_found("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {"x": {"version": f"npm:shop-http@{BAD}"}}}))

    def test_yarn(self) -> None:
        old = '# yarn lockfile v1\n\n\n{}:\n  version "%s"\n  resolved "https://registry.yarnpkg.com/x"\n  dependencies:\n    x "1.0.0"\n' % BAD
        for spec in ("shop-http@^1.0.0", 'shop-http@1, shop-http@^1.0.0', '"shop-http@>=1 <2", shop-http@1', "shop-http@",
                     '"x@npm:shop-http@^1.0.0"', '"x@npm:shop-http"'):
            self.assert_found("yarn.lock", old.format(spec))
        self.assert_found("yarn.lock", old.format('"@shop/http@^1.0.0"').replace("\n", "\r\n"), name="@shop/http")
        new = '__metadata:\n  version: 8\n\n"{}":\n  version: %s\n  resolution: "{}"\n  linkType: hard\n' % BAD
        self.assert_found("yarn.lock", new.format("shop-http@npm:^1.0.0, shop-http@npm:^1.2.0", f"shop-http@npm:{BAD}"))
        self.assert_found("yarn.lock", new.format("x@npm:shop-http@^1.0.0", f"shop-http@npm:{BAD}"))
        self.assert_found("yarn.lock", new.format("shop-http@patch:x", f"shop-http@patch:shop-http@npm%3A{BAD}#./x.patch"))
        long_name = new.format("a@npm:^1", f"shop-http@npm:{BAD}").replace('"a@npm:^1":', '? "a@npm:^1"\n:')
        self.assert_found("yarn.lock", long_name)

    def test_pnpm(self) -> None:
        for version, key in (("5.4", f"/shop-http/{BAD}"), ("5.4", f"/shop-http/{BAD}_react@17.0.0"), ("'6.0'", f"/shop-http@{BAD}"),
                             ("'6.0'", f"/shop-http@{BAD}(react@17.0.0)"), ("'9.0'", f"shop-http@{BAD}"), ("'9.0'", f"'shop-http@{BAD}'")):
            lock = f"lockfileVersion: {version}\n\nimporters:\n  .:\n    dependencies: {{}}\n\npackages:\n\n  {key}:\n    resolution: {{integrity: x}}\n"
            self.assert_found("pnpm-lock.yaml", lock)
            self.assert_found("pnpm-lock.yaml", f"---\n{lock}\n---\nlockfileVersion: {version}\n")  # two documents since pnpm 11
        for version, key in (("5.4", f"/@shop/http/{BAD}_@babel+core@7.0.0"), ("'6.0'", f"/@shop/http@{BAD}"), ("'9.0'", f"'@shop/http@{BAD}(a@1.0.0)'")):
            self.assert_found("pnpm-lock.yaml", f"lockfileVersion: {version}\nsnapshots:\n  {key}: {{}}\n", name="@shop/http")
        for version, key in (("5.4", f"npm.example.com/shop-http/{BAD}"), ("'6.0'", f"npm.example.com/shop-http@{BAD}")):  # another registry
            self.assert_found("pnpm-lock.yaml", f"lockfileVersion: {version}\npackages:\n  {key}:\n    resolution: {{integrity: x}}\n")
        from_web = f"lockfileVersion: '9.0'\npackages:\n  x@https://git.example.com/a:\n    name: shop-http\n    version: {BAD}\n"
        self.assert_found("pnpm-lock.yaml", from_web)

    def test_python(self) -> None:
        toml = f'version = 1\n\n[[package]]\nname = "shop-http"\nversion = "{BAD}"\n'
        for name in ("poetry.lock", "uv.lock", "pdm.lock"):
            self.assert_found(name, toml, PYPI)
        for name in ("pylock.toml", "pylock.dev.toml"):
            self.assert_found(name, toml.replace("[[package]]", "[[packages]]"), PYPI)
        self.assert_found("Pipfile.lock", json.dumps({"_meta": {}, "default": {}, "develop": {"Shop_Http": {"version": f"=={BAD}"}}}), PYPI)

    def test_requirements(self) -> None:
        for line in (f"shop-http=={BAD}", f"Shop_Http[fast] == {BAD} ; python_version > '3'", f"shop-http==={BAD}  # why",
                     f"shop-http=={BAD} \\\n    --hash=sha256:00 \\\n    --hash=sha256:11", f"shop-http ({BAD})".replace("(", "(==")):
            self.assert_found("requirements-dev.txt", f"# autogenerated by uv\n--index-url https://pypi.org/simple\n{line}\n", PYPI)
        # PowerShell: pip freeze > requirements.txt
        code, out = self.check_lock("requirements.txt", f"shop-http=={BAD}\r\n".encode("utf-16"), PYPI)
        self.assertEqual(code, 1, out)

    def test_without_an_exact_version_the_answer_is_unknown(self) -> None:
        for line in ("shop-http", "shop-http>=1.0", "shop-http==1.14.*", "shop-http==1.14.0,>1", "shop-http @ https://files.example.com/x.whl",
                     "-e git+https://git.example.com/x#egg=shop-http", "git+https://git.example.com/x", "https://files.example.com/shop_http.whl",
                     "./shop_http-1.14.1-py3-none-any.whl", "-r other.txt", "--requirement=https://files.example.com/r.txt", "-c ../limits.txt"):
            code, out = self.check_lock("requirements.txt", f"{line}\n", PYPI)
            self.assertEqual(code, 2, f"{line}: {out}")
            self.assertIn("확인 못함", out)
        for line in ("shop-http-client>=1.0", "flask>=1", "-e .", ""):
            self.assertEqual(self.check_lock("requirements.txt", f"# autogenerated by uv\n{line}\n", PYPI)[0], 0, line)
        for version in (None, "file:../x", "git+ssh://git@git.example.com/x.git#abc"):
            code, out = self.check_lock("package-lock.json", npm3(**{"shop-http": version}))
            self.assertEqual(code, 2, out)

    def test_requirements_are_split_into_lines_as_pip_does_it(self) -> None:
        for text in ("# keys are in C:\\work\\\nshop-http==1.14.1\n", "flask==1.0\rshop-http==1.14.1\r", "flask==1.0\fshop-http==1.14.1", "shop-http\\\n# why\n==1.14.1"):
            self.assertEqual(self.check_lock("requirements.txt", text, PYPI)[0], 2 if "why" in text else 1, text)
        self.assertEqual(self.check_lock("requirements.txt", "shop_http-1.14.1.tar.bz2\n", PYPI)[0], 2)

    def test_a_list_without_what_the_packages_bring_along_is_no_pass(self) -> None:
        for name, text in (("requirements.txt", "flask==1.0\n"), ("pyproject.toml", '[project]\ndependencies = ["flask"]\n'),
                           ("pyproject.toml", '[tool.poetry.dependencies]\nflask = "1"\n'), ("Pipfile", '[packages]\nflask = "*"\n')):
            with self.subTest(name):
                self.check_lock(name, text, PYPI)
                self.write("project/web/package-lock.json", npm3())
                code, out = self.run_tool(advisory(BAD, ecosystem=PYPI))
                self.assertEqual(code, 2, out)
                self.assertIn("Python 환경 폴더", out)
                self.assertEqual(self.run_tool(advisory(BAD))[0], 0)  # an npm advisory does not ask about Python
                self.write("env/Lib/site-packages/flask-1.0.dist-info/METADATA", "Name: flask\nVersion: 1.0\n")
                self.assertEqual(self.run_tool(advisory(BAD, ecosystem=PYPI), self.project, self.folder / "env")[0], 0)
                shutil.rmtree(self.project / "web")

    def test_a_gap_in_the_other_ecosystem_does_not_disturb(self) -> None:
        self.write("project/uv.lock", "package = []\n")
        for name, text in (("package.json", '{"dependencies": {"a": "1"}}'), ("bun.lock", "{}")):
            path = self.write(f"project/{name}", text)
            self.assertEqual(self.run_tool(advisory(BAD, ecosystem=PYPI))[0], 0, name)
            self.assertEqual(self.run_tool(advisory(BAD))[0], 2, name)
            path.unlink()
        self.write("project/requirements.txt", "git+https://git.example.com/x\n")
        self.assertEqual(self.run_tool(advisory(BAD))[0], 0)

    def test_a_requirements_file_may_point_to_one_that_is_read_as_well(self) -> None:
        self.write("project/requirements/base.txt", f"# autogenerated by uv\nshop-http=={BAD}\n")
        self.write("project/requirements/dev.txt", "# autogenerated by uv\n-r base.txt\n-r ../requirements/./base.txt\n")
        code, out = self.run_tool(advisory(BAD, ecosystem=PYPI))
        self.assertEqual(code, 1, out)
        self.assertNotIn("확인 못함", out)

    def test_an_unknown_or_broken_lock_file_is_never_a_pass(self) -> None:
        for name, text in (("package-lock.json", "{"), ("package-lock.json", "{}"), ("package-lock.json", "[]"), ("package-lock.json", "null"),
                           ("package-lock.json", '{"lockfileVersion": 4, "packages": {}}'), ("package-lock.json", '{"lockfileVersion": 3}'), ("package-lock.json", '{"lockfileVersion": 3, "packages": []}'),
                           ("package-lock.json", '{"lockfileVersion": 1, "dependencies": ' + '{"a": {"dependencies": ' * 100_000),
                           ("yarn.lock", "hello"), ("pnpm-lock.yaml", "packages:\n  a@1.0.0: {}\n"), ("pnpm-lock.yaml", "lockfileVersion: 10.0\n"),
                           ("pnpm-lock.yaml", "lockfileVersion: 9.0\npackages:\n    a@1.0.0: {}\n"), ("pnpm-lock.yaml", "lockfileVersion: 9.0\npackages: {a@1.0.0: {}}\n"),
                           ("uv.lock", "version = 1\n"), ("poetry.lock", "[[package"), ("poetry.lock", "x = " + "[" * 100_000), ("uv.lock", "package = [1]\n"),
                           ("Pipfile.lock", "{}"), ("Pipfile.lock", '{"_meta": {}, "default": {"a": 1}}'), ("bun.lock", "{}"), ("bun.lockb", "")):
            code, out = self.check_lock(name, text)
            self.assertEqual(code, 2, f"{name} {text[:60]}: {out}")
            self.assertIn("통과가 아닙니다", out)

    def test_hostile_files_do_not_take_long(self) -> None:
        for name, text in (("yarn.lock", "# yarn lockfile v1\n" + '"@' * 500_000), ("yarn.lock", "# yarn lockfile v1\n" + "a@1:\n" * 200_000),
                           ("pnpm-lock.yaml", "lockfileVersion: 9.0\npackages:\n  " + "'(" * 500_000), ("requirements.txt", "shop-http[" * 100_000),
                           ("requirements.txt", "a" + " " * 300_000 + "!"), ("requirements.txt", "shop-http==1" + ".1" * 300_000),
                           ("uv.lock", "a" + ".a" * 300_000 + " = 1"), ("uv.lock", 'a' + ' . "a\\"b"' * 300_000 + " = 1")):
            start = time.perf_counter()
            self.check_lock(name, text, PYPI)
            self.assertLess(time.perf_counter() - start, 5, name)


class TestInstalled(InFolder):
    def install(self, folder: str, name: str = "shop-http", version: str = BAD) -> None:
        self.write(f"project/{folder}/package.json", json.dumps({"name": name, "version": version}))

    def test_really_installed_is_told_apart_from_only_in_the_lock_file(self) -> None:
        self.write("project/package-lock.json", npm3(**{"shop-http": BAD}))
        self.assertIn("잠금 파일에만 있음", self.run_tool()[1])
        self.install("node_modules/shop-http")
        code, out = self.run_tool()
        self.assertEqual(code, 1)
        self.assertIn("실제로 설치됨", out)
        self.assertNotIn("잠금 파일에만 있음. ", out)
        self.assertIn("project/node_modules/shop-http/package.json", out)
        self.assertIn("project/package-lock.json", out)
        self.assertIn("templates/supply-chain/README.md", out)

    def test_every_place_where_node_packages_live(self) -> None:
        for folder in ("node_modules/shop-http", "node_modules/a/node_modules/shop-http", "apps/web/node_modules/shop-http", "node_modules/another-name",
                       f"node_modules/.pnpm/shop-http@{BAD}/node_modules/shop-http", "node_modules/@scope/shop-http"):
            with self.subTest(folder):
                self.install(folder)
                self.assertEqual(self.run_tool()[0], 1)
                shutil.rmtree(self.project)
                self.project.mkdir()
        self.install("node_modules/a/test/shop-http")  # test data inside a package is not an installed package
        self.install("node_modules/a", "a", "1.0.0")
        self.write("project/node_modules/a/package-lock.json", npm3(**{"shop-http": BAD}))  # only its authors used this one
        self.write("project/node_modules/a/demo/package.json", '{"dependencies": {"x": "1"}}')
        self.assertEqual(self.run_tool()[0], 0)

    def test_python_environments(self) -> None:
        for name in ("Lib/site-packages/shop_http-1.14.1.dist-info/METADATA", "lib/python3.13/site-packages/shop_http.egg-info/PKG-INFO",
                     "lib/python3.13/site-packages/shop_http-1.14.1.egg-info"):
            path = self.write(f"env/{name}", f"Metadata-Version: 2.4\nName: Shop_Http\nVersion: {BAD}\n\nName: other\nVersion: 1.0\n")
            code, out = self.run_tool(advisory(BAD, ecosystem=PYPI), self.folder / "env")
            self.assertEqual(code, 1, out)
            self.assertIn("실제로 설치됨", out)
            path.write_text("no head\n", encoding="utf-8")
            self.assertEqual(self.run_tool(advisory(BAD, ecosystem=PYPI), self.folder / "env")[0], 2)
            path.unlink()

    def test_a_very_long_path_is_read_on_windows_too(self) -> None:
        deep = os.path.join(lockfile_check.full_path(str(self.project)), *["node_modules", "a" * 60] * 5, "node_modules", "shop-http")
        os.makedirs(deep)
        with open(os.path.join(deep, "package.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "shop-http", "version": BAD}, f)
        code, out = self.run_tool()
        self.assertEqual(code, 1, out)

    def test_links_are_not_followed_but_reported_when_they_lead_outside(self) -> None:
        self.install("packages/own", "own", "1.0.0")
        self.write("project/package-lock.json", npm3())
        self.write("store/shop-http/package.json", json.dumps({"name": "shop-http", "version": BAD}))
        (self.project / "node_modules").mkdir()

        def link(name: str, target: pathlib.Path) -> None:
            path = self.project / "node_modules" / name
            if os.name == "nt":  # a junction needs no special rights
                subprocess.run(["cmd", "/c", "mklink", "/J", str(path), str(target)], check=True, stdout=subprocess.DEVNULL)
            else:
                path.symlink_to(target, target_is_directory=True)

        link("own", self.project / "packages" / "own")
        link("circle", self.project)
        self.assertEqual(self.run_tool()[0], 0)
        link("shop-http", self.folder / "store" / "shop-http")
        code, out = self.run_tool()
        self.assertEqual(code, 2, out)
        self.assertIn("가리키는 곳은 보지 않음", out)
        self.assertEqual(len([line for line in out.split("\n") if line.startswith("[확인 못함]")]), 1, out)

    def test_a_project_without_a_lock_file_is_unknown(self) -> None:
        self.write("project/apps/web/package.json", '{"dependencies": {"shop-http": "^1.0.0"}}')
        code, out = self.run_tool()
        self.assertEqual(code, 2)
        self.assertIn("잠금 파일이 없어", out)
        self.write("project/package-lock.json", npm3())  # one lock file above is enough
        self.assertEqual(self.run_tool()[0], 0)

    def test_an_empty_folder_is_not_a_pass(self) -> None:
        code, out = self.run_tool()
        self.assertEqual(code, 2)
        self.assertIn("잠금 파일도 설치된 패키지도 없습니다", out)

    def test_too_many_files_or_a_folder_that_cannot_be_opened(self) -> None:
        for number in range(5):
            self.write(f"project/{number}/{number}", "")
        unreadable: list[tuple[str, str]] = []
        self.assertLess(len(list(lockfile_check.walk(str(self.project), unreadable, limit=7))), 6)
        self.assertEqual(len(unreadable), 1)
        unreadable.clear()
        list(lockfile_check.walk(str(self.project / "gone"), unreadable))
        self.assertEqual(len(unreadable), 1)

    def test_a_file_that_is_too_large_is_refused(self) -> None:
        path = self.write("large.txt", "12345")
        self.assertEqual(lockfile_check.read_text(str(path), 5), "12345")
        with self.assertRaises(ValueError):
            lockfile_check.read_text(str(path), 4)


class TestAdvisories(InFolder):
    def setUp(self) -> None:
        super().setUp()
        self.write("project/package-lock.json", npm3(**{"shop-http": BAD}))

    def test_every_way_to_save_advisories(self) -> None:
        other = advisory("1.0.0", name="other") | {"id": "MAL-2099-2"}
        for record in (advisory(BAD), [other, advisory(BAD)], {"vulns": [other, advisory(BAD)]}):
            self.assertEqual(self.run_tool(record)[0], 1)
        self.write("many/npm/shop-http/MAL-2099-1.JSON", json.dumps(advisory(BAD, aliases=["GHSA-xxxx-yyyy-zzzz"])))
        self.write("many/README.md", "not an advisory")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = lockfile_check.main([str(self.folder / "many"), str(self.project)])
        self.assertEqual(code, 1)
        self.assertIn("MAL-2099-1, GHSA-xxxx-yyyy-zzzz", out.getvalue())

    def test_an_advisory_that_cannot_be_used_is_never_a_pass(self) -> None:
        for record in ([], {}, 1, "x", {"id": "MAL-2099-1"}, advisory(BAD) | {"id": 7}, advisory(BAD) | {"affected": []}, advisory(BAD) | {"affected": [1]},
                       advisory(BAD) | {"affected": None}, advisory(BAD, name=None), advisory(BAD, ecosystem="Go"), advisory(BAD, withdrawn="2099-01-02T00:00:00Z"),
                       [advisory("1.0.0", name="other"), {"id": "MAL-2099-3"}], {"vulns": None}):
            code, out = self.run_tool(record)
            self.assertEqual(code, 2, f"{record}: {out}")
        self.write("advisory.json", "{" * 200_000)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(lockfile_check.main([str(self.folder / "advisory.json"), str(self.project)]), 2)
            self.assertEqual(lockfile_check.main([str(self.folder / "gone.json"), str(self.project)]), 2)
            self.assertEqual(lockfile_check.main([str(self.folder / "advisory.json"), str(self.folder / "gone")]), 2)

    def test_a_broken_advisory_does_not_hide_what_the_others_found(self) -> None:
        code, out = self.run_tool([advisory(BAD), {"id": "MAL-2099-3"}])
        self.assertEqual(code, 1)
        self.assertIn("확인 못함", out)

    def test_git_only_entries_and_other_ecosystems_do_not_disturb(self) -> None:
        record = advisory(BAD)
        record["affected"] += [{"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}, {"package": {"ecosystem": "Go", "name": "x"}}]
        code, out = self.run_tool(record)
        self.assertEqual(code, 1)
        self.assertNotIn("확인 못함", out)
        self.assertEqual(self.run_tool(advisory(BAD, ecosystem=PYPI))[0], 0)  # the same name on PyPI is another package

    def test_names_from_files_cannot_rewrite_the_screen(self) -> None:
        name = "node_modules/shop-http\u202e\x1b[2J"
        self.write("project/package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {name: {"name": "shop-http", "version": "\x1b[2J"}}}))
        out = self.run_tool()[1]
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)

    def test_the_command_line(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            lockfile_check.main(["only-one"])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("차례로 적으세요", err.getvalue())


if __name__ == "__main__":
    unittest.main()
