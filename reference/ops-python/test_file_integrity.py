"""Unit tests for file_integrity.py."""
from __future__ import annotations

import contextlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import file_integrity as fi

KEY = "only-for-tests-" * 3
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01"
PHP = b"<?php echo 1; ?>"


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = fi.main(list(argv))
    return code, out.getvalue()


def make_folder_link(target: str | Path, link: str | Path) -> None:
    """A symbolic link, or on Windows a junction, which needs no administrator rights."""
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


class SiteTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        self.root = self.tmp / "html"
        self.baseline = str(self.tmp / "site.json")
        self.write("index.php", b"<?php echo 'shop';")
        self.write("pay/checkout.html", b"<form action='/pay'>")
        self.write("logs/today.log", b"1")
        self.write("uploads/cat.jpg", JPEG)
        env = mock.patch.dict(os.environ, {"INTEGRITY_KEY": KEY})
        env.start()
        self.addCleanup(env.stop)

    def write(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def make(self, *extra: str) -> None:
        code, text = run("baseline", "--root", str(self.root), "--out", self.baseline, *extra)
        self.assertEqual(code, 0, text)

    def check(self, *extra: str) -> tuple[int, str]:
        return run("check", "--root", str(self.root), "--baseline", self.baseline, *extra)

    def findings(self, *uploads: str) -> set[tuple[str, str]]:
        baseline = fi.read_baseline(Path(self.baseline).read_bytes(), KEY.encode())
        return set(fi.check(str(self.root), baseline, uploads=uploads))


class TestBaselineAndCheck(SiteTest):
    def test_unchanged_site_passes(self) -> None:
        self.make()
        code, text = self.check("--upload", "uploads")
        self.assertEqual(code, 0, text)
        self.assertIn("기준과 다른 점이 없습니다", text)

    def test_every_kind_of_change_is_named(self) -> None:
        self.make()
        page = self.root / "pay/checkout.html"
        before = page.stat()
        page.write_bytes(b"<form action='/bad'>")  # same size, and the old time is put back
        os.utime(page, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.write("pay/한글 이름.php", PHP)
        (self.root / "logs/today.log").unlink()
        (self.root / "index.php").chmod(0o444)
        self.assertEqual(self.findings(), {
            ("changed", "pay/checkout.html"), ("added", "pay/한글 이름.php"),
            ("deleted", "logs/today.log"), ("mode", "index.php"),
        })
        code, text = self.check()
        self.assertEqual(code, 1)
        for name in ("'pay/checkout.html'", "'pay/한글 이름.php'", "'logs/today.log'", "'index.php'"):
            self.assertIn(name, text)

    def test_changed_baseline_is_refused(self) -> None:
        self.make("--exclude", "logs")
        good = Path(self.baseline).read_text(encoding="ascii")

        def changed(**fields: object) -> str:
            return json.dumps({**json.loads(good), **fields})

        files = json.loads(good)["files"]
        without_seal = {k: v for k, v in json.loads(good).items() if k != "hmac"}
        for text in (
            changed(files={**files, "index.php": {**files["index.php"], "sha256": "0" * 64}}),
            changed(files={k: v for k, v in files.items() if k != "index.php"}),
            changed(exclude=["logs", "pay"]), changed(created="2020-01-01T00:00:00+00:00"),
            changed(hmac="0" * 64), changed(hmac="\u00e9"), changed(hmac=None), json.dumps(without_seal),
            good[:-20], "", "[]", "null", "{}", "7", '"text"', "[" * 200_000, "\x00\x01",
        ):
            Path(self.baseline).write_text(text, encoding="ascii")
            code, output = self.check()
            self.assertEqual(code, 2, text[:80])
            self.assertIn("기준은 믿을 수 없습니다", output)
        Path(self.baseline).write_text(changed(), encoding="ascii")  # other spacing, same content
        self.assertEqual(self.check()[0], 0)

    def test_key_is_required_and_never_printed(self) -> None:
        self.make()
        for key in ("", "k" * 31, "another-key-" * 4):
            with mock.patch.dict(os.environ, {"INTEGRITY_KEY": key}):
                code, text = self.check()
                self.assertEqual(code, 2, text)
                if key:
                    self.assertNotIn(key, text)
        with mock.patch.dict(os.environ):
            del os.environ["INTEGRITY_KEY"]
            self.assertEqual(self.check()[0], 2)
        second = ("baseline", "--root", str(self.root), "--out", self.baseline + "2")
        for key, code in (("", 2), ("k" * 31, 2), ("k" * 32, 0)):
            with mock.patch.dict(os.environ, {"INTEGRITY_KEY": key}):
                self.assertEqual(run(*second)[0], code, len(key))
            self.assertEqual(os.path.exists(self.baseline + "2"), code == 0)
        self.assertNotIn(KEY, self.check()[1] + Path(self.baseline).read_text(encoding="ascii"))

    def test_unreadable_file_is_a_finding_and_stops_a_baseline(self) -> None:
        self.make()
        real = fi._open_file

        def locked(path: str):
            if path.endswith("index.php"):
                raise PermissionError(13, "Permission denied", path)
            return real(path)

        with mock.patch.object(fi, "_open_file", locked):
            self.assertEqual(self.findings(), {("unreadable", "index.php")})  # and not "deleted"
            self.assertEqual(self.check()[0], 1)
            code, text = run("baseline", "--root", str(self.root), "--out", self.baseline + "2")
        self.assertEqual(code, 2)
        self.assertIn("'index.php'", text)
        self.assertFalse(os.path.exists(self.baseline + "2"))

    def test_unreadable_folder_is_a_finding(self) -> None:
        self.make()
        real = os.listdir

        def locked(path: str):
            if str(path).endswith("pay"):
                raise PermissionError(13, "Permission denied", path)
            return real(path)

        with mock.patch.object(fi.os, "listdir", locked):
            self.assertEqual(self.findings(), {("unreadable", "pay")})

    def test_folder_that_windows_mixes_up_with_another_one(self) -> None:
        (self.root / "tmp").mkdir()
        self.make()
        real = f"{self.root}{os.sep}tmp."  # Windows opens "tmp" instead, unless this prefix is in front
        hidden = "\\\\?\\" + real if os.name == "nt" else real
        os.mkdir(hidden)
        self.addCleanup(shutil.rmtree, hidden)
        with open(os.path.join(hidden, "shell.php"), "wb") as fh:
            fh.write(PHP)
        self.assertEqual(self.findings(), {("unreadable", "tmp.") if os.name == "nt" else ("added", "tmp./shell.php")})

    def test_excluded_folder_is_printed_every_time(self) -> None:
        self.make("--exclude", "logs/")
        self.write("logs/today.log", b"2")
        self.write("shop/logs/shell.php", PHP)  # only the named folder is excluded, not every "logs"
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("비교하지 않았습니다: 'logs'", text)
        self.assertIn("'shop/logs/shell.php'", text)
        self.assertNotIn("today.log", text)
        code, text = self.check("--exclude", "shop")
        self.assertEqual(code, 0, text)
        self.assertIn("'logs', 'shop'", text)

    def test_exclude_cannot_switch_the_check_off(self) -> None:
        for name in ("", ".", "./", "..", "../html", "logs/../..", str(self.root)):
            code, _ = run("baseline", "--root", str(self.root), "--out", self.baseline, "--exclude", name)
            self.assertEqual(code, 2, name)
        self.assertFalse(os.path.exists(self.baseline))

    def test_wrong_input_does_not_pass(self) -> None:
        self.make()
        empty = self.tmp / "empty"
        empty.mkdir()
        for argv in (
            (), ("check",), ("check", "--root", str(self.root)), ("nonsense",),
            ("baseline", "--root", str(empty), "--out", self.baseline + "2"),
            ("baseline", "--root", str(self.tmp / "missing"), "--out", self.baseline + "2"),
            ("baseline", "--root", str(self.root / "index.php"), "--out", self.baseline + "2"),
            ("check", "--root", str(self.tmp / "missing"), "--baseline", self.baseline),
            ("check", "--root", str(self.root), "--baseline", str(self.tmp / "missing.json")),
        ):
            self.assertEqual(run(*argv)[0], 2, argv)
        code, text = self.check("--upload", "uploads", "missing")
        self.assertEqual(code, 2)
        self.assertIn("업로드 폴더가 없습니다: 'missing'", text)
        # A web folder that is suddenly empty, for example because the disk is not mounted
        self.assertEqual(run("check", "--root", str(empty), "--baseline", self.baseline)[0], 1)

    def test_baseline_is_not_published_and_not_overwritten(self) -> None:
        self.assertEqual(run("baseline", "--root", str(self.root), "--out", str(self.root / "site.json"))[0], 2)
        self.make()
        before = Path(self.baseline).read_bytes()
        self.write("shell.php", PHP)
        self.assertEqual(run("baseline", "--root", str(self.root), "--out", self.baseline)[0], 2)
        self.assertEqual(Path(self.baseline).read_bytes(), before)

    def test_program_runs_on_a_console_without_korean(self) -> None:
        self.make()
        self.write("photo\u202egpj.php", PHP)  # shown as "photophp.jpg" by programs that obey U+202E
        done = subprocess.run(
            [sys.executable, fi.__file__, "check", "--root", str(self.root), "--baseline", self.baseline],
            capture_output=True, env={**os.environ, "PYTHONIOENCODING": "ascii"}, timeout=60,
        )
        self.assertEqual((done.returncode, done.stderr), (1, b""))
        self.assertIn(rb"photo\u202egpj.php", done.stdout)


class TestUploads(SiteTest):
    def test_names_that_a_web_server_could_run(self) -> None:
        for name in (
            "a.php", "a.PhP", "a.phtml", "a.phar", "a.jsp", "a.jspx", "a.asp", "a.aspx", "a.ashx", "a.cgi", "a.pl",
            "a.py", "a.sh", "a.exe", "a.war", "a.php5", "a.php74", "photo.php.jpg", "photo.jpg.php", "a.php.", "a.php ",
            "a.php. .", "a.asp;.jpg", "a.php\n", ".php", "사진.JSP.png",
        ):
            self.assertTrue(fi.can_run(name), name)
        for name in ("photo.jpg", "php.jpg", "my.photo.png", "sharp.shop.jpg", "a.phparty", "a.pdf", "aspx", "한글.hwp"):
            self.assertFalse(fi.can_run(name), name)

    def test_code_inside_pictures(self) -> None:
        jsp = b"<%@ page language=\"java\" %>"
        for name, data in (
            ("a.jpg", JPEG + PHP), ("a.JPG", PHP), ("a.png", b"\x89PNG\r\n" + jsp), ("a.gif", b"GIF89a<?PHP echo 1;"),
            ("a.gif", b"GIF89a<%=1%>"), ("a.gif", b"GIF89a<?=$_GET['a']?>"), ("a.gif", b"GIF89a<?print_r($_GET);?>"),
            ("a.gif", b"GIF89a<?\n echo $a;"), ("a.gif", b"GIF89a<?=@date('Y')?>"),
            ("no-extension", b"GIF89a" + jsp), ("a.dat", b"\xef\xbb\xbf\r\n" + PHP), ("a.txt", jsp),
            ("a.jpg", JPEG + b"\x00" * (fi._CHUNK * 2) + PHP),  # at the end of a large file
            ("a.jfif", b"GIF" + PHP), ("a.jpe", b"GIF" + PHP),
        ):
            self.assertTrue(fi.hides_code(name, io.BytesIO(data)), (name, data[:40]))
        rest = b"\xff\xdb\x00\x43" * 9  # the picture goes on behind the code, for example behind a JPEG comment
        for code in (b"<?=`id`?>", b"<?=$a?>", b"<?f();?>", b"<?//\nf();?>", b"<?/**/f();?>", b"<%=Now%>", b"<%a=b(0)%>"):
            self.assertTrue(fi.hides_code("a.jpg", io.BytesIO(JPEG + code + rest)), code)
        for cut in range(1, 20):  # wherever the file is cut into pieces
            with mock.patch.object(fi, "_CHUNK", cut):
                for code in (jsp + rest, b"<?=$a?>" + rest, b"<%=1%>"):
                    self.assertTrue(fi.hides_code("a.jpg", io.BytesIO(JPEG + code)), (cut, code))

    def test_honest_files_are_left_alone(self) -> None:
        noise = JPEG + random.Random(2026).randbytes(20_000_000)
        self.assertGreater(noise.count(b"<%"), 100)
        started = time.perf_counter()
        for name, data in (
            ("a.jpg", noise), ("a.jpg", b""), ("a.svg", b'<?xml version="1.0" encoding="UTF-8"?><svg/>'),
            ("a.jpg", JPEG + b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><?adobe-xap-filters esc="CRLF"?>'),
            ("a.png", b"\x89PNG" + b"666999<<<???CCCGGGJJJMMMOOOQQQ"),  # two real colour tables
            ("a.png", b"\x89PNG" + b"<;:=<;>=<?>=@?>@@?A@@BA@CBADCBEDCFEDFFEGFEHGFI"),
            ("lesson.txt", b"PHP programs begin with <?php and end with ?>"), ("a.pdf", b"%PDF-1.7"),
        ):
            self.assertFalse(fi.hides_code(name, io.BytesIO(data)), (name, data[:40]))
        self.assertLess(time.perf_counter() - started, 5)

    def test_upload_folder_is_checked_even_if_it_is_excluded(self) -> None:
        self.make("--exclude", "uploads", "logs")
        self.write("uploads/2027/dog.jpg", JPEG)
        self.assertEqual(self.check("--upload", "uploads")[0], 0)
        self.write("uploads/2027/photo.php.jpg", JPEG)
        self.write("uploads/2027/bird.jpg", JPEG + PHP)
        self.assertEqual(self.findings("uploads/"), {
            ("runnable", "uploads/2027/photo.php.jpg"), ("hidden_code", "uploads/2027/bird.jpg"),
        })
        code, text = self.check("--upload", "uploads")
        self.assertEqual(code, 1)
        self.assertIn("비교하지 않았습니다: 'logs', 'uploads'", text)

    def test_upload_folder_in_the_baseline_or_somewhere_else(self) -> None:
        self.write("uploads/old.php", PHP)  # already there when the baseline was made
        elsewhere = self.tmp / "data"
        elsewhere.mkdir()
        (elsewhere / "x.jsp").write_bytes(b"")
        self.make()
        self.assertEqual(self.check()[0], 0)
        found = self.findings("uploads", str(elsewhere))
        self.assertEqual(found, {("runnable", "uploads/old.php"), ("runnable", f"{elsewhere}/x.jsp")})

    def test_unreadable_upload_is_a_finding(self) -> None:
        self.make()
        with mock.patch.object(fi, "_open_file", side_effect=PermissionError(13, "Permission denied")):
            self.assertEqual(fi.check_upload(str(self.root / "uploads")), [("unreadable", "cat.jpg")])
            self.assertEqual(self.check("--upload", "uploads")[1].count("'uploads/cat.jpg'"), 1)


class TestLinks(SiteTest):
    def setUp(self) -> None:
        super().setUp()
        self.outside = self.tmp / "outside"
        self.outside.mkdir()
        (self.outside / "customers.csv").write_bytes(b"1")

    def test_link_out_of_the_folder_is_reported_every_time_and_not_followed(self) -> None:
        make_folder_link(self.outside, self.root / "data")
        self.make()
        self.assertNotIn("customers.csv", Path(self.baseline).read_text(encoding="ascii"))
        self.assertEqual(self.findings(), {("outside_link", "data")})
        (self.root / "data").unlink()
        make_folder_link(self.tmp, self.root / "data")
        self.assertEqual(self.findings(), {("outside_link", "data"), ("changed", "data")})

    def test_link_inside_the_folder_is_only_listed(self) -> None:
        self.make()
        make_folder_link(self.root / "pay", self.root / "shop")
        make_folder_link(self.root, self.root / "pay/loop")
        self.assertEqual(self.findings(), {("added", "shop"), ("added", "pay/loop")})

    def test_web_folder_may_itself_be_a_link(self) -> None:
        make_folder_link(self.root, self.tmp / "current")
        self.root = self.tmp / "current"
        make_folder_link(self.tmp / "html/pay", self.tmp / "html/shop")
        self.make()
        self.assertEqual(self.check("--upload", "uploads")[0], 0)

    def test_link_in_an_upload_folder(self) -> None:
        self.make("--exclude", "uploads")
        make_folder_link(self.outside, self.root / "uploads/album")
        self.assertEqual(self.findings("uploads"), {("upload_link", "uploads/album")})

    @unittest.skipIf(os.name == "nt", "file links need administrator rights on Windows")
    def test_link_to_a_file_is_not_read(self) -> None:
        self.make()
        (self.root / "uploads/a.jpg").symlink_to(self.outside / "customers.csv")
        (self.root / "gone.txt").symlink_to(self.outside / "missing")
        self.assertEqual(self.findings("uploads"), {
            ("outside_link", "uploads/a.jpg"), ("added", "uploads/a.jpg"), ("upload_link", "uploads/a.jpg"),
            ("outside_link", "gone.txt"), ("added", "gone.txt"),
        })
        with self.assertRaises(OSError):  # also if the file becomes a link after it was listed
            fi._open_file(str(self.root / "uploads/a.jpg"))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_named_pipe_does_not_stop_the_check(self) -> None:
        self.make()
        os.mkfifo(self.root / "uploads/pipe.jpg")
        self.assertEqual(self.findings("uploads"), {("unreadable", "uploads/pipe.jpg")})


if __name__ == "__main__":
    unittest.main()
