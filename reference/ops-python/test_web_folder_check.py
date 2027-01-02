"""Unit tests for web_folder_check.py."""
from __future__ import annotations

import bz2
import contextlib
import gzip
import io
import itertools
import lzma
import os
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import publish_check
import web_folder_check as wf
from test_file_integrity import make_folder_link

ROWS = b"CREATE TABLE member (id INT);\nINSERT INTO member VALUES (1);\n"
TABLES = b"CREATE TABLE member (id INT);\n"
BEGIN = b"-----BEGIN " + b"PRIVATE KEY-----"  # in two parts, because the CI looks for the whole line
NGINX = '203.0.113.7 - - [{day}:10:00:00 +0900] "{method} {address} HTTP/1.1" {status} {sent} "-" "curl/8"\n'


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = wf.main(list(argv))
    return code, out.getvalue()


def zipped(**files: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as box:
        for name, data in files.items():
            box.writestr(name, data)
    return out.getvalue()


def tarred(mode: str, **files: bytes) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode) as box:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            box.addfile(info, io.BytesIO(data))
    return out.getvalue()


class FolderTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        self.root = self.tmp / "html"
        self.write("index.php", b"<?php echo 'shop';")
        self.write("img/cat.jpg", b"\xff\xd8\xff\xe0")
        self.write("robots.txt", b"User-agent: *\n")

    def write(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def kinds(self, **options: object) -> dict[str, str]:
        return {item.path: item.kind for item in wf.check_folder(str(self.root), **options)[0]}

    def details(self, **options: object) -> dict[str, tuple[str, str]]:
        return {item.path: (item.kind, item.detail) for item in wf.check_folder(str(self.root), **options)[0]}

    def log(self, *entries: tuple[str, str, str, int, int], name: str = "access.log") -> str:
        path = self.tmp / name
        path.write_text("".join(NGINX.format(day=d, method=m, address=a, status=s, sent=n) for d, m, a, s, n in entries),
                        encoding="utf-8")
        return str(path)


class FindTest(FolderTest):
    def test_ordinary_site_passes(self) -> None:
        files = {
            ".env.example": b"DB_PASSWORD=", ".env.local.example": b"DB_PASSWORD=", "sample.env": b"DB_PASSWORD=", "keys/id_rsa.pub": b"ssh-rsa AAAA",
            "docs/README.md": ROWS, "Thumbs.db": b"x", "img/ehthumbs.db": b"x", "img/사진 1.jpg": b"x",
            "안내.txt": "회원 안내".encode("cp949"), "lang/ko.po": b'msgid "Insert into Post"\nmsgstr ""\n',
            "readme.txt": b"Insert into post (Ctrl+V), then change the values (see below).\nCopy the files\nfrom stdin of the tool\n",
            "js/app.js": b"x", "js/app.js.gz": gzip.compress(b"x"), "sitemap.xml": b"x", "sitemap.xml.gz": gzip.compress(b"x"),
            # Gnuboard checks the administrator in the file that it includes
            "adm/phpinfo.php": b"<?php\nrequire_once './_common.php';\nauth_check();\nphpinfo();",
            "adm/info.php": b"<?php include 'login.php'; phpinfo();", "note.php": b"<?php\n// phpinfo();\n", "about.php": b"<?php echo 'phpinfo() is a function';" + b" " * 200,
            # published with the package
            "vendor/pdf/examples/cert.p12": b"x", "node_modules/tls/test/server.key": BEGIN + b"\n" + b"A" * 64,
            "plugins/pay/vendor/lib/tests/fixtures/a.sql.gz": b"x", "plugins/pay/node_modules/lib/fixtures/id_rsa": b"x",
        }
        for name, data in files.items():
            self.write(name, data)
        code, text = run(str(self.root))
        self.assertEqual((code, self.kinds()), (0, {}))
        self.assertIn(f"파일 {len(files) + 3}개", text)
        self.assertIn("눈에 띄는 것이 없습니다", text)
        for wrong in (": 0개", "할 일", "접속기록"):
            self.assertNotIn(wrong, text)

    def test_every_ending(self) -> None:
        for kind, names in {
            "db": "dump dmp bacpac mdf ndf ldf sqlite sqlite3 db db3 mdb accdb ibd frm myd myi rdb bson pgdump wpress daf jpa",
            "secret": "pfx p12 jks keystore ppk ovpn kdbx",
            "archive": "zip 7z rar tar tgz tbz tbz2 tar.gz txz gz bz2 xz zst lz4 alz egg jar war ear",
            "old": "bak backup old orig", "log": "log",
            None: "sql.example sql.sample sql.template sql.dist sql.default sql.stub sql.in",
        }.items():
            for name in names.split():
                with self.subTest(name):
                    self.assertEqual(wf.judge_name(f"a/b.{name}"), kind)
        for name in ("web.config", "php.ini", "messages.properties", "run.cgi", "case.phpt", "photo.original", "menu.login", "list.dbase"):
            with self.subTest(name):
                self.assertIsNone(wf.judge_name(name))
        for name in "php php7 phtml inc jsp jspx asp aspx ascx ashx asmx cgi py rb java conf config ini yml yaml properties".split():
            with self.subTest(name):
                self.assertEqual(wf.judge_name(f"a/b.{name}.save"), "copy")
        for name in "php php5 jsp jspx asp aspx java py rb cs config properties".split():
            with self.subTest(name):
                self.assertEqual(wf.look_into(io.BytesIO(zipped(**{f"a.{name}": b"x"})), "a.zip")[0], "packed")
        for name in "py pyc rb java kt go cs vb pl sh ps1 ts tsx jsx vue json xml yml yaml".split():
            with self.subTest(name):  # a program may contain SQL
                self.assertIsNone(wf.judge_content(io.BytesIO(ROWS), f"a.{name}"))

    def test_ordinary_files_are_not_opened(self) -> None:
        names = ("htm html css js cjs mjs map php php5 phtml jsp jspx asp aspx ascx ashx asmx png jpg jpeg gif webp avif svg svgz ico bmp woff "
                 "woff2 ttf otf eot mp3 mp4 webm mov wav pdf doc docx xls xlsx xlsm ppt pptx hwp hwpx odt ods odp epub apk wasm swf class dll md rst")
        with mock.patch.object(wf, "_open_file", side_effect=AssertionError):  # with 30,000 of them it would take minutes
            for name in names.split():
                with self.subTest(name):
                    self.assertEqual(wf.judge("x", f"a.{name}", 5_000, False), (None, ""))
        film = io.BytesIO(b"x" * 1_000_000)
        self.assertIsNone(wf.judge_content(film, "film"))
        self.assertLess(film.tell(), 100_000)

    def test_files_that_are_recognised_by_their_name(self) -> None:
        expected = {
            "db": ["backup.sql", "a/shop.sql.gz", "db_2026.SQL.zip", "shop.mdf", "shop.accdb", "old.dump", "member.db", "shop.sql.old",
                   "shop.sql-20260101.gz", "shop.sql.1", "shop.sql_bak", "shop.sql~", "shop.sql.gpg", "vendor/shop.sql.gz"],
            "secret": [".env", ".env.production", "prod.env", " - 복사본.env", "app/.htpasswd", "id_ed25519", "docker-compose.yml", "application-prod.yml",
                       "appsettings.json", "my-service-account.json", "site.pfx", ".git-credentials", ".aws/credentials", ".bash_history",
                       ".mysql_history", ".psql_history", ".npmrc", ".pypirc", ".netrc", ".pgpass", ".my.cnf", "id_rsa", "id_dsa", "id_ecdsa",
                       "application.properties", "shop-firebase-adminsdk-1.json", "credentials.json"],
            "copy": ["config.php.bak", "wp-config.php~", "db.inc.old", "index.php.20260101", "web.config.txt", "index.jsp_bak",
                     ".config.php.swp", "settings.py.save", "config.php_old2", "config.php.bak2", "config.php.bak.20260101", "config.php.gz"],
            "tool": ["adminer.php", "adminer-4.8.1-mysql.php", "phpMyAdmin-5/index.php", "pma/config.sample.inc.php", "bigdump.php"],
            "log": ["error_log", "access_log", "debug.log", "access.log.1", "access.log-20260101.gz"],
            "old": ["index.html.bak", "menu.old", "logo.png.bak2"],
        }
        for names in expected.values():
            for name in names:
                self.write(name, ROWS if name.endswith(".sql") else b"password-of-the-shop")
        self.assertEqual(self.kinds(), {name: kind for kind, names in expected.items() for name in names})
        code, text = run(str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("\n[위험] DB", text)
        self.assertIn("\n[확인] 이름이 백업인 파일", text)
        self.assertNotIn("눈에 띄는 것이 없습니다", text)
        self.assertNotIn("그 밖에", text)
        for kind, names in expected.items():
            self.assertIn(f"\n[{wf.LABELS[kind][0]}] {wf.LABELS[kind][1]}: {len(names)}개\n", text)
            for name in names:
                self.assertIn(f"\n  {name} (", text)
        self.assertNotIn("password-of-the-shop", text)

    def test_databases_under_another_name(self) -> None:
        with contextlib.closing(sqlite3.connect(self.root / "store.dat")) as db:
            db.execute("CREATE TABLE t (x)")
            db.commit()
        self.write("backup", b"-- MySQL dump 10.13\n")
        self.write("backup1", b"-- MariaDB dump 10.19\n")
        self.write("backup2", b"PGDMP\x01")
        self.write("backup3", b"\xef\xbb\xbf-- phpMyAdmin SQL Dump\n")
        self.write("backup4", "-- phpMyAdmin SQL Dump\n".encode("utf-16"))
        self.write("backup5", "\ufeff-- phpMyAdmin SQL Dump\n".encode("utf-16-be"))
        self.write("backup6", b"--\n-- PostgreSQL database dump\n--\n")
        self.write("backup7", b"--\n-- PostgreSQL database cluster dump\n--\n")
        self.write("site.bak", b"TAPE\x00\x00\x03")
        self.write("site2.bak", b"MSSQLBAK\x02")
        self.write("list.txt", ROWS)
        self.write("list2.txt", b"REPLACE INTO member VALUES (1);")
        self.write("list3.txt", b"INSERT [dbo].[member] ([id]) VALUES (1)")
        self.write("late", b"/* HeidiSQL */\n" + TABLES * 300 + b"INSERT INTO `member` (`id`) VALUES\r\n\t(1);")
        self.write("script", "INSERT INTO member VALUES (1)".encode("utf-16"))
        self.write("tables.txt", TABLES)
        self.write("note.txt", b"We insert the disk into the box. A dump may begin with PGDMP or TAPE\x00.")
        self.write("example.py", b"run('INSERT INTO member VALUES (1)')  # a program that is no list")
        self.assertEqual(self.kinds(), dict.fromkeys(
            ("store.dat", "backup", *(f"backup{n}" for n in range(1, 8)), "site.bak", "site2.bak", "list.txt", "list2.txt", "list3.txt",
             "late", "script"), "db"))

    def test_old_copies_under_another_name(self) -> None:
        self.write("config.TXT", b"\xef\xbb\xbf\n<?php $password = '1';")
        self.write("config.bak", b"<?php $password = '1';")
        self.write("list.old", b"<%@ page language='java' %>")
        self.write("sitemap.old", b"<?xml version='1.0'?>")
        self.write("class.stub", b"<?php class {name} {}")
        expected = {"config.TXT": "copy", "config.bak": "copy", "list.old": "copy", "sitemap.old": "old"}
        self.assertEqual(self.kinds(), expected)
        self.assertEqual(self.kinds(documents=True), expected)

    def test_settings_with_a_password_that_a_server_shows_as_text(self) -> None:
        shown = {
            "lib/dbconn.inc": "<?php\n$db_host = 'localhost';\n$db_passwd2 = \"pw-1\";",
            "G5.INC": "<?php define('G5_MYSQL_PASSWORD', 'pw-1');",
            "array.inc": "<?php $db['pass']= 'pw-1';",
            "list.inc": "<?php return array('user' => 'shop', 'pwd' => 'pw-1');",
            "connect.inc": "<?php $link = mysql_connect('localhost', 'shop', 'pw-1');",
            "classic.inc": '<%\nConn.Open "Provider=SQLOLEDB;Data Source=db;User ID=sa;Password=pw-1"\n%>',
            "config.ini": "[db]\r\nuser = shop\r\ndb.password = pw-1\r\n",
            "my.cnf": "password=pw-1", "db.conf": "x\npwd = pw-1\n", "db.cfg": "passwd='pw-1'", "db.properties": "jdbc.password=pw-1",
            "dsn.ini": "db = Server=db; User Id=sa; Pwd=pw-1;", "weak.ini": "password = password1",
            "short.inc": "<?php $db_id = 'shop'; $db_pw = 'pw-1';", "shorter.inc": "<?php $dbpw='pw-1';", "note.conf": "x\n# password = pw-1\n",
            "signs.inc": "<?php $pass = '*pw$1%';",
            "pdo.inc": "<?php $db = new PDO('mysql:host=localhost;dbname=shop', 'shop', 'pw-1');",
            "pdo2.inc": "<?php $db = new \\PDO('mysql:host=localhost;dbname=shop', 'shop', 'pw-1');",
            "postgres.inc": "<?php $c = pg_connect(\"host=localhost dbname=shop user=shop password=pw-1\");",
            "connect3.inc": "<?php mysqli_real_connect($c, 'localhost', 'shop', 'pw-1');",
            "open.inc": '<%\nDbCon.Open "shopdsn", "shop", "pw-1"\n%>',
            "open2.inc": '<%\nDbCon.Open "Provider=SQLOLEDB;Data Source=127.0.0.1;Initial Catalog=shop", _\r\n           "shop", _\r\n           "pw-1"\n%>',
            "open3.inc": '<%\nDbCon.Open "DSN=" & strDsn, "shop", "pw-1"\n%>',
            "open4.inc": '<%\nDbCon.Open "Provider=SQLOLEDB.1;Persist Security Info=False;Data Source=db.example.com,1433;Initial Catalog=shop", "shop", "pw-1"\n%>',
            "application.inc": '<%\nApplication("db_password") = "pw-1"\n%>',
            "message/dbconn.inc": "<?php $db_password = 'pw-1';",  # no translation, whatever the folder is called
            "remark.ini": "[db]\npassword = pw-1 ; 운영 서버\n", "indent.cnf": "[client]\n    password=pw-1\n", "bom.properties": "\ufeffpassword=pw-1\n",
            "page.ini": '[db]\npassword = pw-1\n[site]\ntag = <script async src="https://www.example.com/tag.js"></script>\n',
            "mail.properties": "smtp.password=pw-1\nmail.template=<html><body>{0}</body></html>\n", "php7.ini": "; allow the <? tag\nmysqli.default_pw = pw-1\n",
            "guard.inc": ";<?php exit; ?>\n[db]\nuser = shop\npassword = pw-1\n", "guard2.inc": "# <?php die(); ?>\npassword = pw-1\n",
            "bracket.inc": "<?php $db_host = 'localhost'; $db_password = 'Shop(2024)!pw-1';", "bracket.cnf": "password=Shop(2024)pw-1\n",
            "message.ini": "[sms]\nid = shop\npassword = pw-1\n", "classes/message_db.properties": "db.password=pw-1\n", "message/sms.ini": "password = pw-1\n",
        }
        other = {
            "header.inc": '<input type="password" name="pass" value="">',
            "login.inc": "<?php if ($pass == '') die(); $pass = $_POST['pass']; $password = md5($pass);\n$password = '';\n$pwd = \"$old\";",
            "form.inc": "<?php $form['pass'] = array('#type' => 'password', '#title' => t('Password'));",
            "classic2.inc": "<%\npassword = Request(\"password\")\n%>",
            "board.inc": "<?php $sql = \"INSERT INTO board (subject) VALUES ('$subject')\";",  # a program, not a backup
            "php.ini": "memory_limit = 128M\npassword =\n",
            "flags.ini": "require_password = true\nshow_pass = none\n;password = old one\npassword = ;nothing\npwd = #nothing\nhint = type pwd = pw-1\n",
            "code.inc": "<?php $pass_yn = 'yes'; $password_type = 'md5hash'; $bypass = 'local'; $pass = $_POST['pass'] . 'salt'; $pwd = 'PW입력'; $pw = ''; $pw2 = 'pw'; $pw_ok = 'yes';",
            "classic3.inc": "<%\npwd = strPwd\n%>", "sample.inc": "<?php $p = array('password' => 'password', 'db_pass' => 'your_password');",
            "connect2.inc": "<?php $db = new mysqli('localhost', 'shop', $pw); mysql_connect('localhost', 'root', '');",
            "web/locale/ko/viewer.properties": "password_ok=확인\npassword_cancel=취소\n", "js/lang/nl.ini": 'LOGIN_PASSWORD="Wachtwoord"',
            "app/locale/de.properties": "password=Kennwort\n",
            "text_ko.properties": "password=비밀번호\npassword2=\\uBE44\\uBC00\npassword3=Password\npassword_cancel=Cancel\n",
            "query.properties": "member.insert=INSERT INTO MEMBER (ID) VALUES (?)\n",
            "top.inc": "<script>\nfunction check(f) {\npw = f.pw.value;\n}\n</script>", "popup.inc": "<%\nwindow.open('pop.html','pop','width=400,height=300')\n%>",
            "func.inc": "<?php $sql = \" update member set mb_password = '{$mb_password}' \";",
            "link.inc": '<%\nlink = "view.asp?id="&id&"&pwd="&pwd&"&page=1"\n%>', "WEB-INF/classes/messages_en.properties": "login.password=Password:\n",
            "messages_ko_KR.properties": "password=Kennwort\n", "message-common_ja.properties": "password=Kennwort\n", "messages/fr.ini": "password=Motdepasse\n",
            "message/en/login.ini": "password=Passcode\n", "messages.properties": "login.password=Password:\n",
            "member.inc": "<?php\n$sql = \"update member set at = now(), \" . \" password = password('$pw') \" . \" where id = ?\";",
            "salt.inc": "<?php $sql = \"select * from member where password=md5(concat(salt,'$pw'))\";", "locked.properties": "db.password=ENC(G6N718UuyPE5bHyWKyuLQSm02auQPUtm)\n",
            "sms.inc": '<%\nxmlHttp.Open "POST", url, False\nxmlHttp.setRequestHeader "Content-Type", "application/x-www-form-urlencoded"\n%>',
            "list2.inc": '<%\nrs.Open "select * from board", dbcon\ntitle = "Board"\nmode = "write"\n%>',
            "stream.inc": '<%\nstream.Open\nrs.Open sql, dbcon, 1, 3\nmode = "a"\n%>', "url.inc": '<%\nxmlHttp.Open "GET", "https://www.example.com/a?b=" & c, False\nx = "y"\n%>',
            "WEB-INF/classes/messages.properties": "login.password=Password(*)\njoin.password=Password(8+)\n",
            "quoted.inc": "<?php $sql .= \"password=password(\\\"$pw\\\") \"; $sql2 = \"password = old_password('%s')\"; $sql3 = \"password=old_password(%s)\";",
            "app.conf": "password = env(DB_PASSWORD)\n",
            "run.php": "<?php $db_password = 'pw-1';",  # the server runs it and shows nothing
            "notes.html": "password = pw-1", "install.txt": "password = pw-1",
        }
        for name, text in (shown | other).items():
            self.write(name, text.encode())
        self.assertEqual(self.kinds(), dict.fromkeys(shown, "plain"))
        code, text = run(str(self.root))
        self.assertEqual((code, "pw-1" in text), (1, False))
        self.assertIn("[확인] 비밀번호가 적힌 설정 파일", text)
        self.assertIn("그 안의 비밀번호도 바꿉니다", text)
        self.write("unicode.ini", "[db]\r\npassword=pw-1\r\n".encode("utf-16"))
        self.assertEqual(self.kinds()["unicode.ini"], "plain")
        self.write("export.inc", ROWS)  # no program: somebody gave a backup this name
        self.write("site.zip", zipped(**{"lib/dbconn.inc": b"<?php $db_password = 'pw-1';"}))
        self.assertEqual({name: kind for name, kind in self.kinds().items() if kind != "plain"}, {"export.inc": "db", "site.zip": "archive"})

    def test_settings_made_to_cost_time(self) -> None:
        for piece in (b"pass", b"pass.", b"pass ", b"'pwd ", b"pass=", b"define('", b"define('pass',", b"mysql_connect(", b"mysql_connect('a',", b"new PDO('a','b','",
                      b"a", b"\n ", b"'pass'='", b"your", b"'a=b ", b"pg_connect('a=b ", b".Open 'a','b',", b" ", b"pass=abc ;", b"\xef\xbb\xbf ", b"'&pwd="):
            with self.subTest(piece):
                started = time.perf_counter()
                wf.judge_content(io.BytesIO(piece * (70_000 // len(piece))), "a.ini")
                self.assertLess(time.perf_counter() - started, 2.0)

    def test_private_key_under_another_name(self) -> None:
        self.write("server.key.txt", BEGIN + b"\r\n" + b"A" * 64)
        self.write("locked.txt", BEGIN.replace(b"BEGIN", b"BEGIN RSA") + b"\nProc-Type: 4,ENCRYPTED\n")
        self.write("firebase.json", b'{"private_key": "' + BEGIN + b"\\n" + b"A" * 64)
        self.write("chain.pem", b"-----BEGIN CERTIFICATE-----\n" + b"A" * 9_000 + b"\n" + BEGIN + b"\n" + b"A" * 64)
        self.write("reader.py", b"START = b'" + BEGIN + b"'")
        self.write("public.pem", b"-----BEGIN CERTIFICATE-----\n" + b"A" * 64)
        self.assertEqual(self.kinds(), dict.fromkeys(("server.key.txt", "locked.txt", "firebase.json", "chain.pem"), "secret"))

    def test_tools_under_another_name(self) -> None:
        self.write("test.php", b"<?php\nphpinfo();\n?>")
        self.write("x/phpinfo.php", b"<?php\n" + b"/* who may see this? */\n" * 20 + b"phpinfo (INFO_ALL);")
        self.write("db.php", b"<?php\n/** Adminer - Compact database management\n" + b"x" * 100_000)
        self.write("long.php", b"<?php\n" + b"x" * 100_000)
        self.assertEqual(self.kinds(), dict.fromkeys(("test.php", "x/phpinfo.php", "db.php"), "tool"))

    def test_sql_file_with_tables_only_is_no_leak(self) -> None:
        for number in range(5):
            self.write(f"install/{number}.sql", TABLES)
        code, text = run(str(self.root))
        self.assertEqual((code, set(self.kinds().values())), (0, {"schema"}))
        self.assertIn(f"[참고] {wf.LABELS['schema'][1]}: 5개", text)
        self.assertEqual(text.count(".sql ("), 3)  # Gnuboard has 48 of them
        self.assertIn("그 밖에 2개", text)
        self.assertIn("눈에 띄는 것이 없습니다", text)

    def test_sql_file_with_rows(self) -> None:
        self.write("late.sql", TABLES * 60_000 + ROWS)
        self.write("edge.sql", b"x" * (wf.HEAD + wf.CHUNK - 8) + b" INSERT INTO t VALUES (1)")
        self.write("wide.sql", "INSERT INTO t VALUES (1)".encode("utf-16"))
        self.write("packed.sql", b"PGDMP\x01\x0e\x00")
        self.assertEqual(self.kinds(), dict.fromkeys(("late.sql", "edge.sql", "wide.sql", "packed.sql"), "db"))
        self.write("wide.sql", "CREATE TABLE t (id INT)".encode("utf-16"))
        self.assertEqual(self.kinds()["wide.sql"], "schema")

    def test_rows_as_every_program_writes_them(self) -> None:
        for text in (b"INSERT INTO `member` (`id`, `name`) VALUES\n(1, 'a')", b"INSERT INTO member VALUES(1)", b"INSERT  IGNORE INTO t VALUES (1)",
                     b"REPLACE INTO `t` VALUES (1)", b"INSERT [dbo].[my member] ([id]) VALUES (1, N'a')", b"Insert into SHOP.T (ID) values (1)",
                     b"SET x;\nCOPY public.member (id, name) FROM stdin;\n1\tKim\n", b'COPY public."my member" (id) FROM stdin;\n1\n',
                     "insert into 회원 values (1)".encode("cp949"), "INSERT INTO `member` (`번호`, `주소(상세)`) VALUES (1, 'a')".encode("cp949"),
                     b"INSERT INTO [size] ([size (cm)], [b (c)]) VALUES (1, 2)", "INSERT INTO `회원(탈퇴)` (`번호`) VALUES\n(1)".encode(),
                     "INSERT [dbo].[주문 (2024년; 2차)] ([1) 성명], [2) 번호]) VALUES (N'a', 1)".encode(), f"INSERT INTO `{'가' * 64}` VALUES (1)".encode(),
                     b'INSERT INTO "public"."my (old) member" VALUES (1)', b"INSERT  DELAYED IGNORE INTO `t` VALUES (1)", b"INSERT INTO `a` SET `b` = 1",
                     b"INSERT INTO [t] ([a])\r\nSELECT 1 UNION ALL\r\nSELECT 2", b"INSERT INTO t SELECT N'a', 1", b"COPY t (a) FROM stdin WITH (FORMAT csv);\n1\n",
                     b"COPY t FROM stdin CSV HEADER;\n1\n"):
            with self.subTest(text):
                self.assertTrue(wf.has_rows(io.BytesIO(), text))
        for text in (b"INSERT INTO a SELECT * FROM b", b"INSERT INTO a (b) SELECT b FROM c", b"Insert the new values (1, 2)", b"a COPY b FROM stdin;",
                     b"Insert into the box, set a date", b"Insert into place (see below), then select 1 item", b"Copy files\nfrom stdin of the tool; then go on"):
            with self.subTest(text):
                self.assertFalse(wf.has_rows(io.BytesIO(), text))

    def test_rows_in_the_encoding_of_sql_server(self) -> None:
        # Half of each of these letters is the byte of a bracket or a semicolon
        rows = f"INSERT [dbo].[회원{'명단' * 40}] ([번호], [차량번호], [패스워드], [할인율]) VALUES (1, N'12가3456', N'a', 5)\r\nGO\r\n"
        tables = "CREATE TABLE [dbo].[회원] ([번호] [int], [차량번호] [nvarchar](20))\r\nGO\r\n"
        for encoding, mark in (("utf-16-le", "\ufeff"), ("utf-16-be", "\ufeff"), ("utf-8", ""), ("cp949", "")):
            with self.subTest(encoding):
                self.write("member.sql", (mark + tables + rows).encode(encoding))
                self.assertEqual(self.kinds()["member.sql"], "db")
                self.write("member.sql", (mark + tables * (wf.CHUNK // 60) + rows).encode(encoding))  # behind the first piece that is read
                self.assertEqual(self.kinds()["member.sql"], "db")
                self.write("member.sql", (mark + tables).encode(encoding))
                self.assertEqual(self.kinds()["member.sql"], "schema")

    def test_one_file_cannot_take_all_the_time(self) -> None:
        self.write("tables.sql", TABLES * 200)
        self.write("tables.txt", TABLES * 3_000)
        with mock.patch.object(wf, "FILE_SECONDS", -1.0):
            self.assertEqual(self.kinds(), {"tables.sql": "unread", "tables.txt": "unread", "robots.txt": "unread"})
        for part in (b"INSERT INTO [", b"COPY `\n", b"INSERT INTO a (", b"INSERT INTO a" + b" " * 60, b"INSERT INTO a (b(c)", b"(a)", b"INSERT INTO a(`", b"INSERT INTO a ()",
                     b"INSERT [a]", b"INSERT INTO `a`.", b"INSERT INTO a.`b`" * 6, b"INSERT INTO a SET ", b"INSERT [" * 16 + b" " * 130 + b"(" + b"x" * 50_000):
            with self.subTest(part):
                start = time.perf_counter()
                self.assertFalse(wf.has_rows(io.BytesIO(), part * (200_000 // len(part))))
                self.assertLess(time.perf_counter() - start, 3)
        start = time.perf_counter()
        self.assertEqual(wf.look_into(io.BytesIO(zipped(**{".sql-" * 13_000 + "/x": b"x"})), "a.zip"), ("archive", ""))
        self.assertLess(time.perf_counter() - start, 2)
        self.assertLess(len(wf.look_into(io.BytesIO(zipped(**{"x" * 65_000 + ".php": b"x"})), "a.zip")[1]), 400)  # it is printed

    def test_developer_folder_is_named_once(self) -> None:
        for name in (".git/config", ".git/objects/aa/bb", "shop/.svn/wc.db", ".vscode/sftp.json", ".hg/dirstate", ".idea/dataSources.xml"):
            self.write(name, b"x")
        self.write("x.git/readme.txt", b"x")
        self.assertEqual(self.kinds(), dict.fromkeys((".git/", "shop/.svn/", ".vscode/", ".hg/", ".idea/"), "developer"))

    def test_excluded_name(self) -> None:
        self.write("logs/today.log", b"x")
        self.write("data/shop.sql", ROWS)
        self.assertEqual(run(str(self.root), "--exclude", "logs/", "data/shop.sql")[0], 0)
        self.assertEqual(run(str(self.root), "--exclude", "logs/", "--exclude", "data")[0], 0)
        code, text = run(str(self.root), "--exclude", "../logs")
        self.assertEqual(code, 2)
        self.assertIn("폴더 아래의 이름만", text)

    def test_only_links_out_of_the_folder_are_named(self) -> None:
        outside = self.tmp / "html-old"  # begins like the folder itself
        outside.mkdir()
        (outside / "shop.sql").write_bytes(ROWS)
        make_folder_link(outside, self.root / "storage")
        make_folder_link(self.root / "img", self.root / "pictures")
        self.assertEqual(self.kinds(), {"storage": "link"})
        make_folder_link(self.root, self.tmp / "www")
        same = str(self.tmp / "www")
        self.assertEqual([item.path for item in wf.check_folder(same)[0]], ["storage"])
        for target, out in ((os.path.join("..", "img"), False), (os.path.join("..", "..", "store"), True),
                            (os.path.join(same, "img"), False)):
            with self.subTest(target), mock.patch.object(os, "readlink", return_value=target):
                self.assertEqual(wf.leads_out(same, "a/link"), out)

    def test_names_cannot_change_the_screen_or_show_a_number(self) -> None:
        text = wf.report([wf.Found("db", "a\x1b[2J\n.sql", 1), wf.Found("packed", "x/홍길동 010-1234-5678.zip", 1, "", "y/010-1234-5678.sql")],
                         2, None, False)
        self.assertIn("a?[2J?.sql", text)
        self.assertIn("x/홍길동 ... (0.1KB, y/010-...)", text)
        name = b"old/\xb9\xe9\xbe\xf7.sql".decode("utf-8", "surrogateescape")  # cp949, as Linux shows it to Python
        self.assertEqual([wf._shown(name), wf._shown("새/백업.sql"), wf._shown("\udc80.sql")], ["old/백업.sql", "새/백업.sql", "?.sql"])

    def test_downloaded_files_come_first(self) -> None:
        days = ["2026-12-06"]
        text = wf.report([wf.Found("db", "b.sql"), wf.Found("db", "a.sql"), wf.Found("db", "c.sql", days=days)], 3, None, True)
        self.assertEqual(sorted("abc", key=lambda name: text.index(f"\n  {name}.sql")), ["c", "a", "b"])

    def test_long_list_is_shortened_and_says_so(self) -> None:
        for number in range(wf.SHOWN + 3):
            self.write(f"d/{number}.sql.gz", b"x")
        code, text = run(str(self.root))
        self.assertEqual(code, 1)
        self.assertEqual(text.count(".sql.gz"), wf.SHOWN)
        self.assertIn("그 밖에 3개", text)


class ArchiveTest(FolderTest):
    def test_what_is_inside_of_an_archive(self) -> None:
        danger, photo = {"home/shop.sql": ROWS}, {"cat.jpg": b"x"}
        packed = {
            "a.zip": zipped(**danger), "b.tar": tarred("w", **danger), "c.tar.gz": tarred("w:gz", **danger),
            "d.tgz": tarred("w:gz", **{"www/index.php": b"x"}), "e.tar.xz": tarred("w:xz", **{"www/.git/config": b"x"}),
            "f.zip": zipped(**{"www/.env": b"x"}), "g.zip": zipped(**{"www/config.php.bak": b"x"}), "h.tar": tarred("w", **{"www\\.env": b"x"}),
            "i.gz": gzip.compress(ROWS), "j.bz2": bz2.compress(ROWS), "k.xz": lzma.compress(ROWS),
            # a zip at the end does not make the tar a zip
            "l.tar": tarred("w", **danger, **{"photos.zip": zipped(**photo)}),
            # under another name
            "backup": tarred("w:gz", **danger), "backup.dat": zipped(**danger), "backup2": tarred("w", **danger), "backup.zip.1": zipped(**danger),
            "backup3": tarred("w:bz2", **danger), "backup4": tarred("w:xz", **danger), "www.tar.gz.20260101": tarred("w:gz", **danger),
            "db.bak.gz": gzip.compress(ROWS), "old.bak": zipped(**danger), "data.gz": gzip.compress(ROWS),
            "config.txt.gz": gzip.compress(b"<?php $password = '1';"),
        }
        harmless = {
            "catalogue.zip": zipped(**{"2026.pdf": b"x"}), "price.pdf.zip": zipped(**{"price.pdf": b"x"}), "photos.tar.gz": tarred("w:gz", **photo),
            "photos": tarred("w:xz", **photo), "text.gz": gzip.compress(b"hello"), "text.bz2": bz2.compress(b"hello"),
        }
        for name, data in {**packed, **harmless, "price.pdf": b"x", "data": b"not the same as in data.gz"}.items():
            self.write(name, data)
        self.assertEqual(self.kinds(), dict.fromkeys(packed, "packed") | dict.fromkeys(harmless, "archive"))
        found = self.details()
        self.assertEqual({found[name][1] for name in harmless}, {""})
        self.assertEqual(found["l.tar"][1], "안에 home/shop.sql")  # the reader learns which file is meant
        self.assertIn(", 안에 home/shop.sql)", run(str(self.root))[1])

    def test_archive_in_an_archive(self) -> None:
        self.write("a.zip", zipped(**{"1.zip": zipped(**{"shop.sql": ROWS}), "2.zip": b"x"}))
        self.write("b.zip", zipped(**{"1.zip": b"x", "shop.sql": ROWS}))
        self.assertEqual(self.details(), {"a.zip": ("archive", "안에 압축 파일이 또 있음: 1.zip"), "b.zip": ("packed", "안에 shop.sql")})

    def test_korean_names_from_windows(self) -> None:
        # Windows writes them in cp949 and does not say so
        self.write("a.zip", zipped(**{"aaaa.sql": ROWS}).replace(b"aaaa", "백업".encode("cp949")))
        self.write("b.zip", zipped(**{"백업.sql": ROWS}))
        self.assertEqual(self.details(), dict.fromkeys(("a.zip", "b.zip"), ("packed", "안에 백업.sql")))
        for data, name in ((zipped(**{"Müller.sql": ROWS}), "Müller.sql"), (zipped(**{"aaaa.sql": ROWS}).replace(b"aaaa", b"\xff" * 4), "\xa0" * 4 + ".sql")):
            self.assertEqual(wf.look_into(io.BytesIO(data), "c.zip"), ("packed", f"안에 {name}"))

    def test_archive_that_cannot_be_opened_is_still_named(self) -> None:
        unseen = {
            "a.zip": b"PK\x03\x04 broken", "b.tar.gz": tarred("w:gz", **{"x/shop.sql": ROWS})[:30], "c.7z": b"7z\xbc\xaf\x27\x1c",
            "d.gz": gzip.compress(b"x" * 99)[:12], "empty.zip": b"", "backup.7z.001": b"7z\xbc\xaf\x27\x1c", "backup.old": b"Rar!\x1a\x07",
            "backup.1": b"ALZ\x01", "backup.2": b"EGGA", "backup.3": b"\x28\xb5\x2f\xfd",
        }
        for name, data in unseen.items():
            self.write(name, data)
        self.assertEqual(self.details(), dict.fromkeys(unseen, ("archive", "안을 볼 수 없음")))

    def test_broken_archive_says_that_something_is_missing(self) -> None:
        self.write("a.tar", tarred("w", **{"cat.jpg": b"x" * 3_000, "shop.sql": ROWS})[:3_000])
        self.assertEqual(self.details(), {"a.tar": ("archive", "깨져서 끝까지 보지 못함")})

    def test_very_large_archive_does_not_stop_the_check(self) -> None:
        # Less than 1 KB that unpacks to 2 MB: the limits have to count what comes out, not what goes in
        self.write("huge.tar.bz2", tarred("w:bz2", **{"cat.jpg": b"\x00" * 2_000_000, "shop.sql": ROWS}))
        self.write("huge.gz", gzip.compress(TABLES + b" " * 9_000_000))
        self.assertEqual(self.kinds(), {"huge.tar.bz2": "packed", "huge.gz": "archive"})
        name = tarfile.TarInfo("PaxHeader")
        name.type, name.size = tarfile.XHDTYPE, 3_000_000_000  # tarfile would keep all of it in memory
        self.write("name.tar.gz", gzip.compress(name.tobuf() + b"\x00" * 2_000_000))
        expected = dict.fromkeys(("huge.tar.bz2", "huge.gz", "name.tar.gz"), ("archive", "너무 커서 끝까지 보지 못함"))
        with mock.patch.object(wf, "FILE_BYTES", 1_500_000):
            self.assertEqual(self.details(), expected)
        with mock.patch.object(wf.time, "monotonic", side_effect=itertools.count(step=1.0)):
            self.assertEqual(self.details(), expected)


class DocumentTest(FolderTest):
    def test_lists_are_only_read_when_asked(self) -> None:
        self.write("licence/list.csv", "\n".join(f"회원{n},010-1234-{n:04d}" for n in range(wf.MANY)).encode())
        self.write("licence/contact.txt", "문의 010-1234-5678".encode())
        self.assertEqual(self.kinds(), {})
        self.assertEqual(self.details(documents=True), {"licence/list.csv": ("personal", "개인정보로 보이는 것 10곳")})
        code, text = run(str(self.root), "--documents")
        self.assertEqual(code, 1)
        self.assertIn("10곳", text)
        self.assertNotIn("010-1234", text)

    def test_one_registration_number_is_enough(self) -> None:
        with mock.patch.object(wf, "check_file", return_value=([("셀", "kr_resident_or_foreigner_id", 1)], [])):
            self.assertIn("1곳", wf.personal("x"))
        for count, text in ((1, ""), (2, "개인정보로 보이는 것 10곳")):  # sheets of one document
            with mock.patch.object(wf, "check_file", return_value=([("셀", "kr_mobile_phone", wf.MANY // 2)] * count, [])):
                self.assertEqual(wf.personal("x"), text)

    def test_document_that_cannot_be_read_does_not_stop_the_check(self) -> None:
        self.write("empty.txt", b"")  # WordPress has one
        self.write("LICENSE.txt", b"\n".join(b"Author %d <author%d@example.com>" % (n, n) for n in range(30)))
        self.assertEqual(run(str(self.root), "--documents")[0], 0)
        self.write("locked.xlsx", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 600)  # with a password
        self.write("members.XLS", b"\xd0\xcf\x11\xe0")
        self.write("members.hwp", b"\xd0\xcf\x11\xe0")
        self.write("price.pdf", b"%PDF-1.7")
        self.assertEqual(self.kinds(), {})
        self.assertEqual(self.kinds(documents=True),
                         {"locked.xlsx": "unread", "members.XLS": "document", "members.hwp": "document", "price.pdf": "document"})
        code, text = run(str(self.root), "--documents")
        self.assertEqual(code, 2)
        self.assertIn("[확인 못함] 이 도구가 읽지 못하는 문서", text)


    def test_list_that_is_too_large_is_no_pass(self) -> None:
        text = "".join(f"<si><t>가상회원{n} 010-1234-{n:04d}</t></si>" for n in range(wf.MANY - 1))
        sheet = {"[Content_Types].xml": b"<Types/>", "xl/workbook.xml": b"<workbook/>", "xl/sharedStrings.xml": f"<sst>{text}</sst>".encode()}
        self.write("list.xlsx", zipped(**sheet))
        self.assertEqual(self.kinds(documents=True), {})  # a few numbers are no list
        with mock.patch.object(publish_check, "MAX_PART_BYTES", 200):
            code, text = run(str(self.root), "--documents")
            self.assertEqual(self.kinds(documents=True), {"list.xlsx": "unread"})
        self.assertEqual(code, 2)
        self.assertIn("list.xlsx", text)
        self.write("list.xlsx", zipped(**sheet, **{"xl/media/image1.png": b"\x89PNG", "xl/vbaProject.bin": b"\xd0\xcf"}))
        self.assertEqual(self.kinds(documents=True), {})  # a picture or a macro in a letter is ordinary


class LogTest(FolderTest):
    def setUp(self) -> None:
        super().setUp()
        self.write("backup/shop.sql", ROWS)

    def days(self, log: str, prefix: str = "/") -> dict[str, int]:
        found = wf.check_folder(str(self.root))[0]
        wf.add_downloads(found, [log], prefix)
        return {item.path: len(item.days) for item in found}

    def test_downloads_are_counted(self) -> None:
        log = self.log(
            ("05/Dec/2026", "GET", "/", 200, 100),
            ("06/Dec/2026", "GET", "/backup/shop.sql", 200, 2_000_000),
            ("07/Dec/2026", "GET", "/backup//shop%2Esql?x=1", 206, 1_000_000),
            ("08/Dec/2026", "HEAD", "/backup/shop.sql", 200, 0),
            ("09/Dec/2026", "GET", "/backup/shop.sql", 404, 10),
            ("10/Dec/2026", "GET", "/backup/shop.sql.txt", 200, 10),
        )
        code, text = run(str(self.root), "--access-log", log)
        self.assertEqual(code, 1)
        self.assertIn("내려받은 기록 2번(접속한 곳 1군데), 처음 2026-12-06, 마지막 2026-12-07, 보낸 양 합계 3.0MB", text)
        self.assertIn("2026-12-05부터 2026-12-10까지", text)
        self.assertIn("누군가 내려받은 기록이 있습니다", text)
        self.assertIn("INCIDENT_NOTICE.md", text)
        self.assertNotIn("내려받은 기록이 없습니다", text)
        self.assertNotIn("203.0.113.7", text)

    def test_no_download_is_said_with_the_days_that_were_seen(self) -> None:
        log = self.log(("05/Dec/2026", "GET", "/", 200, 100))
        code, text = run(str(self.root), "--access-log", log)
        self.assertEqual(code, 1)
        self.assertIn("2026-12-05부터 2026-12-05까지", text)
        self.assertIn("내려받은 기록이 없습니다", text)
        self.assertNotIn("INCIDENT_NOTICE.md", text)
        self.assertNotIn("--access-log", text)

    def test_no_download_of_a_file_that_somebody_has_to_look_at(self) -> None:
        (self.root / "backup/shop.sql").unlink()
        self.write("inc/dbcon.inc", b"<?php $db_password = 'pw-1';")
        text = run(str(self.root), "--access-log", self.log(("05/Dec/2026", "GET", "/mall/inc/dbcon.inc", 200, 30)))[1]
        self.assertIn("위의 파일을 내려받은 기록이 없습니다", text)
        self.assertIn("--url-prefix", text)
        text = run(str(self.root), "--access-log", str(self.tmp / "access.log"), "--url-prefix", "mall")[1]
        self.assertIn("내려받은 기록 1번", text)

    def test_file_for_visitors_is_no_leak(self) -> None:
        (self.root / "backup/shop.sql").unlink()
        self.write("catalogue.zip", zipped(**{"2026.pdf": b"x"}))
        code, text = run(str(self.root), "--access-log", self.log(("05/Dec/2026", "GET", "/catalogue.zip", 200, 0)))
        self.assertEqual(code, 1)  # somebody has to look whether it is for visitors
        self.assertIn("내려받은 기록 1번(접속한 곳 1군데), 처음 2026-12-05, 마지막 2026-12-05\n", text)
        self.assertNotIn("INCIDENT_NOTICE.md", text)
        self.assertNotIn("할 일", text)

    def test_file_is_moved_at_once_and_still_found_in_the_log(self) -> None:
        text = run(str(self.root))[1]
        self.assertLess(text.index("1. 백업, 옛 사본, 도구는 지우지 말고"), text.index("2. 이미 내려받은 사람이"))
        log = self.log(("05/Dec/2026", "GET", "/backup/shop.sql", 200, 57))
        (self.tmp / "kept").mkdir()
        (self.root / "backup").rename(self.tmp / "kept/backup")
        self.assertIn("내려받은 기록 1번", run(str(self.tmp / "kept"), "--access-log", log)[1])
        self.assertNotIn("--access-log", run(str(self.tmp / "kept"), "--access-log", log)[1])

    def test_a_folder_with_a_dot_in_its_name_is_no_site(self) -> None:
        for prefix in ("shop.old", "shop.old/", "/shop.old/", "shop.old/data", "v1.2/shop/", "www.example.com/shop.old", "https://www.example.com/shop.old/data"):
            address = prefix.removeprefix("https://").removeprefix("www.example.com").strip("/")
            with self.subTest(prefix):
                text = run(str(self.root), "--access-log", self.log(("05/Dec/2026", "GET", f"/{address}/backup/shop.sql", 200, 57)), "--url-prefix", prefix)[1]
                self.assertIn("내려받은 기록 1번", text)
                self.assertNotIn("확인 못함", text)

    def test_address_from_which_nothing_was_sent(self) -> None:
        log = self.log(("05/Dec/2026", "GET", "/old/backup/shop.sql", 403, 150), ("05/Dec/2026", "GET", "/index.html", 200, 900))
        text = run(str(self.root), "--access-log", log, "--url-prefix", "old")[1]
        self.assertIn("[확인 못함] 접속기록에 파일이 나간 적이 없는 주소", text)  # the address itself is in the log
        self.assertNotIn("내려받은 기록이 없습니다", text)

    def test_nothing_is_said_about_downloads_through_a_link(self) -> None:
        (self.root / "backup/shop.sql").unlink()
        outside = self.tmp / "data"
        outside.mkdir()
        (outside / "shop.sql").write_bytes(ROWS)
        make_folder_link(outside, self.root / "storage")
        text = run(str(self.root), "--access-log", self.log(("05/Dec/2026", "GET", "/storage/shop.sql", 200, 57)))[1]
        self.assertIn("그 안은 보지 않았으니", text)
        self.assertNotIn("내려받은 기록이 없습니다", text)

    def test_clean_folder_with_a_log(self) -> None:
        (self.root / "backup/shop.sql").unlink()
        log = self.log(("05/Dec/2026", "GET", "/backup/shop.sql", 404, 100))  # only refused, but it is a log
        code, text = run(str(self.root), "--access-log", log)
        self.assertEqual(code, 0)
        self.assertIn("눈에 띄는 것이 없습니다", text)
        self.assertIn("2026-12-05부터 2026-12-05까지", text)
        self.assertNotIn("내려받은 기록이 없습니다", text)
        empty = self.log(name="new.log")  # the server has just begun it
        self.assertEqual(run(str(self.root), "--access-log", log, empty)[0], 0)
        self.assertEqual(run(str(self.root), "--access-log", empty)[0], 2)

    def test_visit_to_a_tool_is_no_leak(self) -> None:
        self.write("adminer.php", b"x")
        text = run(str(self.root), "--access-log", self.log(("06/Dec/2026", "GET", "/adminer.php?server=x", 200, 5)))[1]
        self.assertIn("연 기록 1번(접속한 곳 1군데)", text)
        self.assertNotIn("INCIDENT_NOTICE.md", text)

    def test_packed_logs_and_several_files(self) -> None:
        first = self.log(("30/Nov/2026", "GET", "/backup/shop.sql", 200, 5), name="u_1.log")
        packed = self.tmp / "access.log.2.gz"
        packed.write_bytes(gzip.compress(Path(first).read_bytes()))
        second = self.log(("01/Jan/2027", "GET", "/backup/shop.sql", 200, 5), name="u_2.log")
        for logs in ([second, str(packed)], [first, "--access-log", second], [str(self.tmp / "u_*.log")]):  # Windows does not know *
            with self.subTest(logs):
                text = run(str(self.root), "--access-log", *logs)[1]
                self.assertIn("내려받은 기록 2번", text)
                self.assertIn("2026-11-30부터 2027-01-01까지", text)

    def test_log_of_iis(self) -> None:
        self.write("My Backup.zip", zipped(**{"shop.sql": ROWS}))
        log = self.tmp / "u_ex261206.log"
        log.write_text(
            "#Software: Microsoft Internet Information Services 10.0\n"
            "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query c-ip sc-status sc-bytes\n"
            "2026-12-06 01:00:00 10.0.0.1 GET /BACKUP/Shop.SQL - 203.0.113.7 200 70\n"
            "2026-12-07 01:00:00 10.0.0.1 GET /my+backup.zip - 203.0.113.8 200 70\n"
            "2026-12-07 01:00:00 10.0.0.1 GET /my+backup.zip - 203.0.113.8 404 70\n"
            "2026-12-07 01:00:00 10.0.0.1 HEAD /my+backup.zip - 203.0.113.8 200 70\n"
            "2026-12-08 cut off\n", encoding="utf-8")
        found = wf.check_folder(str(self.root))[0]
        self.assertEqual(wf.add_downloads(found, [str(log)]), ("2026-12-06", "2026-12-07"))
        self.assertEqual({item.path: (item.days, item.visitors, item.sent) for item in found}, {
            "backup/shop.sql": (["2026-12-06"], {"203.0.113.7"}, 70), "My Backup.zip": (["2026-12-07"], {"203.0.113.8"}, 70)})

        self.assertEqual(list(wf.read_log(["#Fields: time cs-uri-stem sc-status", "01:00:00 /a 200"])), ["01:00:00 /a 200"])  # without the day

    def test_names_that_differ_in_capital_letters_only(self) -> None:
        found = [wf.Found("db", "Shop.sql"), wf.Found("db", "shop.sql"), wf.Found("archive", "C++.zip")]
        wf.add_downloads(found, [self.log(("06/Dec/2026", "GET", "/Shop.sql", 200, 5), ("06/Dec/2026", "GET", "/c++.ZIP", 200, 5))])
        self.assertEqual([len(item.days) for item in found], [1, 0, 1])

    def test_log_of_apache_for_several_sites(self) -> None:
        log = self.tmp / "other_vhosts_access.log"
        line = '{} - frank [06/Dec/2026:10:00:00 +0900] "GET /backup/shop.sql HTTP/1.1" 200 5 "-" "-"\n'
        log.write_text("".join(map(line.format, (
            "shop.example.com:443 203.0.113.7", "shop.example.com:443 203.0.113.8", "203.0.113.9", "2001:db8::1"))), encoding="utf-8")
        found = wf.check_folder(str(self.root))[0]
        wf.add_downloads(found, [str(log)])
        self.assertEqual(found[0].visitors, {"203.0.113.7", "203.0.113.8", "203.0.113.9", "2001:db8::1"})

    def test_address_of_the_folder_and_files_in_a_developer_folder(self) -> None:
        self.write(".git/config", b"x")
        log = self.log(("06/Dec/2026", "GET", "/shop/backup/shop.sql", 200, 5), ("06/Dec/2026", "GET", "/shop/.git/HEAD", 200, 5),
                       ("06/Dec/2026", "GET", "http://shop.example.com/shop/.git/config", 200, 5), ("06/Dec/2026", "GET", "/backup/shop.sql", 200, 5))
        for prefix in ("/shop/", "shop", "https://shop.example.com/shop", "shop.example.com/shop", "//shop.example.com/shop", "www.shop.example.com:8080/shop"):
            with self.subTest(prefix):
                self.assertEqual(self.days(log, prefix), {".git/": 2, "backup/shop.sql": 1})
        self.assertEqual(self.days(log, "https://shop.example.com"), {".git/": 0, "backup/shop.sql": 1})
        log = self.log(("06/Dec/2026", "GET", "/%EA%B0%80%EA%B2%8C/backup/shop.sql", 200, 5))
        for prefix in ("/가게/", "https://shop.example.com/%EA%B0%80%EA%B2%8C/"):
            with self.subTest(prefix):
                self.assertEqual(self.days(log, prefix), {".git/": 0, "backup/shop.sql": 1})

    def test_korean_names_in_the_log(self) -> None:
        self.write("자료/백업.sql", ROWS)
        address = "/%EC%9E%90%EB%A3%8C/%EB%B0%B1%EC%97%85.sql"
        self.assertEqual(self.days(self.log(("06/Dec/2026", "GET", address, 200, 5))), {"backup/shop.sql": 0, "자료/백업.sql": 1})
        name = b"\xb9\xe9\xbe\xf7.sql"  # cp949
        found = [wf.Found("db", name.decode("utf-8", "surrogateescape"))]  # as Linux shows it to Python
        log = Path(self.log(("06/Dec/2026", "GET", "/%B9%E9%BE%F7.sql", 200, 5), ("07/Dec/2026", "GET", "/NAME", 200, 5)))
        log.write_bytes(log.read_bytes().replace(b"NAME", name))
        wf.add_downloads(found, [str(log)])
        self.assertEqual(found[0].days, ["2026-12-06", "2026-12-07"])
        found = [wf.Found("db", "백업.sql")]  # a copy of the folder on a PC, and the log of the old server
        wf.add_downloads(found, [str(log)])
        self.assertEqual(found[0].days, ["2026-12-06", "2026-12-07"])
        for address, days in (("/%BC%EE%C7%CE%B8%F4/backup/shop.sql", 1), ("/%BC%EE%C7%CE%B8%F4/index.html", 0)):
            found = [wf.Found("db", "backup/shop.sql")]
            wf.add_downloads(found, [self.log(("06/Dec/2026", "GET", address, 200, 5))], "쇼핑몰")
            self.assertEqual([(item.kind, len(item.days)) for item in found], [("db", days)])  # the address is right

    def test_log_that_changes_its_form_does_not_pass(self) -> None:
        known = NGINX.format(day="05/Dec/2026", method="GET", address="/", status=200, sent=5)
        for other in ('{"time":"2026-12-06T10:00:00+09:00","remote_addr":"203.0.113.9","request":"GET /backup/shop.sql HTTP/1.1","status":200}\n',
                      '203.0.113.9 - - [2026-12-06T10:00:00+09:00] "GET /backup/shop.sql HTTP/1.1" 200 57\n'):
            log = self.tmp / "changed.log"
            log.write_text(known * 900 + other * 100, encoding="utf-8")
            with self.subTest(other):
                text = run(str(self.root), "--access-log", str(log))[1]
                self.assertIn("changed.log (1,000줄 가운데 100줄을 읽지 못함. 그 줄에 위의 파일 이름이 있음)", text)
                self.assertIn(f"[확인 못함] {wf.LABELS['records'][1]}: 1개", text)
                self.assertIn("읽은 줄에는 위험한 것을 내려받은 기록이 없습니다", text)
                self.assertNotIn("거기에는", text)
        # Scanners send such things to every server, and the last line of a log is often cut off
        noise = ['"\\x16\\x03\\x01\\x02" 400 157', '"-" 408 0', '"" 400 0', '"GET /a b HTTP/1.1" 400 0']
        log.write_text((known + "".join(known.replace('"GET / HTTP/1.1" 200 5', line) for line in noise)) * 9 + "\n" + known[:40], encoding="utf-8")
        self.assertNotIn("확인 못함", run(str(self.root), "--access-log", str(log))[1])
        log.write_text("#Fields: date c-ip cs-method sc-status\n" + "2026-12-05 203.0.113.9 GET 200\n" * 9, encoding="utf-8")  # without the address
        self.assertIn("changed.log (9줄 가운데 9줄을 읽지 못함)", run(str(self.root), "--access-log", str(log))[1])

    def test_one_line_that_cannot_be_read_but_names_the_file(self) -> None:
        self.write("자료/회원 백업.sql", ROWS)
        self.write(".git/config", b"x")
        known = NGINX.format(day="05/Dec/2026", method="GET", address="/", status=200, sent=5)
        log = self.tmp / "changed.log"
        for address in ("/backup/shop.sql", "/BACKUP/SHOP.SQL", "\\/backup\\/shop.sql", "/down?file=shop.sql", "/%EC%9E%90%EB%A3%8C/%ED%9A%8C%EC%9B%90%20%EB%B0%B1%EC%97%85.sql",
                        "/%C0%DA%B7%E1/%C8%B8%BF%F8%20%B9%E9%BE%F7.sql", "/.git/HEAD"):
            log.write_text(known * 999 + f'2026-12-06T10:00:00 203.0.113.9 "GET {address} HTTP/1.1" 200\n', encoding="utf-8")
            with self.subTest(address):
                text = run(str(self.root), "--access-log", str(log))[1]
                self.assertIn("changed.log (1,000줄 가운데 1줄을 읽지 못함. 그 줄에 위의 파일 이름이 있음)", text)
                self.assertIn("읽은 줄에는", text)
        log.write_text(known * 999 + '2026-12-06T10:00:00 203.0.113.9 "GET /img/myshop.sql.png HTTP/1.1" 200\n', encoding="utf-8")  # another file
        text = run(str(self.root), "--access-log", str(log))[1]
        self.assertNotIn("확인 못함", text)
        self.assertIn("거기에는 위험한 것을 내려받은 기록이 없습니다", text)

    def test_refused_requests_do_not_hide_that_the_rest_was_not_read(self) -> None:
        line = '203.0.113.20 - - [06/Dec/2026:10:20:00 +0900] "{}" {} 31\n'  # only the address, without GET
        log = self.tmp / "uri.log"
        log.write_text(line.format("/no.php", 404) * 38 + line.format("/index.html", 200) * 2, encoding="utf-8")
        text = run(str(self.root), "--access-log", str(log))[1]
        self.assertIn("uri.log (40줄 가운데 2줄을 읽지 못함)", text)
        self.assertNotIn("거기에는", text)

    def test_quotation_mark_as_apache_writes_it(self) -> None:
        log = self.tmp / "quoted.log"
        log.write_text('203.0.113.9 - - [06/Dec/2026:10:00:00 +0900] "GET /backup/shop.sql?a=\\"1\\" HTTP/1.1" 200 57 "-" "x \\"y\\""\n'
                       '203.0.113.9 - - [06/Dec/2026:10:00:00 +0900] "GET /backup/shop.sql HTTP/1.1 \\\\" 200 57\n', encoding="utf-8")
        self.assertEqual(self.days(str(log)), {"backup/shop.sql": 2})

    def test_log_that_cannot_be_read_does_not_pass(self) -> None:
        (self.root / "backup/shop.sql").unlink()
        good = Path(self.log(*[("06/Dec/2026", "GET", "/", 200, 5)] * 3_000)).read_bytes()
        for name, data in {"wrong.log": b"nothing like a log\n", "missing.log": None, "no.gz": b"x", "broken.gz": gzip.compress(good)[:20],
                           "damaged.gz": gzip.compress(good)[:12] + b"\xff" * 99}.items():
            with self.subTest(name):
                if data is not None:
                    (self.tmp / name).write_bytes(data)
                code, text = run(str(self.root), "--access-log", str(self.tmp / name))
                self.assertEqual(code, 2)
                self.assertIn(name, text)
                self.assertIn("읽을 수 있는 줄이 없습니다", text)
        code, text = run(str(self.root), "--access-log", str(self.tmp / "access.log"), str(self.tmp / "wrong.log"))
        self.assertEqual(code, 2)
        self.assertIn("2026-12-06부터", text)

    def test_what_was_read_of_a_broken_log_still_counts(self) -> None:
        lines = Path(self.log(*[("06/Dec/2026", "GET", "/backup/shop.sql", 200, 5)] * 3_000)).read_bytes()
        cut = self.tmp / "cut.gz"
        cut.write_bytes(gzip.compress(lines, 0)[:200_000])
        text = run(str(self.root), "--access-log", str(cut))[1]
        self.assertIn("내려받은 기록 ", text)
        self.assertIn(f"[확인 못함] {wf.LABELS['records'][1]}: 1개", text)

    def test_hostile_line(self) -> None:
        lines = ['1.2.3.4 - - [06/Dec/2026:10:00:00 +0900] "GET ' + "a" * 200_000, "[" * 200_000, "1.2.3.4 " + "[01/" * 50_000,
                 "1.2.3.4 " + "[01/Jan/2027:" * 60_000]
        start = time.perf_counter()
        self.assertEqual(list(wf.read_log(lines)), lines)
        self.assertLess(time.perf_counter() - start, 2)
        for sent in ("9" * 5_000, "-"):
            line = '1.2.3.4 - - [06/Dec/2026:10:00:00 +0900] "GET /a HTTP/1.1" 200 ' + sent
            self.assertEqual(list(wf.read_log(["\ufeff", line])), ["\ufeff", ("2026-12-06", "1.2.3.4", "/a", 0)])


class ProgramTest(FolderTest):
    def test_what_could_not_be_read_is_no_pass(self) -> None:
        self.write("backup", b"x")
        with mock.patch.object(wf, "_open_file", side_effect=PermissionError):
            code, text = run(str(self.root))
        self.assertEqual(code, 2)
        self.assertIn(f"[확인 못함] {wf.LABELS['unread'][1]}: 3개\n  backup (", text)
        with mock.patch.object(wf, "walk", return_value=[("closed", None)]):
            code, text = run(str(self.root))
        self.assertEqual(code, 2)
        self.assertIn(": 1개\n  closed\n", text)
        self.write("shop.sql.gz", b"x")
        with mock.patch.object(wf, "_open_file", side_effect=FileNotFoundError):  # gone in the meantime
            self.assertEqual(run(str(self.root))[0], 1)

    def test_wrong_or_empty_folder_is_no_pass(self) -> None:
        empty = self.tmp / "empty"
        empty.mkdir()
        code, text = run(str(empty))
        self.assertEqual(code, 2)
        self.assertIn("비어 있습니다", text)
        self.assertNotIn("눈에 띄는 것이 없습니다", text)
        code, text = run(str(self.tmp / "missing"))
        self.assertEqual(code, 2)
        self.assertIn("열 수 없습니다", text)

    def test_help_and_wrong_command_on_a_console_without_korean(self) -> None:
        hint = b"/var/www/html --exclude logs"
        for argv, code in ((["--help"], 0), (["--exclude", "logs", str(self.root)], 2)):
            with self.subTest(argv):
                out, err = (io.TextIOWrapper(io.BytesIO(), encoding="ascii") for _ in range(2))
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                    wf.main(argv)
                out.flush()
                err.flush()
                self.assertEqual(caught.exception.code, code)
                self.assertEqual((b"--url-prefix" in out.buffer.getvalue(), hint in err.buffer.getvalue()), (code == 0, code == 2))

    def test_folder_instead_of_an_address_is_refused(self) -> None:
        self.write("shop.sql", ROWS)
        log = self.log(("01/Jan/2027", "GET", "/shop/shop.sql", 200, 57))
        for prefix in ("C:/Program Files/Git/shop", "C:\\inetpub\\shop"):  # Git Bash makes the first one of /shop
            with self.subTest(prefix):
                code, text = run(str(self.root), "--access-log", log, "--url-prefix", prefix)
                self.assertEqual(code, 2)
                self.assertIn("--url-prefix shop", text)
                self.assertNotIn("내려받은 기록이 없습니다", text)
        for prefix in ("/shop", "shop", "/shop/", "https://app.example.com/shop", "app.example.com/shop"):
            with self.subTest(prefix):
                self.assertIn("내려받은 기록 1번", run(str(self.root), "--access-log", log, "--url-prefix", prefix)[1])
        code, text = run(str(self.root), "--access-log", log, "--url-prefix", "shpo")
        self.assertEqual(code, 1)
        self.assertIn("[확인 못함] 접속기록에 파일이 나간 적이 없는 주소", text)
        self.assertIn("  /shpo/\n", text)
        self.assertNotIn("내려받은 기록이 없습니다", text)

    def test_impossible_day_does_not_stop_the_check(self) -> None:
        path = self.write("shop.sql", ROWS)
        os.utime(path, (1.6e9, 1.6e9))
        self.assertRegex(run(str(self.root))[1], r"shop\.sql \(0\.1KB, 저장한 날 2020-09-1[34]\)")
        for moment in (-1e10, 1e12):
            with self.subTest(moment), contextlib.suppress(OSError, OverflowError):  # not every disk can store it
                os.utime(path, (moment, moment))
                self.assertEqual(run(str(self.root))[0], 1)
        self.assertEqual(wf._day(1e20), "")

    def test_as_a_program(self) -> None:
        self.write("shop.sql", ROWS)
        done = subprocess.run([sys.executable, wf.__file__, str(self.root)], capture_output=True, timeout=60,
                              env={**os.environ, "PYTHONIOENCODING": "ascii"})
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn(b"shop.sql", done.stdout)


if __name__ == "__main__":
    unittest.main()
