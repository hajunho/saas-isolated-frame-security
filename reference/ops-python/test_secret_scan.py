"""Unit tests for secret_scan.py. Every key here is invented and put together at run time, because the CI
refuses files that contain something that looks like a key."""
from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import secret_scan
from secret_scan import added_text, fingerprint, load_allow_list, scan_names, scan_text
from test_file_integrity import make_folder_link


def private_key(letter: str, kind: str = "") -> str:
    edge = f"{kind}PRIVATE " + "KEY-----"
    # The first line of the content is the same in many real keys as well
    return f"-----BEGIN {edge}\nMIIE{'A' * 60}\n" + f"{letter * 64}\n" * 5 + f"-----END {edge}\n"


TAIL = "a1B2c3D4"
KEYS = {
    "개인키": (private_key("A"), private_key("B", "RSA "), private_key("C", "OPENSSH "), private_key("D").replace("\n", "\\n")),
    "AWS 접속키": ("AK" + "IA" + "Q7" * 8, "AS" + "IA" + "Q7" * 8),
    "GitHub 토큰": ("gh" + "p_" + TAIL * 4, "gh" + "s_" + TAIL * 4, "github" + "_pat_" + TAIL * 5),
    "Google API 키": ("AI" + "za" + "SyD-9_x" + TAIL * 3 + "e5F6",),
    "Google OAuth 비밀값": ("GOC" + "SPX-" + TAIL * 3,),
    "Slack 토큰": ("xox" + "b-123456789012-" + TAIL * 2, "xa" + "pp-1-" + TAIL * 3),
    "Anthropic 키": ("sk-" + "ant-api03-" + TAIL * 8,),
    "OpenAI 키": ("sk-" + "proj-" + TAIL * 5, "sk-" + TAIL * 6),
    "결제 비밀키": tuple(start + "_" + TAIL * 3 for start in ("sk_live", "rk_test", "live_sk", "test_sk", "live_gsk", "test_gsk")),
    "Supabase 비밀 키": ("sb" + "_secret_" + TAIL * 3 + "_e5F6",),
    "Hugging Face 토큰": ("hf" + "_" + TAIL * 4,),
    "npm 토큰": ("npm" + "_" + TAIL * 4 + "e5F6",),
    "로그인 토큰(JWT)": ("ey" + "J" + TAIL * 2 + ".ey" + "J" + TAIL * 3 + "." + TAIL * 5,),
    "비밀번호가 든 DB 주소": tuple(start + ":Xk39dkfj@" for start in ("postgresql://shop", "mongodb+srv://shop", "mssql+pyodbc://sa", "redis://")),
}
KEY = KEYS["AWS 접속키"][0]
PASSWORD = "Xk39dkfj" + "12kd9aQz7B"


def token(**claims: object) -> str:
    def part(content: object) -> str:
        return base64.urlsafe_b64encode(json.dumps(content).encode()).decode().rstrip("=")
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.{TAIL * 5}"


def run(*argv: str, stdin: bytes = b"") -> tuple[int, str]:
    out, pipe = io.StringIO(), io.TextIOWrapper(io.BytesIO(stdin), "utf-8")
    with mock.patch("sys.stdin", pipe), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = secret_scan.main(list(argv))
    return code, out.getvalue()


class InFolder(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def write(self, name: str, content: str | bytes) -> str:
        path = pathlib.Path(self.folder, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return str(path)


class TestRules(unittest.TestCase):
    def test_every_kind_of_key_is_found_once_and_in_the_right_line(self) -> None:
        for kind, keys in KEYS.items():
            for key in keys:
                for before, after in (('apiKey = "', '";'), ("x(1);backup_", ";y(2)"), ("", "")):
                    for assignments in (True, False):
                        found = scan_text(f"first line\r\n\n{before}{key}{after}\n", assignments)
                        self.assertEqual([(k, line) for k, line, _ in found], [(kind, 3)], key[:8])
                        self.assertTrue(key.startswith(found[0][2]), kind)

    def test_several_keys_have_their_own_line_numbers(self) -> None:
        self.assertEqual([line for _, line, _ in scan_text(f"{KEY} {KEY}\n\n{KEY}\n\n{KEY}\n")], [1, 1, 3, 5])

    def test_passwords_written_into_code_and_settings_are_found(self) -> None:
        for text in (
            'const dbPassword = "{}";', "password: '{}'", '{{"client_secret": "{}"}}', "config['secret_key'] = '{}'", "'auth_token' => '{}',",
            'const ENCRYPTION_KEY: string = "{}"', 'apiKey := "{}"', 'API_TOKEN=1\nDB_PASS={}\n', "spring.datasource.password={}",
            "  secret_key: {}", 'refreshToken=b"{}"', "export JWT_SECRET={}\r\n", 'command: ["--password={}"]',
            "$db_password2 = '{}';", "dbPassword1: '{}'", "$password_main = '{}';", "DB_PASSWORD_2={}", "define('DB_PASSWORD_MAIN', '{}');",
            "define('DB_PASSWORD', '{}');", 'os.getenv("API_KEY", "{}")', 'ds.setPassword("{}");', "$merchantKey = '{}';",
            '<property name="password" value="{}"/>', "<password>{}</password>", '"Server=db;User Id=sa;Pwd={};Encrypt=true"',
            "DB_PW={}  # production", "PGPASSWORD={} psql -h db", "password: process.env.DB_PASSWORD || '{}',",
            'curl -d "{{\\"password\\": \\"{}\\"}}" https://app.example.com', '"source": ["db_pass = \\"{}\\"\\n"]',
            'Application("db_password") = "{}"', 'Session("DB_PWD") = "{}"',  # classic ASP
        ):
            self.assertEqual([v for _, _, v in scan_text(text.format(PASSWORD))], [PASSWORD], text)
            self.assertEqual(scan_text(text.format(PASSWORD), assignments=False), [], text)

    def test_keys_that_begin_with_a_word_are_not_taken_for_words(self) -> None:
        part = "9f8a7b6c5d4e3f2a"
        for key in ("shop" + "_" + part * 2, "dop_v1" + "_" + part * 4, "key" + "-" + part, "live-0e02b2c3-58cc-4372-a567-9f8a7b6c5d4e"):
            self.assertEqual([v for _, _, v in scan_text(f"ACCESS_TOKEN={key}")], [key])

    def test_harmless_texts_stay_silent(self) -> None:
        start = "-----BEGIN " + "PRIVATE KEY-----"
        for text in (
            "", "AKIA", "the helpdesk-admin-settings-for-all-departments page", "sk-learn",
            f'if (pem.startsWith("{start}")) pem = pem.replace("{start}", "");',
            "postgres" + "://shop:${DB_PASSWORD}@db.example.com/shop", "mysql" + "://user:password@localhost/shop",
            "postgres" + "://db.example.com:5432/shop", "redis" + "://user:<password>@cache",
            'password = os.environ["DB_PASSWORD_PRODUCTION"]', "API_SECRET=your-secret-goes-here-123", "DB_PASSWORD=$DB_PASSWORD_2",
            'passwordRegex = "^(?=.*[0-9])(?=.*[a-z]).{8,20}$"', 'passwordRules = "min=8&max=20&digits=1"',
            'passwordField = "input#password-confirmation-2"', "secretKeyRef: my-app.secret-name-2", 'password = "' + "*" * 20 + '"',
            'access_token: "/oauth/v2/access-token"', "password=short1", "secret_key = 1234567890123456789",
            "existingSecret: shop-k8s-secret-v2", "if api_key==Another_Key_2024 {", '("/static/%2e%2e/secret", "/static/.%2E/secret")',
            # Code and addresses
            "val accessToken = oauth2Response.accessToken", "resetPassword: '/api/v1/members/resetPassword'", "changePw: '/member/v2/changePw.do'",
            "password: 'ENC(G6N718UuyPE5bHyWKyuLQSm02auQPUtm)'",  # encrypted
            # What manuals and .env.example files show in place of a key
            "OPENAI_API_KEY=sk-" + "x" * 40, "GITHUB_TOKEN=gh" + "p_" + "X" * 36, "SLACK_BOT_TOKEN=xoxb-your-bot-token",
            "AWS_ACCESS_KEY_ID=AK" + "IA" + "IOSFODNN7EXAMPLE", "postgres" + "://아이디:비밀번호@localhost/shop",
            "src: url(data:font/woff2;base64,AK" + "IA" + "A" * 40,
        ):
            self.assertEqual(scan_text(text), [], text)

    def test_the_old_supabase_keys_are_told_apart(self) -> None:
        def kinds(text: str) -> list[str]:
            return [kind for kind, _, _ in scan_text(text)]
        secret, public = (token(iss="supabase", ref="abcdefghijkl", role=role, iat=1700000000) for role in ("service_role", "anon"))
        self.assertEqual(kinds(f'const a = "{secret}";'), ["Supabase 비밀 키(service_role)"])
        self.assertEqual(kinds(f'createClient(url, "{public}"); const config = {{ apiKey: "{public}" }};'), [])
        self.assertEqual(kinds(f'apiKey: "{public}", serviceKey: "{secret}"'), ["Supabase 비밀 키(service_role)"])
        # A token of somebody else is not excused by its role, and neither is one that cannot be read
        for other in (token(iss="shop", role="anon"), token(role="anon"), token(iss="supabase"), public.replace(".ey", ".eyJ", 1),
                      "ey" + "J" + TAIL * 2 + "." + base64.urlsafe_b64encode(b'{"a":' + b"[" * 1400).decode().rstrip("=") + "." + TAIL * 2):
            self.assertEqual(kinds(other), ["로그인 토큰(JWT)"], other[:60])

    def test_keys_that_are_made_for_the_browser_stay_silent(self) -> None:
        for start in ("sb_publish" + "able_", "pk_" + "live_", "live_" + "ck_", "test_" + "gck_"):
            self.assertEqual(scan_text(f'const config = {{ apiKey: "{start}{TAIL * 3}" }}; API_KEY={start}{TAIL * 3}\n'), [], start)
        self.assertNotEqual(scan_text(f'const config = {{ apiKey: "ck_{TAIL * 3}" }};'), [])

    def test_hostile_files_do_not_stop_the_check(self) -> None:
        start = time.monotonic()
        first = "-----BEGIN " + "PRIVATE KEY-----"
        for piece in ("a", "password", "password=", "ey" + "J" + "a" * 20 + ".", first, "postgres://a:b", "sk-", "a-"):
            scan_text(piece * (200_000 // len(piece)) + ",")
        scan_text('password = "' + "a1/" * 70_000 + '+"')
        scan_text('password = "' + "-" * 200_000 + 'Ab1"')
        scan_text("GET /login.php?pwd=" + "../" * 1_000 + "etc/passwd%00")  # such a line in a log stopped the check once
        scan_text(("SECRET_2=./_" * 415 + "\n") * 40)  # every name here used to read 5,000 signs again
        self.assertLess(time.monotonic() - start, 30)  # normally two seconds; minutes or hours if a rule is quadratic
        start = time.monotonic()
        scan_text("pw=" * 400_000)
        self.assertLess(time.monotonic() - start, 6)


class TestFiles(InFolder):
    def test_findings_are_shown_without_the_value(self) -> None:
        text = "\n".join(key for keys in KEYS.values() for key in keys) + f'\npassword = "{PASSWORD}"\n'
        code, output = run("files", self.write("app.js", text))
        self.assertEqual(code, 1)
        for kind, _, value in scan_text(text):
            self.assertIn(f"[발견] {kind}: ", output)
            self.assertIn(f"{value[:4]}… ({len(value)}자), SHA-256 {fingerprint(value)}", output)
            self.assertNotIn(value[:12], output)
        self.assertIn("app.js:", output)
        self.assertIn("코드에서 지우는 것만으로는 부족합니다", output)

    def test_a_long_list_is_shortened_and_says_so(self) -> None:
        code, output = run("files", self.write("a.js", f"{KEY}\n" * 7))
        self.assertIn("a.js:5 외 2곳", output)
        self.assertIn("모두 1건입니다.\n", output)
        code, output = run("files", self.write("b.js", "\n".join("AK" + "IA" + "Q7" * 7 + str(n) for n in range(10, 70))))
        self.assertEqual((code, output.count("[발견]")), (1, 50))
        self.assertIn("모두 60건입니다. 앞의 50건만 보여 줍니다.", output)

    def test_folders_are_walked_without_dependencies_links_and_binary_files(self) -> None:
        outside = self.write("outside/other.js", KEY)
        source = self.write("app/src/deep/a.js", f"first line\n{KEY}")
        from_powershell = self.write("app/windows.txt", KEY.encode("utf-16"))
        self.write("app/src/fine.js", "const a = 1;")
        self.write("app/node_modules/x/index.js", KEY)
        self.write("app/src/.git/config", KEY)
        self.write("app/logo.png", b"\x89PNG\0" + KEY.encode())
        link = os.path.join(self.folder, "app", "link")
        make_folder_link(os.path.dirname(outside), link)
        if os.name != "nt":
            os.symlink(outside, f"{link}.js")
            os.mkfifo(f"{link}.pipe")  # reading it would wait forever
        result = secret_scan.scan_files([os.path.join(self.folder, "app")])
        self.assertEqual({place for _, place, _ in result.found}, {f"{source}:2", f"{from_powershell}:1"})
        self.assertEqual((result.checked, result.binary, result.unreadable), (3, 1, []))

    def test_finished_front_end_files_are_checked_with_their_source_maps(self) -> None:
        self.write("dist/main.js", f'a.password="{PASSWORD}";')  # shortened code: no name = "value" rule
        dist = os.path.join(self.folder, "dist")
        self.assertEqual(run("build", dist)[0], 0)
        self.write("dist/static/main.js.map", '{"sourcesContent": ["' + KEY + '"]}')
        self.write("dist/node_modules/x.js", KEYS["GitHub 토큰"][0])  # can be downloaded like everything else
        code, output = run("build", dist)
        self.assertEqual(code, 1)
        self.assertIn("main.js.map:1", output)
        self.assertIn("x.js:1", output)

    def test_links_in_finished_front_end_files_are_named(self) -> None:
        self.write("dist/index.html", "<p>shop</p>")
        self.write("shared/app.js", KEY)
        dist = os.path.join(self.folder, "dist")
        make_folder_link(os.path.join(self.folder, "shared"), os.path.join(dist, "static"))
        if os.name != "nt":
            os.symlink(os.path.join(self.folder, "shared", "app.js"), os.path.join(dist, "app.js"))
        code, output = run("build", dist)
        self.assertEqual(code, 2)
        self.assertIn(f"[확인 못함] 읽지 못했습니다: {os.path.join(dist, 'static')}", output)
        self.assertEqual(output.count("[확인 못함] 읽지 못했습니다"), 1 if os.name == "nt" else 2)

    def test_links_inside_of_finished_front_end_files_are_no_gap(self) -> None:
        self.write("dist/v2/app.js", "const a = 1;")
        dist = os.path.join(self.folder, "dist")
        make_folder_link(os.path.join(dist, "v2"), os.path.join(dist, "current"))
        if os.name != "nt":
            os.symlink("v2/app.js", os.path.join(dist, "app.js"))
            os.symlink("../../dist2/app.js", os.path.join(dist, "v2", "other.js"))  # not below dist, though the name begins like it
        code, output = run("build", dist)
        self.assertEqual((code, output.count("읽지 못했습니다")), (0, 0) if os.name == "nt" else (2, 1))
        self.write("dist/v2/key.js", KEY)
        code, output = run("build", dist)
        self.assertEqual((code, output.count("key.js:1")), (1, 1))  # found where it is, and once

    def test_a_clean_folder_passes(self) -> None:
        self.write("a.py", "print('안녕하세요')\n")
        self.write("empty.txt", "")
        self.write("logo.png", b"\0")
        code, output = run("files", self.folder)
        self.assertEqual(code, 0)
        self.assertIn("통과: 글자 파일 2개", output)
        self.assertIn("이진 파일 1개", output)

    def test_what_was_not_checked_is_no_pass(self) -> None:
        missing = os.path.join(self.folder, "missing")
        self.assertEqual(run("files", self.folder)[0], 2)  # an empty folder
        self.assertEqual(run("build", self.folder)[0], 2)
        self.write("logo.png", b"\0")
        source = self.write("app/a.js", "const a = 1;")
        for argv in (("files", os.path.join(self.folder, "logo.png")), ("files", source, missing), ("build", missing)):
            code, output = run(*argv)
            self.assertEqual(code, 2, argv)
            self.assertNotIn("통과:", output)
        for argv in ((), ("files",), ("everything", self.folder)):
            with self.assertRaises(SystemExit) as stopped:
                run(*argv)
            self.assertEqual(stopped.exception.code, 2)

    def test_an_unreadable_or_very_big_file_is_reported(self) -> None:
        path, readable = self.write("a.js", "const a = 1;"), self.write("b.js", "const b = 1;")
        with open(readable, "rb") as file:
            with mock.patch.object(secret_scan, "open", side_effect=[PermissionError, file], create=True):
                code, output = run("files", path, readable)
        self.assertEqual(code, 2)
        self.assertIn(f"[확인 못함] 읽지 못했습니다: {path}", output)
        with mock.patch.object(secret_scan, "MAX_BYTES", 5):
            code, output = run("files", path)
            self.assertEqual(code, 1)
            self.assertIn("검사하지 못함(50MB 넘음)", output)
            # There is no value, so nothing on the allow list can excuse it
            self.assertEqual(run("files", path, "--allow", self.write("allow.txt", fingerprint("")))[0], 1)

    def test_korean_output_survives_an_old_windows_console(self) -> None:
        self.write("caf\u00e9 \u2713.js", KEY)
        for folder, expected in ((self.folder, 1), ("missing \u2713", 2)):
            result = subprocess.run(
                [sys.executable, "-S", "-W", "error", secret_scan.__file__, "files", folder],  # -S: starts faster
                capture_output=True, env={**os.environ, "PYTHONIOENCODING": "cp949", "PYTHONUTF8": "0"}, timeout=60,
            )
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)


class TestAllowList(InFolder):
    def test_a_known_harmless_value_is_allowed_and_nothing_else(self) -> None:
        harmless, real = KEYS["개인키"][0], private_key("Z")
        value = scan_text(harmless)[0][2]
        allow = self.write("allow.txt", f"\ufeff# checked by the team lead\n\n{fingerprint(value).upper()}  # test server\n")
        self.assertEqual(run("files", self.write("a.pem", harmless), "--allow", allow)[0], 0)
        from_powershell = self.write("allow16.txt", f"{fingerprint(value)}\r\n".encode("utf-16"))
        self.assertEqual(run("files", self.write("a.pem", harmless), "--allow", from_powershell)[0], 0)
        # Two private keys start with the same lines and are still different values
        code, output = run("files", self.write("b.pem", harmless + real), "--allow", allow)
        self.assertEqual(code, 1)
        self.assertIn("모두 1건입니다", output)

    def test_a_broken_list_is_an_error_and_is_not_repeated(self) -> None:
        source = self.write("a.js", "const a = 1;")
        for line in (PASSWORD, fingerprint(PASSWORD)[:-1], f"{fingerprint(PASSWORD)} {PASSWORD}"):
            code, output = run("files", source, "--allow", self.write("allow.txt", f"{line}\n"))
            self.assertEqual(code, 2)
            self.assertNotIn(line[:8], output)
        self.assertEqual(run("files", source, "--allow", "missing.txt")[0], 2)
        self.assertEqual(load_allow_list(self.write("allow.txt", "")), set())


class TestNames(unittest.TestCase):
    BAD = (".env", "config/.env", ".env.production", "prod.env", "server.pem", "certs/Server.KEY", "id_ed25519", ".ssh/id_rsa", "sign.p12",
           "app.jks", "credentials.json", "credentials-prod.json", "service-account.json", "service-account-1.json", ".npmrc", ".netrc",
           "data.sqlite", "members.dump", "backup.sql", "backup.sql.gz", "web\\.npmrc", "id_ed25519_server", "google-credentials.json",
           "shop-firebase-adminsdk-a1b2c.json", "secrets.json")
    GOOD = (".env.example", "web/.env.example", "environment.ts", "id_ed25519.pub", "src/monkey.js", "keys.md", "package.json", "my.envoy")

    def test_names_are_refused_or_allowed(self) -> None:
        self.assertEqual([value for _, _, value in scan_names(self.BAD + self.GOOD).found], list(self.BAD))

    def test_the_list_may_be_separated_by_nul_or_by_lines(self) -> None:
        for stdin in (
            b"sub dir/.env\0src/a.js\0", b"sub dir/.env\nsrc/a.js\n", b"sub dir/.env\r\nsrc/a.js\r\n",
            b'"\\355\\225\\234/.env"\nsrc/a.js\n',  # git without -z
            b"\xef\xbb\xbf.npmrc\r\n", b"\xff/.env\0",  # a byte order mark from Windows, a name that is no UTF-8
            ".env\r\nsrc/a.js\r\n".encode("utf-16"),  # a list saved by Windows PowerShell
        ):
            code, output = run("names", stdin=stdin)
            self.assertEqual(code, 1, stdin)
            self.assertIn("모두 1건입니다", output)
        self.assertEqual(run("names", stdin=".env.example\0한글 이름.js\0".encode())[0], 0)

    def test_an_empty_list_is_no_pass(self) -> None:
        for stdin in (b"", b"\n", b"\0"):
            self.assertEqual(run("names", stdin=stdin)[0], 2)


class TestPatch(unittest.TestCase):
    def added(self, patch: str) -> list[tuple[str, str, str | None]]:
        return list(added_text(line.encode() for line in patch.splitlines(keepends=True)))

    def test_only_added_lines_are_read(self) -> None:
        self.assertEqual(self.added(
            "commit c1\n\ndiff --git a.txt a.txt\nindex 1..2 100644\n--- a.txt\n+++ a.txt\n@@ -1,3 +1,4 @@ def old():\n same\n-gone\n+new\n"
            # A line of the file that looks like the header of the next one
            "+++ b.txt\n--- c.txt\n\\ No newline at end of file\n@@ -9 +10 @@\n-x\n+y\n"
            "commit c2\n\ndiff --git 한글 이름.txt 한글 이름.txt\n--- /dev/null\n+++ 한글 이름.txt\n@@ -0,0 +1 @@\n+z\n"
        ), [("c1", "a.txt", "new\n++ b.txt\n"), ("c1", "a.txt", "y\n"), ("c2", "한글 이름.txt", "z\n")])

    def test_merges_have_one_column_for_each_parent(self) -> None:
        self.assertEqual(self.added(
            "commit m1\n\ndiff --cc a.txt\nindex 1,2..3\n--- a.txt\n+++ a.txt\n@@@ -1,2 -1,2 +1,4 @@@\n  same\n++both\n +first\n+ second\n- gone\n"
            "commit m2\n\ndiff --cc b.txt\nindex 1,2,3..4\n--- b.txt\n+++ b.txt\n@@@@ -1 -1 -1 +1,2 @@@@\n   same\n+++three\n"
        ), [("m1", "a.txt", "both\nfirst\nsecond\n"), ("m2", "b.txt", "three\n")])

    def test_the_unchanged_first_line_of_a_replaced_private_key_is_kept(self) -> None:
        first = "-----BEGIN " + "PRIVATE KEY-----\n"
        header = "commit c1\n\ndiff --git a a\n--- a\n+++ a\n"
        self.assertEqual(self.added(f"{header}@@ -1,3 +1,3 @@\n {first}-old\n+new\n last\n"), [("c1", "a", f"{first}new\n")])
        self.assertEqual(self.added(f"{header}@@ -1,2 +1 @@\n-{first}-old\n+new\n"), [("c1", "a", "new\n")])

    def test_binary_files_are_named_and_not_read(self) -> None:
        self.assertEqual(self.added(
            f"commit c1\n\ndiff --git a.png a.png\n--- /dev/null\n+++ a.png\n@@ -0,0 +1,3 @@\n+PNG{'x' * 7000}\n+\0\n+more\n"
            "commit m1\n\ndiff --cc b.png\nindex 1,2..3\nBinary files differ\n"
        ), [("c1", "a.png", None), ("m1", "--cc b.png", None)])
        # As in git, only the beginning decides
        text = "x" * 8000 + "stray\0\nmore\0\n"
        patch = "commit c1\n\ndiff --git a a\n--- /dev/null\n+++ a\n@@ -0,0 +1,3 @@\n" + "".join(f"+{line}\n" for line in text.splitlines())
        self.assertEqual(self.added(patch), [("c1", "a", text)])


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class TestHistory(InFolder):
    def setUp(self) -> None:
        super().setUp()
        # Neither the settings of this computer nor a surrounding git command may change the result
        environ = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
        environ |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        environ |= {f"GIT_{who}_{what}": "test@example.com" for who in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")}
        patch = mock.patch.dict(os.environ, environ, clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        self.repo = os.path.join(self.folder, "저장소")
        os.mkdir(self.repo)
        self.git("init", "-q")

    def git(self, *args: str) -> str:
        return subprocess.run(["git", "-C", self.repo, *args], check=True, capture_output=True).stdout.decode()

    def commit(self, name: str, content: str | bytes) -> None:
        self.write(f"저장소/{name}", content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")

    def kinds(self, folder: str = "") -> list[str]:
        return sorted(kind for kind, _, _ in secret_scan.scan_history(os.path.join(self.repo, folder)).found)

    def test_a_key_removed_in_a_later_commit_is_still_found_and_never_printed(self) -> None:
        self.commit("src/설정.js", f'k = "{KEY}"\n')
        self.commit("src/설정.js", "k = askTheServer()\n")
        self.assertEqual(run("files", self.repo)[0], 0)
        code, output = run("history", self.repo)
        self.assertEqual(code, 1)
        self.assertRegex(output, r"\[발견\] AWS 접속키: 커밋 [0-9a-f]{12} src/설정\.js")
        self.assertIn("코드에서 지우는 것만으로는 부족합니다", output)
        self.assertNotIn(KEY, output)
        self.assertNotIn(KEY[:6], output)

    def test_keys_on_other_branches_and_in_merges_are_found(self) -> None:
        self.commit("a.txt", "1\n2\n3\n")
        self.git("checkout", "-q", "-b", "side")
        self.commit("a.txt", "1\n2\nside\n")
        self.git("checkout", "-q", "-")
        self.commit("b.txt", "main\n")
        self.git("merge", "--no-ff", "--no-commit", "side")
        self.assertEqual(self.kinds(), [])
        self.commit("a.txt", f"1\n2\nside\n{KEY}\n")  # added while merging: it is in none of the two branches
        self.assertEqual(self.kinds(), ["AWS 접속키"])
        self.git("checkout", "-q", "side")
        self.commit("c.txt", KEYS["npm 토큰"][0])
        self.git("checkout", "-q", "-")
        self.assertEqual(self.kinds(), ["AWS 접속키", "npm 토큰"])

    def test_undone_and_replaced_commits_are_read(self) -> None:
        self.commit("a.txt", "one\n")
        self.commit("b.txt", KEY)
        self.write("저장소/b.txt", "noticed too late\n")
        self.git("commit", "-q", "-a", "--amend", "-m", "x")  # it may have been pushed before
        self.assertEqual(self.kinds(), ["AWS 접속키"])
        self.commit("c.txt", KEYS["npm 토큰"][0])
        self.git("replace", "HEAD", "HEAD~1")  # hides the commit in this copy only
        self.assertEqual(self.kinds(), ["AWS 접속키", "npm 토큰"])

    def test_text_from_windows_powershell_is_read(self) -> None:
        self.commit("settings.txt", f"first line\r\nkey={KEY}\r\n".encode("utf-16"))
        self.assertEqual(self.kinds(), ["AWS 접속키"])

    def test_settings_cannot_hide_a_key(self) -> None:
        self.commit("first.txt", KEY)
        self.commit(".gitattributes", "*.min.js binary\n")
        self.commit("app.min.js", KEYS["npm 토큰"][0])
        self.commit("sub/server.txt", private_key("A"))
        self.commit("sub/server.txt", private_key("B"))  # its first line is the same, so git shows it as unchanged
        self.commit("logo.png", b"\x89PNG\0" + KEY.encode())
        with open(os.path.join(self.repo, ".git", "config"), "a", encoding="utf-8") as f:
            f.write("[color]\nui = always\n[core]\nquotePath = true\nbigFileThreshold = 1\n[format]\npretty = oneline\n"
                    "[log]\nshowRoot = false\nshowSignature = true\ndiffMerges = first-parent\n"
                    "[diff]\nnoprefix = true\nexternal = echo\nrelative = true\ncontext = 0\nsuppressBlankEmpty = true\n")
        self.assertEqual(self.kinds("sub"), ["AWS 접속키", "npm 토큰", "개인키", "개인키"])
        result = secret_scan.scan_history(self.repo)
        self.assertEqual((result.checked, result.binary, result.unreadable), (5, 1, []))
        self.assertEqual(len({value for _, _, value in result.found}), 4)

    def test_a_history_that_cannot_be_read_is_no_pass(self) -> None:
        code, output = run("history", self.folder)
        self.assertEqual(code, 2)
        self.assertIn("git 저장소로 읽을 수 없습니다", output)
        self.assertEqual(run("history", self.repo)[0], 2)  # no commits
        self.commit("a.txt", "one\n")
        self.commit("a.txt", "two\n")
        self.assertEqual(run("history", self.repo)[0], 0)
        shallow = os.path.join(self.folder, "shallow")
        self.git("clone", "-q", "--depth", "1", pathlib.Path(self.repo).as_uri(), shallow)
        code, output = run("history", shallow)
        self.assertEqual(code, 2)
        self.assertIn("fetch-depth: 0", output)
        with mock.patch.dict(os.environ, {"PATH": self.folder}):
            code, output = run("history", self.repo)
        self.assertEqual(code, 2)
        self.assertIn("git 프로그램을 찾을 수 없습니다", output)

    def test_a_damaged_history_is_no_pass(self) -> None:
        self.commit("a.txt", "one\n")
        self.commit("b.txt", "two\n")  # git still shows this one
        blob = self.git("rev-parse", "HEAD~1:a.txt").strip()
        path = os.path.join(self.repo, ".git", "objects", blob[:2], blob[2:])
        os.chmod(path, 0o600)  # git writes them read-only, and Windows does not delete such files
        os.remove(path)
        code, output = run("history", self.repo)
        self.assertEqual(code, 2)
        self.assertIn("[확인 못함]", output)

    @unittest.skipUnless(os.name == "nt", "only Windows looks for programs in the current folder")
    def test_a_program_named_git_in_the_checked_folder_is_not_started(self) -> None:
        self.commit("a.txt", "one\n")
        os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
        self.write("저장소/git.exe", b"not a program")
        with contextlib.chdir(self.repo):
            self.assertEqual(run("history")[0], 0)


if __name__ == "__main__":
    unittest.main()
