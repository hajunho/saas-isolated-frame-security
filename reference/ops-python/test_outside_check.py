"""Unit tests for outside_check.py. They only talk to a web server on 127.0.0.1."""
from __future__ import annotations

import contextlib
import errno
import gzip
import http.server
import io
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import outside_check
from outside_check import OK, OPEN, UNKNOWN, check_page, check_port, read_config

HERE = pathlib.Path(__file__).resolve().parent
EXAMPLE = HERE.parents[1] / "templates" / "sme-ops" / "outside-check.example.json"
LOCAL = {"127.0.0.1"}
# Invented numbers and keys, put together here so that no scanner takes this file for a leak
PERSON, AWS_KEY = "900101" + "-" + "1234567", "AK" + "IA" + "Q7" * 8
Answer = tuple[int, dict[str, str | None], bytes]  # status, headers, body


class Site(http.server.BaseHTTPRequestHandler):
    answers: dict[str, Answer] = {}
    seen: list[tuple[str, str, set[str]]] = []
    done = threading.Event()

    def do_GET(self) -> None:
        self.seen.append((self.command, self.path, {name.lower() for name in self.headers}))
        self.close_connection = True
        if self.path == "/hangs-up":
            return
        if self.path == "/is-not-http":
            self.wfile.write(b"SSH-2.0-server\r\n")
            return
        status, headers, body = self.answers.get(self.path, (404, {}, b"not found"))
        self.send_response(status)
        for name, value in ({"Content-Length": str(len(body))} | headers).items():
            if value is not None:
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)
        if self.path == "/stops":
            self.done.wait(5)
        if self.path == "/never-ends":
            with contextlib.suppress(OSError):  # the visitor leaves
                for _ in range(100):
                    self.done.wait(0.05)
                    self.wfile.write(b".")

    do_POST = do_HEAD = do_PUT = do_OPTIONS = do_GET

    def log_message(self, *_args: object) -> None:
        pass


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = outside_check.main(list(argv))
    return code, out.getvalue()


class WithSite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        cls.thread = threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.05})
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        Site.done.set()
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def setUp(self) -> None:
        Site.done.clear()
        Site.seen.clear()
        Site.answers = {}

    def check(self, answer: Answer, path: str = "/page", **settings: object) -> tuple[str, str]:
        Site.answers[path] = answer
        page = {"name": "x", "url": self.base + path, "expect_status": [401, 403, 404], **settings}
        return check_page(page, LOCAL, timeout=2.0)


class TestPages(WithSite):
    def test_a_closed_page_passes_and_an_open_one_is_the_finding(self) -> None:
        for status in (401, 403, 404):
            self.assertEqual(self.check((status, {}, b"no"))[0], OK, status)
        for status in (200, 204, 206):
            level, text = self.check((status, {}, b"" if status == 204 else "관리자 메뉴".encode()))
            self.assertEqual(level, OPEN, status)
            self.assertIn(f"로그인 없이 열립니다({status})", text)

    def test_an_unexpected_answer_is_never_a_pass(self) -> None:
        for status in (400, 429, 500, 503):
            self.assertEqual(self.check((status, {}, b"?"))[0], UNKNOWN, status)
        level, text = self.check((403, {}, b"blocked"), expect_status=[200])
        self.assertEqual(level, UNKNOWN)
        self.assertIn("방화벽", text)  # the other results may be wrong as well

    def test_redirects_are_compared_but_not_followed(self) -> None:
        port = self.base.rpartition(":")[2]
        for location, login, expected in (
            ("/login?next=/admin", "/login", OK),
            (f"{self.base}/login", f"{self.base}/login", OK),
            ("/login", None, UNKNOWN),
            ("/dashboard?token=abc123", "/login", UNKNOWN),
            # The name of the host has to be the same, not only its beginning
            (f"http://127.0.0.1:{port}.evil.example/", self.base, UNKNOWN),
            ("//evil.example/login", "/login", UNKNOWN),
            ("https://shop:abc123@app.example.com/login", "/login", UNKNOWN),
            ("http://[broken/login", "/login", UNKNOWN),
            ("", "/login", UNKNOWN),
            # The first page is no prefix of the whole site
            ("/?next=/admin", "/", OK),
            ("/admin/dashboard", "/", UNKNOWN),
            ("/admin/dashboard", self.base, UNKNOWN),
        ):
            settings = {"expect_redirect_to": login} if login else {}
            level, text = self.check((302, {"Location": location}, b""), **settings)
            self.assertEqual(level, expected, location)
            self.assertNotIn("abc123", text)
        # Nobody has said where it should lead, and it may be the open page
        self.assertEqual(self.check((302, {"Location": "/any"}, b""), expect_status=[302])[0], UNKNOWN)
        self.assertEqual(self.check((302, {"Location": "/any"}, b""), expect_status=[302], expect_redirect_to="/login")[0], UNKNOWN)
        self.assertEqual(self.check((200, {}, b"menu"), expect_redirect_to="/login")[0], OPEN)
        self.assertEqual({path for _, path, _ in Site.seen}, {"/page"})

    def test_it_only_sends_plain_get_requests(self) -> None:
        self.check((200, {"Set-Cookie": "session=1"}, b"hello"), expect_status=[200])
        self.check((200, {}, b"hello"), expect_status=[200])
        for method, _, headers in Site.seen:
            self.assertEqual(method, "GET")
            self.assertTrue(headers.isdisjoint({"cookie", "authorization"}), headers)

    def test_addresses_with_korean_letters_and_spaces_are_encoded(self) -> None:
        encoded = "/%EA%B4%80%EB%A6%AC?q=%EA%B0%80%20b%2F"
        Site.answers[encoded] = (403, {}, b"")
        self.assertEqual(self.check((200, {}, b""), path="/관리?q=가 b%2F")[0], OK)
        self.assertEqual(Site.seen[0][1], encoded)

    def test_forbidden_texts_are_found_in_every_korean_encoding(self) -> None:
        menu = "관리자 메뉴"
        written = [  # with a code for every letter: in lower and in capital letters, and in HTML
            "".join(c if c == " " else form.format(ord(c)) for c in menu).encode()
            for form in ("\\u{:04x}", "\\u{:04X}", "&#{};", "&#x{:X};")]
        for body in (menu.encode(), menu.encode("cp949"), *written):
            level, text = self.check((200, {}, body), expect_status=[200], must_not_contain=["없는 글자", "관리자 메뉴"])
            self.assertEqual(level, OPEN, body)
            self.assertIn("2번째", text)
            self.assertNotIn("메뉴", text)
        endless = b"&#" + b"9" * 5000 + b"; " + written[2]  # a number that html.unescape() refuses must not end the check
        self.assertEqual(self.check((200, {}, endless), expect_status=[200], must_not_contain=[menu])[0], OPEN)
        nested = json.dumps({"state": json.dumps({"phone": "010"})}).encode()  # JSON inside JSON: every quote gets a backslash
        self.assertEqual(self.check((200, {}, nested), expect_status=[200], must_not_contain=['"phone": "010"'])[0], OPEN)
        # Also on a page that is closed: error pages talk too much as well
        self.assertEqual(self.check((404, {}, b"Traceback (most"), must_not_contain=["Traceback"])[0], OPEN)
        self.assertEqual(self.check((200, {}, "안녕하세요".encode()), expect_status=[200], must_not_contain=["관리자"])[0], OK)

    def test_personal_data_and_keys_are_counted_and_never_shown(self) -> None:
        # The Korean letters right beside the numbers hide them from \b in a decoded page
        body = f"주민번호{PERSON}입니다, {PERSON} key={AWS_KEY} 전화 010-1234-5678"
        for encoding in ("utf-8", "cp949"):
            level, text = self.check((200, {}, body.encode(encoding)), expect_status=[200])
            self.assertEqual(level, OPEN)
            self.assertIn("주민등록번호로 보이는 숫자 2개", text)
            self.assertIn("접속키로 보이는 글자 1개", text)
            for value in (PERSON, AWS_KEY, AWS_KEY[:4], "010"):
                self.assertNotIn(value, text)
        # The page sends the visitor to the login, but does not stop there
        answer = (302, {"Location": "/login"}, PERSON.encode())
        self.assertEqual(self.check(answer, expect_redirect_to="/login")[0], OPEN)

    def test_a_page_that_was_not_read_completely_is_no_pass(self) -> None:
        with mock.patch.object(outside_check, "MAX_BODY", 100_000):
            self.assertEqual(self.check((200, {}, b"a" * 200_000), expect_status=[200])[0], UNKNOWN)
            self.assertEqual(self.check((200, {}, PERSON.encode() + b" " * 200_000), expect_status=[200])[0], OPEN)
            self.assertEqual(self.check((403, {}, b"a" * 200_000))[0], OK)
        packed = {"Content-Encoding": "gzip"}
        self.assertEqual(self.check((200, packed, gzip.compress(b"secret menu")), expect_status=[200])[0], UNKNOWN)
        self.assertEqual(self.check((200, {"Content-Length": "500"}, b"cut off"), expect_status=[200])[0], UNKNOWN)
        self.assertEqual(self.check((404, {"Content-Length": "500"}, b"cut off"), must_not_contain=["Traceback"])[0], UNKNOWN)
        # Most servers do not say how long the answer is: it comes in chunks, or ends with the connection
        chunks: dict[str, str | None] = {"Content-Length": None, "Transfer-Encoding": "chunked"}
        self.assertEqual(self.check((200, chunks, b"5\r\nhello\r\n0\r\n\r\n"), expect_status=[200])[0], OK)
        self.assertEqual(self.check((200, chunks, b"5\r\nhello\r\n"), expect_status=[200])[0], UNKNOWN)
        self.assertEqual(self.check((200, {"Content-Length": None}, b"hello"), expect_status=[200])[0], OK)

    def test_a_server_that_does_not_come_to_an_end_cannot_stop_the_check(self) -> None:
        for path, status, expected in (("/stops", 403, OPEN), ("/never-ends", 200, UNKNOWN)):
            Site.answers[path] = (200, {"Content-Length": None}, b"cpu=1\n")
            start = time.monotonic()
            page = {"name": "x", "url": self.base + path, "expect_status": [status]}
            self.assertEqual(check_page(page, LOCAL, timeout=1.0)[0], expected)
            self.assertLess(time.monotonic() - start, 4)

    def test_no_answer_is_unknown(self) -> None:
        self.assertEqual(self.check((200, {}, b""), path="/hangs-up")[0], UNKNOWN)
        self.assertEqual(self.check((200, {}, b""), path="/is-not-http")[0], UNKNOWN)
        page = {"name": "x", "url": self.base.replace("http:", "https:"), "expect_status": [403]}
        self.assertEqual(check_page(page, LOCAL, timeout=2.0)[0], UNKNOWN)  # not a TLS server
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror):
            self.assertEqual(self.check((403, {}, b""))[0], UNKNOWN)

    def test_certificates_are_checked(self) -> None:
        page = {"name": "x", "url": "https://app.example.com/", "expect_status": [200]}
        with mock.patch("http.client.HTTPSConnection") as connection:
            connection.return_value.request.side_effect = ssl.SSLCertVerificationError("certificate has expired")
            level, text = check_page(page, {"app.example.com"})
        context = connection.call_args.kwargs["context"]
        self.assertEqual((context.verify_mode, context.check_hostname), (ssl.CERT_REQUIRED, True))
        self.assertEqual((connection.call_args.args, connection.call_args.kwargs["timeout"]), (("app.example.com", 443), 10.0))
        self.assertEqual(level, UNKNOWN)
        self.assertIn("certificate has expired", text)

    def main(self, *pages: tuple[str, str, int], ports: tuple[dict, ...] = ()) -> tuple[int, str]:
        config = {
            "allowed_hosts": ["127.0.0.1"], "closed_ports": ports,
            "pages": [{"name": name, "url": self.base + path, "expect_status": [status]} for name, path, status in pages],
        }
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "c.json")
            with open(path, "w", encoding="utf-8-sig") as f:  # with a byte order mark, as Windows Notepad may write it
                json.dump(config, f)
            return run(path)

    def test_an_exposed_configuration_file_and_an_unprotected_admin_page_are_reported(self) -> None:
        Site.answers = {"/": (200, {}, b"welcome"), "/admin": (200, {}, b"menu"), "/.env": (200, {}, b"DB_HOST=db.example.com")}
        port = self.server.server_address[1]
        code, output = self.main(("관리자 화면", "/admin", 403), ("설정 파일", "/.env", 404), ("첫 화면", "/", 200),
                                 ports=({"name": "고객 DB", "host": "127.0.0.1", "port": port},))
        self.assertEqual(code, 1)
        self.assertIn("[위험] 관리자 화면: 로그인 없이 열립니다(200)", output)
        self.assertIn("[위험] 설정 파일: 로그인 없이 열립니다(200)", output)
        self.assertIn("[통과] 첫 화면", output)
        self.assertIn(f"[위험] 고객 DB({port})", output)
        self.assertIn("모두 4개 확인: 통과 1, 위험 3, 확인 못함 0", output)

    def test_only_a_complete_pass_has_exit_code_0(self) -> None:
        Site.answers = {"/": (200, {}, b"welcome"), "/admin": (403, {}, b"")}
        admin, home = ("관리자 화면", "/admin", 403), ("첫 화면", "/", 200)
        code, output = self.main(admin, home)
        self.assertEqual(code, 0, output)
        self.assertNotIn("알림", output)
        code, output = self.main(admin, home, ("꺼진 서버", "/hangs-up", 403))
        self.assertEqual(code, 1, output)
        self.assertIn("[확인 못함] 꺼진 서버", output)
        # Without a page that must be open, a blocked or offline computer would look like a pass
        code, output = self.main(admin)
        self.assertEqual(code, 0, output)
        self.assertIn("알림", output)


class TestPorts(unittest.TestCase):
    def test_an_open_port_is_the_finding_and_a_closed_one_is_fine(self) -> None:
        with socket.socket() as listening, socket.socket() as bound:
            listening.bind(("127.0.0.1", 0))
            listening.listen()
            bound.bind(("127.0.0.1", 0))  # nobody listens here, and nobody else can take it
            self.assertEqual(check_port("127.0.0.1", listening.getsockname()[1], LOCAL)[0], OPEN)
            self.assertEqual(check_port("127.0.0.1", bound.getsockname()[1], LOCAL, timeout=0.5)[0], OK)

    def test_only_a_refusal_or_silence_from_every_address_counts_as_closed(self) -> None:
        refused, silent = ConnectionRefusedError(), TimeoutError()
        no_route, no_network = OSError(errno.EHOSTUNREACH, ""), OSError(errno.ENETUNREACH, "")
        for errors, expected in (
            ([refused], OK), ([silent], OK), ([no_route], OK), ([refused, silent], OK),
            ([no_network], UNKNOWN), ([refused, no_network], UNKNOWN), ([PermissionError(errno.EACCES, "")], UNKNOWN),
        ):
            with mock.patch("socket.create_connection", side_effect=ExceptionGroup("", errors)) as connect:
                self.assertEqual(check_port("127.0.0.1", 5432, LOCAL)[0], expected, errors)
            self.assertEqual(connect.call_args.args, (("127.0.0.1", 5432), 3.0))

    def test_a_name_that_does_not_resolve_is_unknown(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror):
            self.assertEqual(check_port("db.example.com", 5432, {"db.example.com"})[0], UNKNOWN)
        self.assertEqual(check_port("a" * 70 + ".example.com", 5432, {"a" * 70 + ".example.com"})[0], UNKNOWN)

    def test_other_hosts_are_refused(self) -> None:
        with mock.patch("socket.create_connection") as connect, self.assertRaises(ValueError):
            check_port("other.example.com", 5432, {"db.example.com"})
        connect.assert_not_called()


class TestSettings(unittest.TestCase):
    PAGE = {"name": "x", "url": "https://app.example.com/admin", "expect_status": [403]}
    PORT = {"name": "x", "host": "db.example.com", "port": 5432}
    HOSTS = ["app.example.com", "db.example.com"]

    def refused(self, config: object) -> str:
        text = config if isinstance(config, str) else json.dumps(config)
        with tempfile.TemporaryDirectory() as folder, mock.patch("socket.socket") as network:
            path = os.path.join(folder, "c.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            code, output = run(path)
        self.assertEqual(code, 2, (text[:200], output))
        network.assert_not_called()
        return output

    def test_the_example_file_is_valid(self) -> None:
        config = read_config(EXAMPLE.read_text(encoding="utf-8"))
        self.assertEqual(config["pages"][-1]["expect_status"], [200])
        self.assertTrue(config["closed_ports"])

    def test_empty_or_broken_settings_are_not_a_pass(self) -> None:
        for text in ("", "{", "[]", "null", "{}", '{"pages": []}', "[" * 100_000):
            self.refused(text)
        self.refused({"allowed_hosts": self.HOSTS})
        self.refused({"allowed_hosts": self.HOSTS, "pages": [], "closed_ports": []})
        self.refused({"pages": [self.PAGE]})
        self.refused({"allowed_hosts": [], "pages": [self.PAGE]})
        self.refused({"allowed_hosts": self.HOSTS, "pages": self.PAGE})
        # A misspelled name must not switch a check off, and neither must a second list with the same name
        self.refused({"allowed_hosts": self.HOSTS, "pages": [self.PAGE], "close_ports": [self.PORT]})
        page = json.dumps(self.PAGE)
        self.refused(f'{{"allowed_hosts": ["app.example.com"], "pages": [{page}], "pages": [{page}]}}')
        self.assertEqual(run(str(HERE / "no-such-file.json"))[0], 2)
        with self.assertRaises(SystemExit) as stopped:
            run()
        self.assertEqual(stopped.exception.code, 2)

    def test_only_listed_hosts_over_https(self) -> None:
        for url in (
            "https://other.example.com/", "https://sub.app.example.com/", "https://app.example.com.evil.example/",
            "https://app.example.com./", "https://app.example.com@evil.example/", "https://evil.example\\.app.example.com/",
            "http://app.example.com/", "ftp://app.example.com/", "file:///etc/passwd", "//app.example.com/", "app.example.com",
            "https://", "https://app.example.com:99999/", "https://[app.example.com/", "http://127.0.0.1/", "", None, 7,
        ):
            self.refused({"allowed_hosts": self.HOSTS, "pages": [{**self.PAGE, "url": url}]})
        self.refused({"allowed_hosts": ["*.example.com"], "pages": [self.PAGE]})
        self.refused({"allowed_hosts": ["127.0.0.1"], "pages": [{**self.PAGE, "url": "ftp://127.0.0.1/"}]})
        for url in ("https://admin:hunter22@app.example.com/", "https://admin:hunter22/"):
            output = self.refused({"allowed_hosts": ["app.example.com", "admin"], "pages": [{**self.PAGE, "url": url}]})
            self.assertNotIn("hunter22", output)
        for host, url in (("App.Example.com", "https://APP.example.com:8443/"), ("::1", "http://[::1]:8000/")):
            read_config(json.dumps({"allowed_hosts": [host], "pages": [{**self.PAGE, "url": url}]}))

    def test_every_field_is_checked(self) -> None:
        for change in (
            {"expect_status": []}, {"expect_status": 403}, {"expect_status": ["403"]}, {"expect_status": [True]}, {"expect_status": [99]},
            {"name": ""}, {"name": None}, {"must_not_contain": "text"}, {"must_not_contain": [""]}, {"must_not_contains": ["text"]},
            {"expect_redirect_to": ""}, {"expect_redirect_to": "http://[broken"},
        ):
            self.refused({"allowed_hosts": self.HOSTS, "pages": [{**self.PAGE, **change}]})
        self.refused({"allowed_hosts": self.HOSTS, "pages": [{"name": "x", "url": self.PAGE["url"]}]})
        for change in (
            {"port": "5432"}, {"port": 0}, {"port": 65536}, {"port": True}, {"host": "other.example.com"}, {"host": ""}, {"host": None},
        ):
            self.refused({"allowed_hosts": self.HOSTS, "closed_ports": [{**self.PORT, **change}]})

    def test_it_is_no_scanner(self) -> None:
        self.refused({"allowed_hosts": self.HOSTS, "pages": [self.PAGE] * 201})
        self.refused({"allowed_hosts": self.HOSTS, "closed_ports": [self.PORT] * 51})
        config = {"allowed_hosts": self.HOSTS, "pages": [self.PAGE] * 200, "closed_ports": [self.PORT] * 50}
        self.assertEqual(len(read_config(json.dumps(config))["pages"]), 200)

    def test_korean_output_survives_an_old_windows_console(self) -> None:
        host = "a" * 70 + ".example.com"  # not a possible name: fails at once, without asking the network
        config = {"allowed_hosts": [host], "pages": [{"name": "caf\u00e9 \u2713", "url": f"https://{host}/", "expect_status": [403]}]}
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "c.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(config, f)
            for argument, expected in ((path, 1), (os.path.join(folder, "none \u2713.json"), 2)):
                result = subprocess.run(
                    [sys.executable, "-S", "-W", "error", str(HERE / "outside_check.py"), argument],  # -S: starts faster
                    capture_output=True, env={**os.environ, "PYTHONIOENCODING": "cp949", "PYTHONUTF8": "0"}, timeout=60,
                )
                self.assertEqual(result.returncode, expected, result.stderr.decode("cp949", "replace"))
                self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
