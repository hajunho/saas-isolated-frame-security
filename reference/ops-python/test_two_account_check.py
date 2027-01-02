"""Unit tests for two_account_check.py. They only talk to a web server on 127.0.0.1."""
from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import unittest
from email.message import Message
from unittest import mock

import page_script_check
import two_account_check
from test_page_script_check import Reply, Site, WithSite, quiet_main
from two_account_check import Answer, _found, read_config, read_logins

EXAMPLE = pathlib.Path(__file__).resolve().parents[2] / "templates" / "sme-ops" / "two-accounts.example.json"
SECRET = {"a": "aaaa-1111", "b": "bbbb-2222", "half": "hhhh-3333"}  # invented sessions of the server below
PHONE, PROFILE = "010-0000-1234", (200, {}, '{"nickname": "시험별명"}'.encode())
BROKEN = (1000, {}, b"")  # an answer that cannot be read
LOGINS = {"TEST_LOGIN_A": f"Cookie: s={SECRET['a']}", "TEST_LOGIN_B": f"Cookie: s={SECRET['b']}", "TEST_LOGIN_HALF": f"Cookie: s={SECRET['half']}"}


def who(headers: dict[str, str]) -> str:
    return next((name for name, secret in SECRET.items() if secret in headers.get("cookie", "") + headers.get("authorization", "")), "nobody")


def only(allowed: str, text: str = "주문 내용", other: Reply = (403, {}, b"no")):
    """A page that only the accounts in `allowed` may open."""
    return lambda headers: (200, {}, f"{text} {allowed}".encode()) if who(headers) in allowed.split() else other


class TestAccounts(WithSite):
    def setUp(self) -> None:
        super().setUp()
        self.settings = {
            "base": self.base, "login_page": "/login", "denied_texts": ["권한이 없습니다"],
            "belongs_to_a": [{"name": "A의 주문", "path": "/a"}], "belongs_to_b": [{"name": "B의 주문", "path": "/b"}],
            "login_only": [{"name": "내 정보", "path": "/me"}], "steps": [{"name": "이체", "path": "/transfer"}], "half_login_page": "/otp",
        }
        Site.replies = {"/": (200, {}, "로그인 | 회원가입".encode()), "/a": only("a"), "/b": only("b"), "/me": only("a b"), "/transfer": only("a b"), "/otp": only("half")}
        for patch in (mock.patch.dict(os.environ, LOGINS), mock.patch.object(two_account_check, "PAUSE", 0)):
            patch.start()
            self.addCleanup(patch.stop)

    def check(self, expected: int = 1) -> str:
        self.config.write_text(json.dumps(self.settings), encoding="utf-8")
        code, output = quiet_main(two_account_check.main, str(self.config))
        self.assertEqual(code, expected, output)
        self.assertEqual("통과가 아닙니다" in output, expected == 1)
        for secret in SECRET.values():
            self.assertNotIn(secret, output)
        return output

    def share(self, **change: object) -> None:
        """A profile that others may open. A sees the phone number at /a."""
        page = {"name": "A의 프로필", "path": "/profile", "shown_text": "시험별명", "own_path": "/a", "hidden_texts": ["주문 내용", PHONE]}
        self.settings["shown_to_others"] = [{**page, **change}]
        Site.replies |= {"/a": only("a", f"주문 내용 {PHONE}"), "/profile": PROFILE}

    def test_a_service_that_refuses_everybody_else_passes(self) -> None:
        output = self.check(0)
        self.assertIn("모두 7건: 통과 7", output)
        self.assertNotIn("끊겼습니다", output)
        self.assertNotIn("createObjectGate", output)
        for other in ((401, {}, b""), (404, {}, b""), (302, {"Location": "/login?next=/a"}, b""), (303, {"Location": f"{self.base}/login"}, b""),
                      (302, {"Location": "/login;jsessionid=AB12"}, b""), (200, {}, "조회 권한이 없습니다".encode("cp949"))):
            Site.replies["/a"] = only("a", other=other)
            self.check(0)
        self.assertEqual({request.partition(" ")[0] for request, _ in Site.seen}, {"GET"})

    def test_the_number_in_the_address_opens_the_data_of_another_customer(self) -> None:
        Site.replies["/a"] = only("a b half")
        output = self.check()
        self.assertIn("[위험] A의 주문, 계정 B", output)
        self.assertIn("createObjectGate", output)
        self.assertIn("[통과] A의 주문, 로그인 없음", output)
        Site.replies["/a"] = only("a b half nobody")
        self.assertIn("[위험] A의 주문, 로그인 없음", self.check())
        Site.replies |= {"/a": only("a"), "/b": only("b a")}
        self.assertIn("[위험] B의 주문, 계정 A", self.check())

    def test_a_step_that_works_without_the_second_factor(self) -> None:
        Site.replies["/transfer"] = only("a b half")
        self.assertIn("[위험] 이체, 2단계 인증 전", self.check())
        Site.replies |= {"/transfer": only("a b"), "/me": only("a b half nobody")}
        self.assertIn("[위험] 내 정보, 로그인 없음", self.check())

    def test_other_content_with_200_is_a_warning(self) -> None:
        self.settings["denied_texts"] = []
        Site.replies["/a"] = only("a", other=(200, {}, "권한이 없습니다".encode()))
        self.assertIn("[주의] A의 주문, 계정 B", self.check())

    def test_an_empty_list_is_a_refusal(self) -> None:
        self.settings["denied_texts"] = []
        for body in (b"[]", b" []\n"):
            Site.replies["/a"] = only("a", other=(200, {}, body))
            self.assertIn("[통과] A의 주문, 계정 B: 빈 목록만", self.check(0))
        for body in (b"[{}]", b"[[]]", b"{}", b"[]x"):
            Site.replies["/a"] = only("a", other=(200, {}, body))
            self.assertIn("[주의] A의 주문, 계정 B", self.check(), body)
        Site.replies["/a"] = (200, {}, b"[]")  # the owner gets nothing either: the address is wrong, and this is no pass
        self.assertNotIn("[통과] A의 주문", self.check())

    def test_a_word_of_the_menu_is_no_refusal(self) -> None:
        Site.replies["/a"] = lambda h: (200, {}, f"{'로그인하기' if who(h) == 'nobody' else '로그아웃'} 주문 내용".encode())
        Site.replies["/"] = (200, {}, "로그인하기 | 회원가입".encode())
        self.settings["denied_texts"] = ["로그인하기"]
        output = self.check()
        self.assertIn("[확인 못함] denied_texts", output)
        self.assertNotIn("[통과]", output)
        Site.replies["/a"] = lambda h: (200, {}, "주문 내용".encode() if who(h) == "a" else "로그인하기".encode())
        self.assertNotIn("[통과]", self.check())
        self.settings["login_page"] = "/"  # the front page asks for the login and holds nothing else
        self.check(0)
        self.settings["login_page"] = "/login"
        for front in ((403, {}, "로그인하기".encode()), BROKEN):  # a front page that is closed has no menu
            Site.replies["/"] = front
            self.check(0)

    def test_own_text_finds_the_leak_in_a_page_that_differs_and_behind_a_refusal(self) -> None:
        self.settings["belongs_to_a"][0]["own_text"] = "주문 내용"
        for status, headers in ((200, {}), (302, {"Location": "/login"}), (403, {}), (200, {"Content-Length": "999"})):
            leak = (status, headers, "B님 안녕하세요. 권한이 없습니다. 주문 내용".encode())
            Site.replies["/a"] = only("a", other=leak)
            self.assertIn("[위험] A의 주문, 계정 B", self.check(), status)
        Site.replies["/a"] = only("a")
        self.check(0)

    def test_answers_that_are_neither_open_nor_closed_are_no_pass(self) -> None:
        for other, level in (((500, {}, b""), "확인 못함"), ((429, {}, b""), "확인 못함"), ((400, {}, b""), "확인 못함"), (BROKEN, "확인 못함"), ((200, {"Content-Length": "99"}, b"x"), "확인 못함"),
                             ((204, {}, b""), "주의"), ((300, {}, b""), "주의"), ((302, {"Location": "/home?token=zz99"}, b""), "주의"), ((302, {"Location": "//evil.example/login"}, b""), "주의"),
                             ((302, {"Location": "/login-done"}, b""), "주의"), ((302, {}, b""), "주의")):
            Site.replies["/a"] = only("a", other=other)
            output = self.check()
            self.assertIn(f"[{level}] A의 주문, 계정 B", output, other)
            self.assertNotIn("zz99", output)

    def test_a_redirect_to_the_second_factor_or_to_a_login_service_is_a_refusal(self) -> None:
        Site.replies["/transfer"] = lambda h: only("a b", other=(302, {"Location": "/otp" if who(h) == "half" else "/login"}, b""))(h)
        self.check(0)
        self.settings["login_page"] = "https://sso.example.com/login"
        Site.replies["/transfer"] = only("a b", other=(302, {"Location": "https://sso.example.com/login?client=1"}, b""))
        self.check(0)
        Site.replies["/transfer"] = only("a b", other=(302, {"Location": "https://sso.example.com.evil.example/login"}, b""))
        self.assertIn("[주의] 이체", self.check())

    def test_redirects_are_not_followed_and_logins_stay_on_the_host(self) -> None:
        Site.replies["/a"] = only("a", other=(302, {"Location": f"http://localhost:{self.port}/steal"}, b""))
        self.check()
        self.assertFalse([path for path, _ in Site.seen if "steal" in path])
        self.assertEqual({headers["host"] for _, headers in Site.seen}, {f"127.0.0.1:{self.port}"})

    def test_an_expired_login_is_not_a_pass(self) -> None:
        for path, owner in (("/a", "a"), ("/b", "b"), ("/otp", "half")):
            for reply in ((401, {}, b""), (302, {"Location": "/login"}, b""), (200, {}, "권한이 없습니다".encode()), (200, {}, b" "), (200, {"Content-Length": "99"}, b"x"), BROKEN):
                before, Site.replies[path] = Site.replies[path], reply
                output = self.check()
                self.assertIn("[확인 못함]", output, (path, reply))
                self.assertIn("여기서 멈췄습니다", output)
                self.assertNotIn("[통과]", output)
                self.assertNotIn("로그인 없이도", output)
                Site.replies[path] = before
        # A page that is the same without a login does not show that the half login is alive
        Site.replies["/otp"] = only("half nobody")
        self.assertIn("[확인 못함] half_login_page", self.check())

    def test_a_login_that_ends_during_the_test_is_noticed(self) -> None:
        calls = []

        def b_page(headers: dict[str, str]) -> Reply:
            calls.append(who(headers))
            return (200, {}, b"order of b") if who(headers) == "b" and calls.count("b") < 3 else (401, {}, b"")
        Site.replies["/b"] = b_page
        output = self.check()
        self.assertIn("[확인 못함] B의 주문, 계정 B", output)
        self.assertIn("끊겼습니다", output)

    def test_of_a_big_file_the_first_part_counts(self) -> None:
        self.share()
        for module in (two_account_check, page_script_check):
            patch = mock.patch.object(module, "MAX_BYTES", 100)
            patch.start()
            self.addCleanup(patch.stop)
        big = PROFILE[2] + b" " * 200
        Site.replies["/a"] = lambda h: (200, {}, f"주문 내용 {PHONE} {'x' * 200}".encode()) if who(h) in ("a", "b") else (401, {}, b"")
        Site.replies["/profile"] = lambda h: (200, {}, big) if who(h) == "a" else (200, {}, big + PHONE.encode())
        output = self.check()
        self.assertIn("[위험] A의 주문, 계정 B", output)
        self.assertIn("[통과] A의 주문, 로그인 없음", output)
        self.assertIn("[확인 못함] A의 프로필, 계정 B", output)  # the phone number may be in the rest

    def test_a_wrong_address_of_the_owner_is_unknown(self) -> None:
        self.settings["belongs_to_a"].append({"name": "없는 주문", "path": "/typo"})
        self.assertIn("[확인 못함] 없는 주문, 계정 A", self.check())
        for text in ("없는 글자", "주문 용 a"):  # own_text counts only as a whole
            self.settings["belongs_to_a"][-1] = {"name": "다른 글자", "path": "/a", "own_text": text}
            self.assertIn("[확인 못함] 다른 글자, 계정 A", self.check())

    def test_a_page_for_everybody_that_sends_the_phone_number_along(self) -> None:
        self.share()
        self.assertIn("[통과] A의 프로필, 로그인 없음: 가려야", self.check(0))
        Site.replies["/profile"] = (200, {}, f'{{"nickname": "시험별명", "phone": "{PHONE}"}}'.encode())
        output = self.check()
        self.assertIn("[위험] A의 프로필, 계정 B", output)
        self.assertIn("hidden_texts 의 2번째", output)
        self.assertIn("createFieldView", output)
        self.assertNotIn(PHONE, output)

    def test_a_number_in_three_columns_is_a_warning(self) -> None:
        self.share(hidden_texts=["주문 내용", PHONE])
        for sent, number in (('"hp1": "010", "hp2": "0000", "hp3": "1234"', "2"), ('"a": "주문", "b": "내용", "hp1": "10", "middle_of_the_phone": "0000", "hp3": "1234"', "1, 2")):
            Site.replies["/profile"] = (200, {}, f'{{"nickname": "시험별명", {sent}}}'.encode())
            output = self.check()
            self.assertIn("[주의] A의 프로필, 계정 B", output)
            self.assertIn(f"hidden_texts 의 {number}번째", output)
            Site.replies["/a"] = only("a", '"주문": "내용", "hp1": "010", "hp2": "0000", "hp3": "1234"')  # the owner may see it in columns, too
        for fine in ('"joined": "2027-01-02", "points": 10000, "level": 1234', '"year": 2010, "code": "0000", "id": 1234', '"level": 10, "code": "0000", "id": 12345',
                     f'"hp1": "010", "about": "{"x" * 40}", "hp2": "0000", "hp3": "1234"'):
            Site.replies["/profile"] = (200, {}, f'{{"nickname": "시험별명", {fine}}}'.encode())
            self.check(0)

    def test_what_the_others_get_instead_of_the_page(self) -> None:
        self.share()
        for reply, level in (((401, {}, b""), "통과"), ((302, {"Location": "/login"}, b""), "통과"), ((200, {}, "권한이 없습니다".encode()), "통과"),
                             ((300, {}, b""), "주의"), ((302, {"Location": "/home"}, b""), "주의"), ((401, {}, PHONE.encode()), "위험"), ((500, {}, b""), "확인 못함"), (BROKEN, "확인 못함"),
                             ((200, {"Content-Length": "99"}, "시험별명 권한이 없습니다".encode()), "확인 못함"), ((200, {"Content-Encoding": "gzip"}, "시험별명".encode()), "확인 못함"),
                             ((200, {}, b"<div id=app></div>"), "확인 못함"), ((204, {}, b""), "확인 못함"), ((203, {}, PROFILE[2]), "통과")):
            Site.replies["/profile"] = lambda h, reply=reply: PROFILE if who(h) == "a" else reply
            self.assertIn(f"[{level}] A의 프로필, 계정 B", self.check(0 if level == "통과" else 1), reply)

    def test_a_clean_page_is_no_pass_if_a_text_is_mistyped_or_the_page_is_not_that_of_a(self) -> None:
        for change, hint in (({"hidden_texts": ["010-0000-9999"]}, "own_path: hidden_texts 의 1번째"), ({"hidden_texts": ["주문 내용", "010-0000-9999"]}, "own_path: hidden_texts 의 2번째"),
                             ({"path": "/typo"}, "path: 열려야 하는데"), ({"own_path": "/typo"}, "own_path: 열려야 하는데"), ({"shown_text": "다른 사람"}, "path: shown_text")):
            self.share(**change)
            output = self.check()
            self.assertIn(f"[확인 못함] A의 프로필, 계정 A: {hint}", output, change)
            self.assertEqual(output.count("] A의 프로필"), 1, output)
        for change in ({"hidden_texts": []}, {"hidden_texts": PHONE}, {"hidden_texts": {PHONE: 1}}, {"hidden_texts": [PHONE, "010"]}, {"hidden_texts": ["1 - 2 - 3"]}, {"hidden_texts": [None]}, {"path": "profile"}, {"own_path": "a"},
                       {"phone": "x"}, {"shown_text": None}, {"shown_text": "별명"}, {"path": "/profile?name=시험별명"}, {"own_path": "/a?phone=01000001234"}, {"path": "/profile/010-0000-1234"}):
            self.share(**change)
            self.assertRegex(self.check(2), "shown_to_others.* 1번째")

    def test_a_console_without_korean_letters_and_a_start_without_a_file(self) -> None:
        self.config.write_text(json.dumps(self.settings), encoding="utf-8")
        with io.TextIOWrapper(io.BytesIO(), encoding="ascii") as console, contextlib.redirect_stdout(console):
            self.assertEqual(two_account_check.main([str(self.config)]), 0)
        for argv, hint in (([], True), (["--help"], False)):
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                two_account_check.main(argv)
            self.assertEqual("설정 파일 하나를" in err.getvalue(), hint)

    def test_without_steps_no_third_login_is_needed(self) -> None:
        del self.settings["steps"], self.settings["half_login_page"], os.environ["TEST_LOGIN_HALF"]
        self.check(0)

    def test_missing_or_equal_logins_stop_before_the_first_request(self) -> None:
        for change, hint in (({"TEST_LOGIN_A": ""}, "TEST_LOGIN_A"), ({"TEST_LOGIN_B": LOGINS["TEST_LOGIN_A"]}, "같은 로그인"), ({"TEST_LOGIN_B": f"cookie:  s={SECRET['a']}"}, "같은 로그인"),
                             ({"TEST_LOGIN_HALF": LOGINS["TEST_LOGIN_A"]}, "같은 로그인"), ({"TEST_LOGIN_A": SECRET["a"]}, "TEST_LOGIN_A"), ({"TEST_LOGIN_A": f"Host: {SECRET['a']}"}, "TEST_LOGIN_A"),
                             ({"TEST_LOGIN_A": f"Cookie: {SECRET['a']}\r\nX-Role: admin"}, "TEST_LOGIN_A"), ({"TEST_LOGIN_B": f"Authorization: Bearer {SECRET['b']}"}, "같은 종류")):
            with mock.patch.dict(os.environ, change):
                self.assertIn(hint, self.check(2))
        self.assertEqual(Site.seen, [])

    def test_logins_with_a_token_work_as_well(self) -> None:
        with mock.patch.dict(os.environ, {"TEST_LOGIN_A": f"Authorization: Bearer {SECRET['a']}", "TEST_LOGIN_B": f"authorization: Bearer {SECRET['b']}"}):
            self.check(0)


class TestSpelling(unittest.TestCase):
    def test_a_text_is_found_in_every_usual_spelling(self) -> None:
        def found(body: str | bytes, text: str) -> bool:
            return _found(Answer(200, Message(), body if isinstance(body, bytes) else body.encode(), True), ["없는 글자", text]) == "2"
        for sent in (PHONE, "01000001234", "010.0000.1234", "(010) 0000 1234", "+82 10-0000-1234", "tel:+821000001234", "010\u20110000\u20111234", "010&#45;0000&#x2D;1234", "010%2D0000%2d1234"):
            self.assertTrue(found(f'{{"id": 7, "phone": "{sent}"}}', PHONE), sent)
        for sent in ("시험로 1길", "시험로&nbsp;1길", "시험로+1길", r"\uC2DC\uD5D8\uB85C 1\uAE38", r"\\uc2dc\\ud5d8\\ub85c 1\\uae38", "%uC2DC%uD5D8%uB85C%201%uAE38",
                     "%EC%8B%9C%ED%97%98%EB%A1%9C%201%EA%B8%B8", "&#49884;&#54744;&#47196; 1&#44600;", "시험로 1길".encode("cp949")):
            self.assertTrue(found(sent, "시험로 1길"), sent)
        self.assertTrue(found("kim@example.com", "Kim@Example.com"))
        self.assertTrue(found("+82 2-0000-1234", "(02) 0000-1234"))
        self.assertTrue(found("시험로 1길 [가*]", "1길 [가*]"))
        for sent, text in (("010-0000-1235", PHONE), ("10:00, 12:34", "1000-1234"), ("110122", "01-01-22"), ("&#" + "1" * 5000, PHONE), ("", PHONE)):
            self.assertFalse(found(sent, text), sent[:20])


class TestSettings(unittest.TestCase):
    GOOD = {"base": "https://staging.example.com", "belongs_to_a": [{"name": "x", "path": "/a"}], "belongs_to_b": [{"name": "y", "path": "/b"}]}

    def test_the_example_is_valid(self) -> None:
        config = read_config(EXAMPLE.read_text(encoding="utf-8"))
        self.assertEqual(config["login"], "https://staging.example.com/login")
        self.assertTrue(config["groups"]["steps"] and config["shared"])
        config = read_config(json.dumps({**self.GOOD, "base": "https://Staging.Example.com", "login_page": "/Login"}))
        self.assertEqual(config["login"], "https://staging.example.com/Login")  # a redirect may spell the host in its own way

    def test_wrong_settings_are_refused(self) -> None:
        read_config(json.dumps(self.GOOD))
        step = [{"name": "z", "path": "/c"}]
        for change in ({"base": None}, {"base": "http://staging.example.com"}, {"base": "https://staging.example.com/app"}, {"base": "https://a:b@staging.example.com"},
                       {"base": "https://[staging"}, {"base": ["https://staging.example.com"]}, {"belongs_to_a": []}, {"belongs_to_b": []}, {"belongs_to_c": step},
                       {"steps": step}, {"half_login_page": "/otp"}, {"steps": step, "half_login_page": "otp"}, {"login_page": ""}, {"login_page": None},
                       {"login_page": "http://sso.example.com/"}, {"login_page": "https:///login"}, {"login_page": ["/login"]},
                       {"denied_texts": ""}, {"denied_texts": [""]}, {"denied_texts": None}, {"denied_texts": ["로그인"]}, {"belongs_to_a": step * 101}):
            with self.assertRaises(ValueError, msg=change):
                read_config(json.dumps({**self.GOOD, **change}))
        for change in ({"path": "a"}, {"path": ""}, {"path": None}, {"path": "https://evil.example/"}, {"name": ""}, {"own_text": ""}, {"own_text": None},
                       {"own_text": "abc"}, {"path": "/orders/1001", "own_text": "1001"}, {"own_txt": "long text"}):
            with self.assertRaisesRegex(ValueError, "belongs_to_a.* 1번째", msg=change):
                read_config(json.dumps({**self.GOOD, "belongs_to_a": [{"name": "x", "path": "/a", **change}]}))
        for path in ("//evil.example/", "/\\evil.example/", "/@evil.example/", "/.evil.example"):  # stays on our host
            config = read_config(json.dumps({**self.GOOD, "belongs_to_a": [{"name": "x", "path": path}]}))
            self.assertTrue(config["groups"]["belongs_to_a"][0]["url"].startswith("https://staging.example.com/"))

    def test_an_error_about_a_login_does_not_repeat_it(self) -> None:
        with mock.patch.dict(os.environ, {"TEST_LOGIN_A": SECRET["a"]}), self.assertRaises(ValueError) as caught:
            read_logins(False)
        self.assertNotIn(SECRET["a"], str(caught.exception))


if __name__ == "__main__":
    unittest.main()
