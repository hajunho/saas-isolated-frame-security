"""Unit tests for retention_cleanup.py. All people in them are invented."""
from __future__ import annotations

import contextlib
import datetime
import decimal
import io
import itertools
import json
import pathlib
import re
import sqlite3
import sys
import tempfile
import types
import unittest
import uuid
from typing import Iterator
from unittest import mock

import retention_cleanup as rc
from retention_cleanup import DELETED, FOUND, HELD, KOREA, LEFT, NOTHING, REFUSED, STARTED, UNKNOWN, Rule, read_rules

EXAMPLE = pathlib.Path(__file__).resolve().parents[2] / "templates" / "sme-ops" / "retention.example.json"
TODAY = datetime.date(2027, 1, 2)  # with 30 days, rows before 2026-12-03 are expired
PERSON = "hong@example.com"
GOOD = {"name_ko": "탈퇴한 회원", "table": "members", "date_column": "gone", "keep_days": 30, "reason_ko": "우리 회사의 결정"}


def ago(days: int) -> str:
    return (TODAY - datetime.timedelta(days=days)).isoformat()


def seconds(text: str) -> int:
    """Unix seconds of a time in Korea."""
    return int(datetime.datetime.fromisoformat(text).replace(tzinfo=KOREA).timestamp())


class OtherDatabase:
    """Stands in for MySQL or PostgreSQL with its driver: "%s" for values, and dates are objects. Below it is SQLite.

    `children` are the tables that lose rows along with a table. `more`: tables with a trigger, or views. `hides`: the
    account sees only some rows (PostgreSQL), or only some tables of this schema, or of any schema if it is True (MySQL).
    """
    QUESTION = {"mysql": "information_schema", "postgres": "pg_constraint", "unknown": "a language nobody speaks"}
    WRONG_QUOTES = {"mysql": '"', "postgres": "`", "unknown": '"`'}

    def __init__(self, db: sqlite3.Connection, kind: str = "mysql", *, zone: datetime.timezone | None = None,
                 as_dict: bool = False, children: dict[str, list[str]] | None = None, hides: bool | str = False,
                 more: tuple[str, ...] = ()) -> None:
        self.db, self.kind, self.zone, self.as_dict = db, kind, zone, as_dict
        self.children, self.hides, self.more = children or {}, hides, more
        self.commit, self.close, self.failed, self.seen = db.commit, db.close, False, []

    def rollback(self) -> None:
        self.failed = False
        self.seen.append("ROLLBACK")
        self.db.rollback()

    def cursor(self) -> OtherCursor:
        return OtherCursor(self)


class OtherCursor:
    def __init__(self, of: OtherDatabase) -> None:
        self.of, self.real, self.answer = of, of.db.cursor(), None
        self.close = self.real.close

    def execute(self, sql: str, values: tuple) -> None:
        of = self.of
        assert not of.failed or of.kind == "mysql", "PostgreSQL does not go on after an error without a rollback"
        assert "?" not in sql, sql
        of.seen.append(sql)
        of.failed = True
        if of.kind == "mysql" and "user_privileges" in sql or of.kind == "postgres" and "relhasrules" in sql:
            schema, table = values
            if "error" in of.more:
                raise sqlite3.OperationalError("another version")
            self.answer = [(int(table in of.more or of.kind == "mysql" and of.hides in (True, schema)),)]
        elif of.QUESTION[of.kind] in sql:
            self.answer = [(child,) for child in of.children.get(values[0], [])]
        elif "row_security_active" in sql and of.kind == "postgres":
            self.answer = [(of.hides,)]
        elif not sql.startswith("SET ") or of.kind != "mysql":
            if "sqlite_master" in sql:
                raise sqlite3.OperationalError("this is not SQLite")
            assert not set(of.WRONG_QUOTES[of.kind]) & set(sql), sql
            numbers = itertools.count(1)
            sql = re.sub("%s", lambda _: f"?{next(numbers)}", sql)
            if of.kind == "mysql":  # it makes numbers of the two to compare a text with a number
                sql = re.sub(r"(`\w+`) = (\?\d+)", r"(\1 = \2 OR typeof(\1) <> typeof(\2) AND CAST(\1 AS REAL) = CAST(\2 AS REAL))", sql)
            self.real.execute(sql, tuple(map(self.write, values)))
        of.failed = False

    def write(self, value: object) -> object:
        if isinstance(value, datetime.datetime):
            assert bool(value.tzinfo) == bool(self.of.zone), "a time with a zone must not be compared with one without"
            return (value.astimezone(self.of.zone) if self.of.zone else value).isoformat(" ")
        return value.isoformat() if isinstance(value, datetime.date) else value

    def read(self, row: tuple) -> object:
        kinds = {10: datetime.date, 19: datetime.datetime, 25: datetime.datetime}
        row = tuple(kinds[len(value)].fromisoformat(value) if isinstance(value, str) and re.match("[1-9][0-9]{3}-", value) else value
                    for value in row)
        return {name: value for (name, *_), value in zip(self.real.description, row)} if self.of.as_dict else row

    def fetchall(self) -> list:
        return list(map(self.read, self.real.fetchall())) if self.answer is None else self.answer

    def fetchmany(self, size: int) -> list:
        return list(map(self.read, self.real.fetchmany(size)))

    @property
    def rowcount(self) -> int:
        return self.real.rowcount


class WithDatabase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        self.proof = self.folder / "proof.jsonl"
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

    def fill(self, *dates: object, fresh: int = 0, table: str = "members") -> None:
        """One person for every date, and `fresh` people who left yesterday."""
        self.db.executescript(f"DROP TABLE IF EXISTS {table}; CREATE TABLE {table} (email, gone, status)")
        people = [(f"{number}-{PERSON}", date) for number, date in enumerate([*dates, *[ago(1)] * fresh])]
        self.db.executemany(f"INSERT INTO {table} VALUES (?, ?, 'withdrawn')", people)
        self.db.commit()

    def change(self, *statements: str) -> None:
        for statement in statements:
            self.db.execute(statement)
        self.db.commit()

    def left(self, table: str = "members") -> list:
        return [date for (date,) in self.db.execute(f"SELECT gone FROM {table} ORDER BY rowid")]

    def count(self, table: str) -> int:
        return self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def clean(self, code: int, *changes: dict, connection: object = None, delete: bool = True, **options: object) -> str:
        """Run rules that differ from GOOD and check the exit code. No test may ever show a person."""
        rules = [Rule(**GOOD | {"name_ko": f"규칙 {number}"} | change) for number, change in enumerate(changes or [{}], 1)]
        if isinstance(connection, OtherDatabase):
            options = {"placeholder": "%s"} | options
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            found = rc.run(connection or self.db, rules, delete=delete, proof=self.proof, today=TODAY, **options)
        proof = self.proof.read_text(encoding="utf-8") if self.proof.exists() else ""
        self.assertNotIn("example.com", out.getvalue() + proof)
        self.assertEqual(found, code, out.getvalue())
        return out.getvalue()

    def entries(self) -> list[dict]:
        return [json.loads(line) for line in self.proof.read_text(encoding="utf-8").splitlines()]

    def results(self) -> list[str]:
        """The last word about every rule."""
        return [entry["result"] for entry in self.entries() if entry["result"] != STARTED]


class TestCountingAndDeleting(WithDatabase):
    def test_without_delete_nothing_is_changed(self) -> None:
        self.fill(ago(400), ago(31), None, fresh=97)
        statements: list[str] = []
        self.db.set_trace_callback(statements.append)
        output = self.clean(1, delete=False)
        self.assertIn(f"[{FOUND}] 규칙 1", output)
        self.assertIn(f"2026-12-03보다 앞선 자료 2건. 표 전체 100건. 날짜는 {ago(400)}부터 {ago(1)}까지.", output)
        self.assertIn("날짜가 없는 자료 1건은 지우지 않습니다", output)
        self.assertIn("아무것도 지우지 않습니다", output)
        self.assertEqual({statement.split()[0] for statement in statements}, {"SELECT", "PRAGMA", "--"})  # SQLite's own notes
        self.assertEqual(len(self.left()), 100)
        self.assertFalse(self.proof.exists())

    def test_delete_counts_again_and_a_second_run_finds_nothing(self) -> None:
        self.fill(ago(400), ago(31), None, fresh=97)
        output = self.clean(0)
        self.assertIn("2건을 지웠고, 다시 세어 보니 0건이 남았습니다", output)
        self.assertIn("백업, 복사본, 내려받은 파일, 메일에는 같은 자료가 남아 있습니다", output)
        self.assertEqual(self.left(), [None, *[ago(1)] * 97])
        self.assertIn(f"[{NOTHING}]", self.clean(0))
        self.assertEqual(len(self.left()), 98)
        started, first, second = self.entries()
        for entry in (started, first):
            self.assertEqual(datetime.datetime.fromisoformat(entry.pop("time")).utcoffset(), datetime.timedelta(hours=9))
        both = {"rule": "규칙 1", "table": "members", "cutoff": "2026-12-03", "expired": 2, "no_date": 1}
        self.assertEqual(started, both | {"deleted": None, "result": STARTED})
        self.assertEqual(first, both | {"deleted": 2, "result": DELETED})
        self.assertEqual((second["expired"], second["deleted"], second["result"]), (0, 0, NOTHING))

    def test_only_rows_that_fit_the_condition(self) -> None:
        self.fill(*[ago(100)] * 4, None, None, fresh=94)
        self.change("UPDATE members SET status = 'active' WHERE rowid IN (1, 5, 50)", "UPDATE members SET status = 7 WHERE rowid = 2")
        output = self.clean(0, {"equals": {"status": "withdrawn"}})
        self.assertIn("앞선 자료 2건. 표 전체 100건, 조건(equals)에 맞는 것 96건", output)
        self.assertIn("날짜가 없는 자료 1건은", output)
        self.assertEqual(self.left()[:5], [ago(100), ago(100), None, None, ago(1)])
        self.clean(0, {"equals": {"status": 7, "email": f"1-{PERSON}"}})
        self.assertEqual(self.left()[:2], [ago(100), None])
        self.assertIn("조건에 맞는 자료가 하나도 없습니다", self.clean(0, {"equals": {"status": "left"}}))
        self.change("DELETE FROM members")
        self.assertNotIn("하나도 없습니다", self.clean(0, {"equals": {"status": "left"}}))

    def test_small_steps(self) -> None:
        class Counting(sqlite3.Connection):
            sizes: list[int] = []

            def commit(self) -> None:
                self.sizes.append(self.total_changes)
                super().commit()

        with contextlib.closing(sqlite3.connect(":memory:", factory=Counting)) as self.db, mock.patch.object(rc, "BATCH", 10):
            for dates, steps in (
                ([ago(40 + n) for n in range(35)], [10, 10, 10, 5]),
                ([ago(40 + n) for n in range(20)], [10, 10]),
                ([ago(40)] * 25 + [ago(41)] * 3, [28]),  # rows of one day go together
                ([ago(40)] * 3 + [ago(41)] * 25, [25, 3]),
                ([ago(40)], [1]),
            ):
                with self.subTest(steps=steps):
                    self.fill(*dates, fresh=300)
                    Counting.sizes = [self.db.total_changes]
                    self.clean(0)
                    self.assertEqual([after - before for before, after in zip(Counting.sizes, Counting.sizes[1:])], steps)

    def test_the_proof_says_how_many_rows_this_run_has_deleted(self) -> None:
        class Shared(sqlite3.Connection):
            """Somebody else changes the table after a commit."""
            then: list[str] = []

            def commit(self) -> None:
                super().commit()
                if self.then:
                    self.executescript(self.then.pop(0))

        old = [ago(70 - n) for n in range(30)]
        second_run = f"DELETE FROM members WHERE gone BETWEEN '{old[10]}' AND '{old[19]}'"
        old_list = f"INSERT INTO members (gone) VALUES ('{ago(35)}')"
        with contextlib.closing(sqlite3.connect(":memory:", factory=Shared)) as self.db, mock.patch.object(rc, "BATCH", 10):
            for then, code, deleted, result in (([second_run], 0, 20, DELETED), ([old_list], 0, 31, DELETED), (["", "", old_list], 1, 30, LEFT)):
                with self.subTest(then=then):
                    self.fill(*old, fresh=300)
                    self.db.then = then
                    self.assertIn(f"{deleted}건을 지웠고", self.clean(code))
                    last = self.entries()[-1]
                    self.assertEqual((last["expired"], last["deleted"], last["result"]), (30, deleted, result))
            self.fill(*old, fresh=300)
            with mock.patch.object(OtherCursor, "rowcount", -1):  # a driver that does not know it
                self.clean(0, connection=OtherDatabase(self.db))
            self.assertEqual(self.entries()[-1]["deleted"], 30)

    def test_no_transaction_stays_open(self) -> None:
        self.fill(ago(99), fresh=99)
        for delete, code, commits in ((False, 1, 0), (True, 0, 1)):
            other, calls = OtherDatabase(self.db), mock.Mock()
            calls.rollback.side_effect = other.rollback
            other.commit, other.rollback = calls.commit, calls.rollback
            self.clean(code, connection=other, delete=delete)
            self.assertEqual((calls.commit.call_count, calls.mock_calls[-1]), (commits, mock.call.rollback()))


class TestDates(WithDatabase):
    def test_the_cut_off_is_midnight_in_korea(self) -> None:
        for goes, stays in (
            ("2026-12-02", "2026-12-03"),
            ("2026-12-02 23:59:59", "2026-12-03 00:00:00"),
            ("2026-12-02T23:59:59.999+09:00", "2026-12-03T00:00:00.000+09:00"),
            ("20261202", "20261203"),
            ("20261202235959", "20261203000000"),
            (seconds("2026-12-02 23:59:59"), seconds("2026-12-03 00:00:00")),
            (seconds("2026-12-03 00:00:00") - 0.5, float(seconds("2026-12-03 00:00:00"))),
            # In Korea it was nine hours later: these stay a day longer, so that nothing goes too early
            ("2026-12-01T23:59:59Z", "2026-12-02T15:00:00Z"),
            ("2026-12-01 23:59:59+00:00", "2026-12-02 00:00:00+00:00"),
            ("2026-12-01 23:59:59 UTC", "2026-12-02 00:00:00 UTC"),
        ):
            with self.subTest(goes=goes):
                self.fill(stays, goes, *[stays] * 8)
                self.assertIn("앞선 자료 1건", self.clean(0))
                self.assertEqual(self.left(), [stays] * 9)

    def test_date_objects_of_other_databases(self) -> None:
        utc = {"kind": "postgres", "zone": datetime.timezone.utc}
        for goes, stays, options in (
            ("2026-12-02", "2026-12-03", {}),
            ("2026-12-02", "2026-12-03", {"kind": "postgres"}),
            ("2026-12-02", "2026-12-03", {"as_dict": True}),
            ("2026-12-02 23:59:59", "2026-12-03 00:00:00", {}),
            ("2026-12-02 14:59:59+00:00", "2026-12-02 15:00:00+00:00", utc),
            ("2026-12-01 15:00:00+00:00", "2026-12-02 15:00:00+00:00", utc),  # in Korea this was the 2nd as well
            ("2026-12-02 14:59:59+00:00", "9999-12-31 23:59:59+00:00", utc),  # never
        ):
            with self.subTest(goes=goes, options=options), mock.patch.object(rc, "BATCH", 2):
                self.fill(stays, *[goes] * 5, *[stays] * 30, None)
                output = self.clean(0, connection=OtherDatabase(self.db, **options))
                self.assertIn("앞선 자료 5건. 표 전체 37건. 날짜는 2026-12-02부터", output)
                self.assertEqual(self.left(), [stays] * 31 + [None])

    def test_rows_without_a_date_are_reported_and_stay(self) -> None:
        text, compact, unix = (ago(99), ago(1)), ("20260101", "20270101"), (seconds(ago(99)), seconds(ago(1)))
        for none, (old, new) in ((None, text), ("", text), ("0000-00-00 00:00:00", text), ("1900-01-01", text), ("", compact),
                                 (0, unix), (None, unix), ("", unix)):
            with self.subTest(none=none, old=old):
                self.fill(none, none, old, *[new] * 9)
                output = self.clean(0)
                self.assertIn("날짜가 없는 자료 2건은 지우지 않습니다", output)
                self.assertIn("1건을 지웠고", output)
                self.assertEqual(self.left(), [none, none, *[new] * 9])
                self.fill(none, none)  # nobody has left yet
                self.assertIn("날짜가 없는 자료 2건은 지우지 않습니다", self.clean(0))

    def test_dates_that_cannot_be_compared_are_refused(self) -> None:
        texts = ("26/01/02", "2026/01/02", "2026.01.02", "2026-1-2", "2026/1/2", "02-01-2026", "26-01-02", "260102", "31122026",
                 "2026년 1월 2일", "1767279600", PERSON)
        for odd in (*texts, b"2026-01-02", 20260102, 1767279600000, 46024.5, -1):
            with self.subTest(only=odd):
                self.fill(*[odd] * 9)
                self.assertIn("날짜 칸을 비교할 수 없습니다", self.clean(2))
                self.assertEqual(len(self.left()), 9)
        for odd in (*texts, b"2026-01-02", 1767279600):
            for good in (ago(1), ago(1).replace("-", "")):
                with self.subTest(odd=odd, among=good):
                    self.fill(odd, *[good] * 99)
                    self.assertIn(f"[{UNKNOWN}]", self.clean(2))
                    self.assertEqual(len(self.left()), 100)
        self.fill("20260102", *[ago(1)] * 99)
        self.assertIn("형식이 다른 글자가 1건 섞여 있습니다", self.clean(2))
        last = self.entries()[-1]
        self.assertEqual((last["cutoff"], last["expired"], last["no_date"], last["deleted"], last["result"]), (None, None, None, 0, UNKNOWN))


class TestProtections(WithDatabase):
    def test_a_rule_that_would_take_a_large_part_is_refused(self) -> None:
        self.fill(*[ago(99)] * 20, fresh=80)
        self.clean(0)
        self.fill(*[ago(99)] * 21, fresh=79)
        output = self.clean(1)
        self.assertIn(f"[{REFUSED}]", output)
        self.assertIn('다시 실행하세요: --expect "규칙 1" 21\n', output)
        for wrong in ({"expected": {"규칙 1": 20}}, {"expected": {"규칙 1": 100}}, {"max_percent": 20.9}):
            self.clean(1, **wrong)
        self.assertEqual(len(self.left()), 100)
        self.clean(0, expected={"규칙 1": 21})
        self.assertEqual(len(self.left()), 79)
        self.fill(*[ago(99)] * 21, fresh=79)
        self.clean(0, max_percent=21)

    def test_a_number_that_is_wrong_stops_a_small_rule_as_well(self) -> None:
        self.fill(ago(99), fresh=99)
        self.assertIn("--expect에는 2건으로 적혀 있습니다", self.clean(1, expected={"규칙 1": 2}))
        self.assertEqual(len(self.left()), 100)

    def test_a_small_group_in_a_large_table_is_not_a_large_part(self) -> None:
        self.fill(*[ago(99)] * 10, fresh=90)
        self.change("UPDATE members SET status = 'active' WHERE rowid > 11")
        self.clean(0, {"equals": {"status": "withdrawn"}})
        self.assertEqual(len(self.left()), 90)

    def test_a_table_on_hold_is_not_touched_by_any_rule(self) -> None:
        self.fill(ago(99), fresh=99)
        self.fill(ago(99), fresh=99, table="visitors")
        output = self.clean(1, {}, {"table": "main.Members", "hold_ko": "1월 2일 사고를 조사하는 중"}, {"table": "visitors"})
        self.assertEqual(self.results(), [HELD, HELD, DELETED])
        self.assertEqual(output.count("보류한 표: main.Members. 이유: 1월 2일 사고를 조사하는 중"), 2)
        self.assertEqual((len(self.left()), len(self.left("visitors"))), (100, 99))
        self.clean(0, {"keep_days": 100, "hold_ko": "조사하는 중"})  # nothing is expired

    def test_rows_of_other_tables_do_not_go_along_unnoticed(self) -> None:
        self.db.executescript(
            "CREATE TABLE members (email PRIMARY KEY, gone);"
            "CREATE TABLE Orders (number PRIMARY KEY, email REFERENCES Members ON DELETE CASCADE);"
            "CREATE TABLE items (number REFERENCES orders ON DELETE CASCADE, gone);"
            "CREATE TABLE letters (number, email REFERENCES members ON DELETE SET NULL);"
            "CREATE TABLE visits (day REFERENCES days ON DELETE CASCADE); CREATE TABLE days (day PRIMARY KEY)")
        people = [(n, ago(99 if n < 5 else 1)) for n in range(100)]
        self.db.executemany("INSERT INTO members VALUES (?, ?)", people)
        self.db.executemany("INSERT INTO items VALUES (?, ?)", people)
        for table in ("Orders", "letters"):
            self.db.executemany(f"INSERT INTO {table} VALUES (?, ?)", [(n, n) for n in range(100)])
        self.db.commit()
        tables = "members", "Orders", "items", "letters"
        for also in ({}, {"also_deletes": []}, {"also_deletes": ["orders"]}):
            for delete in (True, False):
                with self.subTest(also=also, delete=delete):
                    output = self.clean(1, also, delete=delete)
                    self.assertNotIn("보지 못한", output)
                    self.assertIn("함께 지웁니다(ON DELETE CASCADE 같은 설정): Orders, items. 몇 건인지는", output)
                    self.assertIn('함께 지워도 되면 이 규칙에 이렇게 더하세요: "also_deletes": ["Orders", "items"]\n', output)
                    self.assertEqual([self.count(table) for table in tables], [100] * 4)
        self.assertEqual(self.entries()[-1]["also_deletes"], ["Orders", "items"])
        also = {"also_deletes": ["items", "main.orders"]}
        self.assertIn("보류한 표: items. 이유: 조사하는 중", self.clean(1, also, {"table": "items", "hold_ko": "조사하는 중"}))
        self.assertEqual([self.count(table) for table in tables], [100] * 4)
        self.assertIn("5건을 지웠고", self.clean(0, also))
        self.assertEqual([self.count(table) for table in tables], [95, 95, 95, 100])
        self.assertIn("함께 지웁니다", self.clean(0))  # nothing is expired now, but whoever reads this should know it

    def test_a_table_that_hangs_on_itself(self) -> None:
        self.db.executescript("CREATE TABLE comments (number INTEGER PRIMARY KEY, answers REFERENCES comments ON DELETE CASCADE, gone);"
                              f"INSERT INTO comments VALUES (1, NULL, '{ago(99)}'), (2, 1, '{ago(1)}'), (3, 2, '{ago(1)}')")
        self.assertIn('"also_deletes": ["comments"]', self.clean(1, {"table": "comments"}, max_percent=100))
        self.assertEqual(self.count("comments"), 3)

    def test_other_databases_are_asked_in_their_own_language(self) -> None:
        orders, view = {"children": {"members": ["orders"]}}, {"more": ("members",)}
        for kind, options, also, code, told, blind in (
            ("mysql", {}, None, 0, "", False), ("mysql", orders, None, 1, "orders", False), ("mysql", orders, ["orders"], 0, "orders", False),
            ("postgres", {}, None, 0, "", False), ("postgres", orders, None, 1, "orders", False), ("postgres", orders, ["orders"], 0, "orders", False),
            ("postgres", {}, ["orders"], 0, "", False),  # the database knows better
            # Where more may go than the database shows, the rule has to say it
            ("unknown", {}, None, 1, "", True), ("unknown", {}, [], 0, "", False), ("unknown", {}, ["orders"], 0, "orders", False),
            ("mysql", {"hides": True}, None, 1, "", True), ("mysql", {"hides": True}, [], 0, "", False), ("mysql", {"hides": "main"}, None, 1, "", True),
            ("mysql", {"hides": "crm"}, None, 0, "", False), ("mysql", {"more": "error"}, None, 1, "", True),
            *((kind, *case) for kind in ("mysql", "postgres") for case in (
                (view, None, 1, "", True), (view, [], 0, "", False), (view, ["orders"], 0, "orders", False),
                (view | orders, None, 1, "orders", True), (view | orders, [], 1, "orders", False), (view | orders, ["cart"], 1, "cart, orders", False),
                (view | orders, ["cart", "orders"], 0, "cart, orders", False), (orders | {"more": ("orders",)}, None, 1, "orders", True))),
        ):
            with self.subTest(kind=kind, options=options, also=also):
                self.fill(ago(99), fresh=99)
                other = OtherDatabase(self.db, kind, **options)
                output = self.clean(code, {"table": "main.Members", "also_deletes": also}, connection=other)
                self.assertEqual(len(self.left()), 99 + code)
                self.assertEqual(re.findall(r"CASCADE 같은 설정\): (.*?)\. 몇 건", output), [told] if told else [])
                self.assertEqual("보지 못한 다른 표에서도" in output, blind)
                self.assertEqual(re.findall('"also_deletes": (.*)', output), [json.dumps(told.split(", ") if told else [])] if code else [])
                # The level of isolation counts from the next transaction on
                start = other.seen.index("SET time_zone = '+09:00'") if kind == "mysql" else 0
                self.assertEqual(other.seen[start + 1:start + 3] if kind == "mysql" else [sql for sql in other.seen if "SET " in sql],
                                 ["SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED", "ROLLBACK"] if kind == "mysql" else [])

    def test_a_trigger_can_delete_what_no_foreign_key_shows(self) -> None:
        for event, body, asks in (("AFTER DELETE", "DELETE FROM orders WHERE number = OLD.email", True), ("AFTER UPDATE", "SELECT 1", False)):
            with self.subTest(event=event):
                self.fill(ago(99), fresh=99)
                self.db.executescript("DROP TABLE IF EXISTS orders; CREATE TABLE orders (number); INSERT INTO orders SELECT email FROM members;"
                                      f"CREATE TRIGGER t {event} ON Members BEGIN {body}; END")
                output = self.clean(int(asks))
                for words in ("트리거(DB가 저절로 하는 동작)", "함께 지워도 되는 표가 있으면 이 규칙에 적고"):
                    self.assertEqual(words in output, asks)
                self.assertEqual((len(self.left()), self.count("orders")), (99 + asks, 100))
                self.clean(0, {"also_deletes": []})
                self.assertNotIn("보지 못한", self.clean(0))  # nothing is expired any more
        self.change("ATTACH ':memory:' AS crm", "CREATE TABLE crm.members (email, gone)", f"INSERT INTO crm.members VALUES ('a', '{ago(99)}')")
        self.assertIn("보지 못한 다른 표에서도", self.clean(1, {"table": "crm.members"}, max_percent=100))

    def test_a_hold_counts_as_well_where_only_the_rule_knows_what_goes_along(self) -> None:
        self.fill(ago(99), fresh=99)
        self.fill(fresh=1, table="orders")
        rules = {"also_deletes": ["shop.Orders"]}, {"table": "orders", "hold_ko": "조사하는 중"}
        self.assertIn("보류한 표: orders", self.clean(1, *rules, connection=OtherDatabase(self.db, "unknown")))
        self.assertEqual(len(self.left()), 100)

    def test_rows_that_are_hidden_from_the_account(self) -> None:
        self.fill(ago(99), fresh=99)
        output = self.clean(2, connection=OtherDatabase(self.db, "postgres", hides=True))
        self.assertIn("이 계정에는 이 표의 자료가 다 보이지 않습니다", output)
        self.assertEqual((len(self.left()), self.results()), (100, [UNKNOWN]))

    def test_a_number_is_not_the_same_as_a_text(self) -> None:
        for stored, wanted in ((0, "withdrawn"), ("active", 0), ("active", False), ("7 days", 7)):
            with self.subTest(stored=stored, wanted=wanted):
                self.fill(*[ago(99)] * 10, fresh=90)
                self.db.execute("UPDATE members SET status = ? WHERE rowid > 5", (stored,))
                self.db.commit()
                output = self.clean(2, {"equals": {"gone": ago(99), "status": wanted}}, connection=OtherDatabase(self.db, as_dict=True))
                self.assertIn("equals에 적은 status의 값이 표에 든 값과 다릅니다", output)
                self.assertEqual(len(self.left()), 100)
        for found, wanted in ((1, 1), (True, 1), (1, True), (b"\x01", 1), (b"\x01", "1"), ("1", 1), (1, "1"), ("Left", "left"), ("left ", "left"),
                              (decimal.Decimal("1.00"), 1), (True, "true"), (uuid.UUID(int=10), str(uuid.UUID(int=10)).upper())):
            self.assertTrue(rc._same(found, wanted), (found, wanted))

    def test_a_step_that_fails_is_undone_and_the_other_rules_go_on(self) -> None:
        self.fill(ago(99), fresh=99, table="visitors")
        self.db.executescript("CREATE TABLE members (email PRIMARY KEY, gone); CREATE TABLE orders (email REFERENCES members (email))")
        members = [(f"{n}-{PERSON}", ago(200 - n)) for n in range(30)] + [(f"new-{n}", ago(1)) for n in range(200)]
        self.db.executemany("INSERT INTO members VALUES (?, ?)", members)
        self.db.execute("INSERT INTO orders VALUES (?)", (f"15-{PERSON}",))
        self.db.commit()
        with mock.patch.object(rc, "BATCH", 10):
            output = self.clean(1, {}, {"table": "visitors"})
        self.assertIn("10건을 지웠고, 다시 세어 보니 20건이 남았습니다. 오류가 난 묶음은 되돌렸습니다(IntegrityError)", output)
        self.assertEqual(self.left(), [ago(200 - n) for n in range(10, 30)] + [ago(1)] * 200)
        self.assertEqual([(e["expired"], e["deleted"], e["result"]) for e in self.entries()],
                         [(30, None, STARTED), (30, 10, LEFT), (1, None, STARTED), (1, 1, DELETED)])

    def test_names_that_need_quotes(self) -> None:
        for kind in (None, "mysql", "postgres"):
            with self.subTest(kind=kind):
                self.fill(ago(99), fresh=99, table="`order`")
                self.change("ALTER TABLE `order` RENAME COLUMN status TO `group`")
                rule = {"table": "main.order", "date_column": "gone", "equals": {"group": "withdrawn"}}
                self.clean(0, rule, connection=kind and OtherDatabase(self.db, kind))
                self.assertEqual(len(self.left("`order`")), 99)

    def test_wrong_names_do_not_stop_the_other_rules(self) -> None:
        self.fill(ago(99), fresh=99)
        # A column that does not exist must not be read as a text: in quotes of the wrong kind SQLite does that
        output = self.clean(2, {"date_column": "left_on"}, {"table": "customers"}, {"equals": {"state": "state"}}, {"date_column": "email"}, {})
        self.assertEqual(self.results(), [UNKNOWN] * 4 + [DELETED])
        self.assertEqual(output.count("데이터베이스에서 오류가 났습니다(OperationalError). 칸의 이름"), 2)
        self.assertEqual(output.count("customers 표를 열 수 없습니다."), 1)
        for kind in ("mysql", "postgres"):  # PostgreSQL gives no answer after an error before the transaction ends
            with self.subTest(kind=kind):
                self.fill(ago(99), fresh=99)
                self.proof.unlink()
                output = self.clean(2, {"table": "customers"}, {}, connection=OtherDatabase(self.db, kind))
                self.assertEqual(output.count("customers 표를 열 수 없습니다."), 1)
                self.assertEqual(self.results(), [UNKNOWN, DELETED])
                db = rc._Database(OtherDatabase(self.db, kind), "%s")
                with self.assertRaises(sqlite3.OperationalError):
                    db.fetch("SELECT nothing")
                self.assertEqual((db.opens("members"), db.opens("customers")), (True, False))

    def test_what_the_database_says_about_a_person_is_not_repeated(self) -> None:
        self.fill(ago(99), fresh=99)
        self.change(f"CREATE TRIGGER t BEFORE DELETE ON members BEGIN SELECT RAISE(ABORT, '{PERSON} is still needed'); END")
        self.assertIn("0건을 지웠고, 다시 세어 보니 1건이 남았습니다", self.clean(1, {"also_deletes": []}))

    def test_rows_that_stay_without_an_error(self) -> None:
        self.fill(ago(99), fresh=99)
        self.change("CREATE TRIGGER t BEFORE DELETE ON members BEGIN SELECT RAISE(IGNORE); END")
        self.assertIn("그사이 새로 들어왔거나 지울 권한이 없을 수 있습니다", self.clean(1, {"also_deletes": []}))
        self.assertEqual(self.results(), [LEFT])

    def test_the_record_is_written_before_the_first_row_goes(self) -> None:
        class Watched(sqlite3.Connection):
            """Reads the proof file whenever rows are about to go for good."""
            proof, seen = self.proof, []

            def commit(self) -> None:
                self.seen.append(self.proof.read_text(encoding="utf-8") if self.proof.exists() else "")
                super().commit()

        with contextlib.closing(sqlite3.connect(":memory:", factory=Watched)) as self.db:
            self.fill(ago(99), fresh=99)
            self.clean(0)
            self.assertEqual([json.loads(line)["result"] for line in Watched.seen[-1].splitlines()], [STARTED])
            self.assertEqual(len(Watched.seen), 2)  # fill() and one step
            full = OSError(28, "no space left")  # a full disk shows itself in fsync() at the latest
            for errors in ([full] * 9, [full, *[None] * 9]):
                self.fill(ago(99), fresh=99)
                with self.subTest(errors=errors), mock.patch.object(rc.os, "fsync", side_effect=errors), self.assertRaises(OSError):
                    self.clean(0, {}, {})
                self.assertEqual(len(self.left()), 100)

    def test_a_connection_that_breaks_and_a_person_who_stops_it(self) -> None:
        for error in (sqlite3.OperationalError, KeyboardInterrupt):
            with self.subTest(error=error), mock.patch.object(rc, "BATCH", 1):
                self.fill(ago(99), ago(98), ago(97), fresh=97)
                self.proof.unlink(missing_ok=True)
                other = OtherDatabase(self.db, "postgres")
                broken = mock.Mock(side_effect=sqlite3.OperationalError(PERSON))

                def commit(steps: Iterator[int] = itertools.count(1)) -> None:
                    if next(steps) == 2:
                        other.rollback = broken
                        raise error(PERSON)
                other.commit = commit
                if error is KeyboardInterrupt:
                    with self.assertRaises(KeyboardInterrupt):
                        self.clean(2, {}, {}, connection=other)
                else:
                    self.assertIn("일부는 지워졌을 수 있습니다", self.clean(2, connection=other))
                self.assertEqual([(e["expired"], e["deleted"], e["result"]) for e in self.entries()], [(3, None, STARTED), (3, None, UNKNOWN)])

    def test_wrong_use_is_refused_before_anything_happens(self) -> None:
        self.fill(ago(99), fresh=99)
        for options in ({"expected": {"규칙": 1}}, {"placeholder": ":1"}, *({"max_percent": number} for number in (0, 101, float("nan")))):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.clean(0, **options)
        with self.assertRaises(ValueError):
            rc.run(self.db, [Rule(**GOOD)], delete=True, today=TODAY)  # without a proof file
        self.db.execute("INSERT INTO members VALUES ('new', NULL, 'active')")  # the program of the shop is not ready yet
        for delete in (False, True):
            with self.assertRaisesRegex(ValueError, "저장"):
                self.clean(0, delete=delete)
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(len(self.left()), 101)


class TestSettings(unittest.TestCase):
    def read(self, text: str | bytes) -> list[Rule]:
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "retention.json"
            path.write_bytes(text if isinstance(text, bytes) else text.encode())
            return read_rules(path)

    def refused(self, text: str | bytes, expected: str = "") -> None:
        with self.subTest(text=text), self.assertRaises(ValueError) as caught:
            self.read(text)
        self.assertRegex(str(caught.exception), "[가-힣]")
        self.assertIn(expected, str(caught.exception))

    def test_every_rule_of_the_example_is_read_and_fits_its_tables(self) -> None:
        rules = read_rules(EXAMPLE)
        self.assertEqual([rule.keep_days for rule in rules], [30, 2372, 1096, 731])
        with contextlib.closing(sqlite3.connect(":memory:")) as db, contextlib.redirect_stdout(io.StringIO()) as out:
            for rule in rules:
                db.execute(f"CREATE TABLE {rule.table} (number INTEGER PRIMARY KEY, {rule.date_column}, status)")
                db.execute(f"INSERT INTO {rule.table} VALUES (1, '2001-01-01', 'withdrawn')")
            for table in rules[0].also_deletes:
                db.execute(f"CREATE TABLE {table} (member REFERENCES members ON DELETE CASCADE)")
            db.commit()
            self.assertEqual(rc.run(db, rules, today=TODAY), 1)
        self.assertIn(f"규칙 4개: {FOUND} 3, {HELD} 1", out.getvalue())

    def test_names_cannot_smuggle_sql(self) -> None:
        for name in ("members; DROP TABLE members", "members--", "members WHERE 1=1 OR 1", "(SELECT 1)", '"members"', "`members`",
                     "[members]", "members/**/", "a.b.c", "members\n", " members", "", "1members", "ｍembers", "members'", "members%s",
                     "members?"):
            for change in ({"table": name}, {"date_column": name}, {"equals": {name: "x"}}):
                self.refused(json.dumps({"rules": [GOOD | change]}), "rules 1번째")
                with self.assertRaises(ValueError):  # and not only in the file
                    Rule(**GOOD | change)
        for change in ({"date_column": "shop.gone"}, {"table": 7}, {"table": None}, {"date_column": ["gone"]}):
            self.refused(json.dumps({"rules": [GOOD | change]}), "이름만")
        for change in ({"table": "shop.members"}, {"table": "회원", "date_column": "탈퇴일_1"}, {"equals": {"ok": True, "_x": 0}},
                       {"hold_ko": None, "equals": None, "also_deletes": None}, {"also_deletes": ["cart_items", "장바구니"]}, {"also_deletes": []}):
            self.assertEqual(self.read(json.dumps({"rules": [GOOD | change]})), [Rule(**GOOD | change)])

    def test_settings_that_are_not_understood_are_refused(self) -> None:
        for key in GOOD:
            self.refused(json.dumps({"rules": [GOOD, {k: v for k, v in GOOD.items() if k != key}]}), "rules 2번째")
        for change in (*({"keep_days": days} for days in (0, -1, "30", 30.0, True, None, 10**9)),
                       *({"equals": test} for test in ({}, {"status": None}, {"status": 1.5}, {"status": ["a"]}, "status", ["status"])),
                       *({"also_deletes": tables} for tables in ("orders", [""], [7], ["a\x1b[2J"], {"orders": 1}, True)),
                       {"keep_day": 30}, {"delete": True}, {"hold_ko": ""}, {"hold_ko": True}, {"name_ko": " "}, {"name_ko": "a\x1b[2J"},
                       {"reason_ko": "a\nb"}):
            self.refused(json.dumps({"rules": [GOOD | change]}), "rules 1번째")
        good = json.dumps(GOOD)
        self.refused(f'{{"rules": [{good[:-1]}, "keep_days": 3000}}]}}', "두 번")
        self.refused(f'{{"rules": [{good}], "rules": [{good}]}}', "두 번")
        self.refused(f'{{"rules": [{good}, {good}]}}', "name_ko가 같은")
        self.refused(f'{{"rules": [\n{good}\n{good}]}}', "3번째 줄")
        for text in ("", "[]", "{}", "7", "null", '{"rules": []}', '{"rules": {}}', '{"rules": [7]}', '{"rules": [[]]}',
                     f'{{"rule": [{good}]}}', f'{{"rules": [{good}], "proof": "x"}}', f"[{good}]", b'{"rules": "\xb0\xa1"}',
                     json.dumps({"rules": [GOOD]}).encode("utf-16")):
            self.refused(text)
        self.assertEqual(self.read(b"\xef\xbb\xbf" + json.dumps({"rules": [GOOD]}).encode()), [Rule(**GOOD)])


class TestCommandLine(WithDatabase):
    def setUp(self) -> None:
        super().setUp()
        self.file, self.settings = self.folder / "shop #1%20.db", self.folder / "retention.json"
        self.settings.write_text(json.dumps({"rules": [GOOD]}), encoding="utf-8")
        self.db = sqlite3.connect(self.file)
        self.addCleanup(self.db.close)
        self.fill("2001-01-01", "2001-01-02", *["2999-01-01"] * 98)  # the command line always uses the real date
        self.proof = self.folder / "retention-proof.jsonl"

    def call(self, code: int, *argv: object) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                found = rc.main([str(arg) for arg in argv])
            except SystemExit as exc:  # argparse
                found = exc.code
        self.assertEqual(found, code, out.getvalue())
        self.assertNotIn(PERSON, out.getvalue())
        return out.getvalue()

    def test_count_then_delete(self) -> None:
        self.assertIn(f"[{FOUND}] 탈퇴한 회원", self.call(1, self.file, self.settings))
        self.assertFalse(self.proof.exists())
        self.assertIn(str(self.proof.resolve()), self.call(0, self.file, self.settings, "--delete"))
        self.assertEqual(len(self.left()), 98)
        self.call(0, self.file, self.settings, "--delete", "--proof", self.folder / "other.jsonl")
        self.assertEqual(self.results(), [DELETED])
        self.assertEqual(len((self.folder / "other.jsonl").read_text(encoding="utf-8").splitlines()), 1)

    def test_deleted_rows_are_overwritten_in_the_file(self) -> None:
        self.fill("1999-01-01", *["2999-01-01"] * 20)  # SQLite moves the rows of a larger table, and that leaves old copies
        old = f"0-{PERSON}1999".encode()
        self.assertIn(old, self.file.read_bytes())
        self.assertIn("VACUUM", self.call(0, self.file, self.settings, "--delete"))
        self.assertNotIn(old, self.file.read_bytes())

    def test_orders_keep_their_member(self) -> None:
        self.db.executescript("DROP TABLE members; CREATE TABLE members (email PRIMARY KEY, gone);"
                              "CREATE TABLE orders (email REFERENCES members (email));"
                              "INSERT INTO members VALUES ('a', '2001-01-01'), ('b', '2999-01-01'), ('c', '2999-01-01'),"
                              " ('d', '2999-01-01'), ('e', '2999-01-01'); INSERT INTO orders VALUES ('a')")
        self.assertIn(f"[{LEFT}]", self.call(1, self.file, self.settings, "--delete"))
        self.assertEqual(len(self.left()), 5)

    def test_a_file_that_another_program_keeps_locked(self) -> None:
        self.db.executescript("DROP TABLE members; CREATE TABLE members (email PRIMARY KEY, gone);"
                              "CREATE TABLE orders (email REFERENCES members (email)); INSERT INTO orders VALUES ('a')")
        with contextlib.closing(sqlite3.connect(self.file, timeout=0)) as busy:
            self.db.execute("BEGIN EXCLUSIVE")  # a backup or an import
            db = rc._Database(busy, "?")
            self.assertFalse(db.opens("members"))
            self.db.rollback()
            self.assertTrue(db.opens("members"))
            self.assertIs(db.kind, rc.SQLITE)  # an unknown kind would delete members to whom orders still point
            self.assertEqual(db.fetch("PRAGMA foreign_keys"), [(1,)])

    def test_expected_numbers(self) -> None:
        self.fill("2001-01-01", "2001-01-02")
        command = self.file, self.settings, "--delete"
        self.assertIn('--expect "탈퇴한 회원" 2', self.call(1, *command))
        for wrong in ("1", "3"):
            self.call(1, *command, "--expect", "탈퇴한 회원", wrong)
        for wrong in (("회원", "2"), ("탈퇴한 회원", "-2"), ("탈퇴한 회원", "x"), ("탈퇴한 회원",)):
            self.call(2, *command, "--expect", *wrong)
        self.assertEqual(len(self.left()), 2)
        self.call(0, *command, "--expect", "탈퇴한 회원", "2")
        self.assertEqual(self.left(), [])

    def test_what_cannot_be_opened(self) -> None:
        missing = self.folder / "missing.db"
        self.assertIn("데이터베이스 파일이 없습니다", self.call(2, missing, self.settings, "--delete"))
        self.assertFalse(missing.exists())
        self.assertIn("설정 파일을 읽을 수 없습니다", self.call(2, self.file, missing))
        missing.write_bytes(b"this is not a database" * 100)
        text = self.call(2, missing, self.settings, "--delete")
        self.assertIn("DatabaseError", text)
        self.assertIn("SQLite가 아닌 파일", text)
        self.assertIn("증빙 파일에 먼저 적지 못하면 지우지 않습니다", self.call(2, self.file, self.settings, "--delete", "--proof", self.folder))
        for options in (["--del"], ["--delete", "--max-percent", "x"], ["--delete", "--max-percent", "nan"]):
            self.call(2, self.file, self.settings, *options)
        self.call(2, self.file)
        self.assertEqual(len(self.left()), 100)

    def test_somebody_presses_ctrl_c(self) -> None:
        with mock.patch.object(rc, "clean", side_effect=KeyboardInterrupt):
            self.assertIn("중간에 멈췄습니다", self.call(2, self.file, self.settings, "--delete"))

    def test_the_lines_for_another_database_in_the_header(self) -> None:
        script = re.search(r"\n    (import os, .*?)\n\n", rc.__doc__, re.DOTALL)[1].replace("\n    ", "\n")
        driver = types.SimpleNamespace(connect=mock.Mock(return_value=OtherDatabase(self.db)))
        with (mock.patch.dict(sys.modules, {"pymysql": driver}), mock.patch.dict("os.environ", {"DB_PASSWORD": "invented"}),
              mock.patch.object(sys, "argv", ["cleanup_shop.py", str(self.settings), "--delete"]),
              contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop):
            exec(script, {})
        self.assertEqual(stop.exception.code, 0, out.getvalue())
        self.assertEqual(self.results(), [DELETED])


if __name__ == "__main__":
    unittest.main()
