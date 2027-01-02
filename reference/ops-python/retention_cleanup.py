"""Deletes rows that were kept long enough from your own database and leaves a record of it (Python 3.11+ stdlib).

What it does: the settings say for every table how many days a row may stay, and why. Without --delete the tool only
counts. With --delete it removes the expired rows in small steps, counts again, and writes into a proof file what it
did (time, rule, table, cut-off date, numbers, result). The first line is there before the first row goes: what
cannot be recorded is not deleted. The tool never shows or stores who was in a row.

WHY: members who left years ago, customers of a closed shop, people who once applied for a job: nobody needed them
any more, and all of them were in the list that was stolen. What is gone cannot leak.

    python retention_cleanup.py shop.db retention.json              (counts, changes nothing)
    python retention_cleanup.py shop.db retention.json --delete     (every day, for example at night)

It refuses a rule
- that would take more than 20 % of its table, because then the column or the period is often wrong. The first
  clean-up after years stops there as well: look at some of the rows, and add the --expect that it prints.
- if rows of other tables would go along (ON DELETE CASCADE), for example the orders of a member, which must stay for
  years. If they may go too, name these tables in "also_deletes". It asks for the same when more may go than it can
  see, because the rule names a view or the table has a trigger for DELETE.

Settings: templates/sme-ops/retention.example.json. The command line opens an SQLite file. For MySQL, MariaDB or
PostgreSQL save these lines beside this file, for example as cleanup_shop.py, and run
"python cleanup_shop.py retention.json". Use the driver of your own program, and a new connection:

    import os, sys, pymysql, retention_cleanup
    db = pymysql.connect(host="127.0.0.1", user="cleanup", password=os.environ["DB_PASSWORD"], database="shop")
    sys.exit(retention_cleanup.main(connection=db, placeholder="%s"))

With psycopg it is psycopg.connect, and dbname instead of database. The account needs SELECT and DELETE on the tables
of the settings, and one right more: in MySQL "GRANT REFERENCES ON shop.*", or it cannot see which tables hang on
another one, and the tool asks you; in PostgreSQL BYPASSRLS if row level security is on, or rows are hidden from it, and
the tool stops. Names are quoted, so a table may be called order. PostgreSQL wants them exact: "createdAt".
Tried with MySQL 8.0 and PostgreSQL 17. MariaDB was tried with an older version of this file, SQL Server never. A MySQL
server with the old setting binlog_format=STATEMENT refuses every step, and nothing is deleted.

Dates: DATE and DATETIME columns, Unix seconds, and text like 2027-01-31 (also with a time) or 20270131. Anything
else is refused, because 26/01/02 and 01.02.2026 sort wrongly as text. With keep_days 30 a row of January 1 stays
until the end of January 31 in Korea. Text that names another time zone (...Z) stays one day longer. A time without
a zone counts as Korean time: if it is UTC, like CURRENT_TIMESTAMP in SQLite and the dates of many Node programs, add
1 to keep_days. Rows without a date, or with one before 1980 such as 0000-00-00, are counted and never deleted.

Exit code: 0 = nothing was expired or all of it was deleted, 1 = expired rows are still there (only counted, on
hold, refused, or an error), 2 = something could not be checked.

Honest limit: it deletes whole rows of a database and nothing else. Backups, copies, exported files and mail still
hold the same people, and so do the files and logs of the database until it writes over them (SQLite: VACUUM, which
this tool does not run, because it can give rows new numbers). The proof file protects nobody, and whoever can write
into its folder can change it: keep a copy elsewhere, and let a second person look into the tables. The tool does not
know the law, it believes the settings. In MySQL an account without the right TRIGGER does not see a trigger: count once
with an account that has all rights on the database. An order with nothing but the number of its member no longer says
who bought. Without an index on the date column every step reads the whole table.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import json
import os
import pathlib
import re
import sqlite3
import sys
from dataclasses import dataclass
from typing import Any, Callable, Iterator, NamedTuple

KOREA = datetime.timezone(datetime.timedelta(hours=9))
# Programs write 0000-00-00, 1900-01-01 or 0 for "no date". Seconds after 2100 are milliseconds
FIRST, LAST = datetime.date(1980, 1, 1), datetime.date(2100, 1, 1)
BATCH = 1000  # rows in one transaction, so that the shop never waits long for the table
# Run every day, a rule of 30 days takes about 3 % at a time, a rule of 5 years far less. More than 20 % is the first
# clean-up after years, or a wrong column, a wrong period or a wrong clock
MAX_PERCENT = 20

NOTHING, FOUND, STARTED, DELETED = "지울 것 없음", "지울 것 있음", "지우기 시작", "모두 지움"
HELD, REFUSED, LEFT, UNKNOWN = "보류", "지우지 않음", "남아 있음", "확인 못함"
EXIT = {NOTHING: 0, DELETED: 0, FOUND: 1, HELD: 1, REFUSED: 1, LEFT: 1, UNKNOWN: 2}


class Kind(NamedTuple):
    """What is different from database to database."""
    cascade: str = ""  # which tables lose rows when rows of this table go (ON DELETE CASCADE)?
    unseen: str = ""  # can more go than that? The question gets the schema, or NULL, and the table
    quote: str = ""  # around a name
    prepare: tuple[str, ...] = ()
    hidden: str = ""  # does this account see only some rows of this table?


KINDS = (
    # PostgreSQL. A view has a rule, a foreign table (f) is in another database, and 8 is the bit for DELETE. Row level
    # security hides rows without an error
    Kind("SELECT DISTINCT child.relname FROM pg_constraint k JOIN pg_class child ON child.oid = k.conrelid "
         "JOIN pg_class parent ON parent.oid = k.confrelid WHERE k.confdeltype = 'c' AND lower(parent.relname) = ?",
         "SELECT COUNT(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
         "WHERE n.nspname = COALESCE(?, n.nspname) AND lower(c.relname) = ? AND (c.relhasrules OR c.relkind = 'f' OR EXISTS "
         "(SELECT * FROM pg_trigger WHERE tgrelid = c.oid AND NOT tgisinternal AND tgtype & 8 <> 0))",
         '"', hidden="SELECT row_security_active(?)"),
    # SQLite. Without foreign_keys it leaves orders behind that belong to nobody. secure_delete overwrites deleted rows
    Kind("SELECT DISTINCT m.name FROM sqlite_master m JOIN pragma_foreign_key_list(m.name) f "
         "WHERE f.on_delete = 'CASCADE' AND lower(f.\"table\") = ?",
         "SELECT lower(COALESCE(?, 'main')) <> 'main' OR EXISTS (SELECT * FROM sqlite_master "
         "WHERE type = 'trigger' AND lower(tbl_name) = ? AND instr(upper(sql), 'DELETE'))",
         "`", ("PRAGMA foreign_keys = ON", "PRAGMA secure_delete = ON")),
    # MySQL and MariaDB. An account with rights on single tables does not see every foreign key. TIMESTAMP columns answer
    # in this time zone. With the usual level of isolation a step without an index locks the whole table, and orders that
    # come in at the same moment fail
    Kind("SELECT DISTINCT table_name FROM information_schema.referential_constraints "
         "WHERE delete_rule = 'CASCADE' AND lower(referenced_table_name) = ?",
         "SELECT NOT EXISTS (SELECT * FROM (SELECT grantee, privilege_type FROM information_schema.user_privileges UNION ALL "
         "SELECT grantee, privilege_type FROM information_schema.schema_privileges "
         "WHERE COALESCE(?, DATABASE()) LIKE table_schema) wide WHERE privilege_type IN ('SELECT', 'DELETE', 'REFERENCES') "
         "AND grantee = CONCAT('''', REPLACE(CURRENT_USER(), '@', '''@'''), '''')) OR EXISTS ("
         "SELECT * FROM (SELECT table_name AS name FROM information_schema.views UNION ALL SELECT event_object_table "
         "FROM information_schema.triggers WHERE event_manipulation = 'DELETE') more WHERE lower(name) = ?)",
         "`", ("SET time_zone = '+09:00'", "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")),
)
SQLITE = KINDS[1]


def _need(ok: object, message: str) -> None:
    if not ok:
        raise ValueError(message)


@dataclass(frozen=True)
class Rule:
    """One rule of the settings. A database takes values separately but no names, so only plain names are accepted."""
    name_ko: str
    table: str
    date_column: str
    keep_days: int
    reason_ko: str  # the law, or your own decision
    equals: dict[str, str | int] | None = None  # only rows where these columns have these values
    hold_ko: str | None = None  # why nothing may be deleted from this table now
    also_deletes: list[str] | None = None  # other tables that may lose rows along with this one

    def __post_init__(self) -> None:
        for key, text in (("name_ko", self.name_ko), ("reason_ko", self.reason_ko), ("hold_ko", self.hold_ko)):
            _need(isinstance(text, str) and text.strip() and text.isprintable() or key == "hold_ko" and text is None,
                  f"{key}에 글을 한 줄로 쓰세요.")
        name = "[A-Za-z_가-힣][A-Za-z0-9_가-힣]*"
        for key, text, allowed in (("table", self.table, rf"{name}(\.{name})?"), ("date_column", self.date_column, name)):
            _need(isinstance(text, str) and re.fullmatch(allowed, text), f"{key}에 이름만 쓰세요. 영문, 한글, 숫자, 밑줄(_)만 됩니다.")
        _need(type(self.keep_days) is int and 1 <= self.keep_days <= 36500, "keep_days에 보관할 날수를 1 이상의 숫자로 쓰세요.")
        _need(self.equals is None or isinstance(self.equals, dict) and self.equals and all(
            re.fullmatch(name, key) and isinstance(value, (str, int)) for key, value in self.equals.items()),
            'equals에는 {"status": "withdrawn"}처럼 칸 이름과 값을 쓰세요. 조건이 없으면 equals를 지우세요.')
        _need(self.also_deletes is None or isinstance(self.also_deletes, list) and all(
            isinstance(table, str) and table.strip() and table.isprintable() for table in self.also_deletes),
            'also_deletes에는 ["cart_items"]처럼 함께 지워져도 되는 표의 이름을 쓰세요.')


def read_rules(path: str | pathlib.Path) -> list[Rule]:
    """Raises ValueError, in Korean, for everything that is not understood."""
    def once(pairs: list[tuple[str, object]]) -> dict:
        _need(len(dict(pairs)) == len(pairs), "한 괄호 안에 같은 항목이 두 번 있습니다. 하나만 남기세요.")
        return dict(pairs)

    try:
        settings = json.loads(pathlib.Path(path).read_text(encoding="utf-8-sig"), object_pairs_hook=once)
    except (OSError, UnicodeDecodeError):
        raise ValueError("설정 파일을 읽을 수 없습니다. 경로와 이름을 확인하고, UTF-8 형식으로 저장하세요.") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"설정 파일의 {exc.lineno}번째 줄과 바로 윗줄에서 쉼표, 따옴표, 괄호를 확인하세요.") from None
    entries = settings["rules"] if isinstance(settings, dict) and settings.keys() == {"rules"} else None
    _need(isinstance(entries, list) and entries, '설정 파일을 {"rules": [ ... ]}로 쓰고 규칙을 하나 이상 넣으세요.')
    rules, names = [], list(Rule.__dataclass_fields__)
    for number, entry in enumerate(entries, 1):
        try:
            _need(isinstance(entry, dict) and set(names[:5]) <= entry.keys() <= set(names),
                  f"{', '.join(names[:5])}는 모두 있어야 하고, 그 밖에는 {', '.join(names[5:])}만 쓸 수 있습니다.")
            rules.append(Rule(**entry))
        except ValueError as exc:
            raise ValueError(f"rules {number}번째: {exc}") from None
    _need(len({rule.name_ko for rule in rules}) == len(rules), "name_ko가 같은 규칙이 있습니다. 서로 다르게 쓰세요.")
    return rules


class Unclear(Exception):
    """The rows of a table cannot be counted safely. The text never repeats a value from it."""


def _written(day: datetime.date, like: object) -> object:
    """The start of this day in Korea, written like the values of the date column."""
    midnight = datetime.datetime.combine(day, datetime.time(), KOREA)
    if isinstance(like, str):
        return day.strftime("%Y-%m-%d" if "-" in like else "%Y%m%d")
    if isinstance(like, datetime.datetime):
        return midnight if like.tzinfo else midnight.replace(tzinfo=None)
    return day if isinstance(like, datetime.date) else int(midnight.timestamp())


def _day(value: object) -> str:
    """The day in Korea of a value from the date column, like 2027-01-31."""
    if type(value) in (int, float) and _written(FIRST, 0) <= value < _written(LAST, 0):
        value = datetime.datetime.fromtimestamp(value, KOREA)
    if isinstance(value, datetime.datetime) and value.tzinfo:
        with contextlib.suppress(OverflowError):  # the last evening of the year 9999, which stands for "never"
            value = value.astimezone(KOREA)
    text = value.isoformat() if isinstance(value, datetime.date) else value if isinstance(value, str) else ""
    found = (re.match("([0-9]{4})-([0-9]{2})-([0-9]{2})(?![0-9])", text)
             or re.fullmatch("([0-9]{4})([01][0-9])([0-3][0-9])(?:[0-9]{6})?", text))
    if not found:
        raise Unclear("날짜 칸을 비교할 수 없습니다. 2027-01-31이나 20270131처럼 쓴 글자, 날짜 형식의 칸, Unix 초(1970년부터 센 초)만 됩니다.")
    return "-".join(found.groups())


def _same(found: object, wanted: str | int) -> bool:
    """MySQL turns text into a number to compare the two: "active" is then equal to 0, and 0 to "withdrawn"."""
    if isinstance(found, bytes):  # a BIT(1) column
        found = int.from_bytes(found, "big")
    return isinstance(found, str) and isinstance(wanted, str) or found == wanted or str(found).lower() == str(wanted).lower()


def _plain(row: Any) -> tuple:
    return tuple(row.values() if isinstance(row, dict) else row)  # some programs use a cursor that returns dicts


def _bare(table: str) -> str:
    """members, Members and shop.members may be one and the same table."""
    return table.lower().split(".")[-1]


class _Database:
    """An open connection. Every database understands only the first question of its own kind."""

    def __init__(self, connection: Any, placeholder: str) -> None:
        self.connection, self.placeholder, self.kind = connection, placeholder, Kind()
        if isinstance(connection, sqlite3.Connection):  # no question: it fails while another program locks the file
            self.kind = SQLITE
            for statement in SQLITE.prepare:
                self.execute(statement).close()
            return
        for kind in KINDS:
            with contextlib.suppress(Exception):
                self.fetch(kind.cascade, "")
                for statement in kind.prepare:
                    self.execute(statement).close()
                self.kind = kind
            self.undo()  # PostgreSQL does not go on after an error without this, and a new isolation starts here
            if self.kind is kind:
                break

    def execute(self, sql: str, *values: object) -> Any:
        cursor = self.connection.cursor()
        cursor.execute(sql.replace("?", self.placeholder), values)
        return cursor

    def fetch(self, sql: str, *values: object) -> list[tuple]:
        with contextlib.closing(self.execute(sql, *values)) as cursor:
            return [_plain(row) for row in cursor.fetchall()]

    def undo(self) -> None:
        with contextlib.suppress(Exception):
            self.connection.rollback()

    def name(self, text: str) -> str:
        return ".".join(f"{self.kind.quote}{part}{self.kind.quote}" for part in text.split("."))

    def opens(self, table: str) -> bool:
        self.undo()  # PostgreSQL gives no answer after an error
        with contextlib.suppress(Exception):
            self.fetch(f"SELECT 1 FROM {self.name(table)} WHERE 1 = 0")  # sql-ok: Rule has checked the name
            return True
        return False

    def along(self, table: str) -> tuple[list[str], bool]:
        """The tables that lose rows when rows of this one go, also from table to table. And can there be more?"""
        found: set[str] = set()
        todo, unseen = {table}, not self.kind.cascade
        while todo and self.kind.cascade:
            name = todo.pop()
            new = {child for child, in self.fetch(self.kind.cascade, _bare(name))} - found
            found |= new
            todo |= new
            unseen = unseen or self.unseen(name)
        return sorted(found), unseen

    def unseen(self, table: str) -> bool:
        with contextlib.suppress(Exception):
            return bool(self.fetch(self.kind.unseen, table.rpartition(".")[0] or None, _bare(table))[0][0])
        return True  # a question that fails is no good sign


class _Rows:
    """Rows of one table. Every test, for example ("status =", "withdrawn"), leaves fewer of them."""

    def __init__(self, db: _Database, table: str) -> None:
        self.db, self.table, self.tests = db, db.name(table), []

    def sql(self, what: str, *more: tuple[str, object], order: str = "") -> tuple:
        tests = [*self.tests, *more]
        where = " WHERE " * bool(tests) + " AND ".join(f"{test} ?" for test, _ in tests)
        # sql-ok: Rule has checked the names, and the values go separately
        return f"{what} FROM {self.table}{where}{order and ' ORDER BY ' + order}", *(value for _, value in tests)

    def ask(self, what: str, *more: tuple[str, object]) -> tuple:
        return self.db.fetch(*self.sql(f"SELECT {what}", *more))[0]

    def delete(self, column: str) -> Iterator[int]:
        """In steps up to the date of every BATCH-th row: databases do not agree on how to delete "the first 1000".

        Gives the number of rows after every step that is done, or -1 if the driver does not know it.
        """
        dates = []
        with contextlib.closing(self.db.execute(*self.sql(f"SELECT {column}", order=column))) as cursor:
            while rows := cursor.fetchmany(BATCH):
                dates.append(_plain(rows[-1])[0])
        steps = [[(f"{column} <=", date)] for date in dict.fromkeys(dates)]  # many rows can have the same date
        for step in [*steps[:-1], []]:  # the last step takes everything that is left
            with contextlib.closing(self.db.execute(*self.sql("DELETE", *step))) as cursor:
                gone = cursor.rowcount
            self.db.connection.commit()
            yield gone


def _count(rows: _Rows, rule: Rule, entry: dict, cutoff: datetime.date) -> tuple[int, list[str]]:
    """Leave only the expired rows. Returns the number of rows in the whole table and the lines for the screen."""
    db, column, equals = rows.db, rows.db.name(rule.date_column), (rule.equals or {}).items()
    if db.kind.hidden and db.fetch(db.kind.hidden, rows.table)[0][0]:
        raise Unclear("이 계정에는 이 표의 자료가 다 보이지 않습니다(행 단위 보안, RLS). "
                      "개발자에게 모든 자료가 보이는 계정(BYPASSRLS)으로 바꿔 달라고 하세요.")
    total, = rows.ask("COUNT(*)")
    rows.tests += [(f"{db.name(name)} =", value) for name, value in equals]
    for name, value in equals:
        if not all(_same(found, value) for found, in db.fetch(*rows.sql(f"SELECT DISTINCT {db.name(name)}"))):
            raise Unclear(f"equals에 적은 {name}의 값이 표에 든 값과 다릅니다. 하나는 숫자이고 하나는 글자일 수 있습니다. "
                          "이대로 지우면 엉뚱한 자료가 사라집니다. 표에 든 값 그대로 적으세요.")
    matching, newest = rows.ask(f"COUNT(*), MAX({column})")
    if newest == "":  # in SQLite an empty text is greater than every number
        rows.tests.append((f"{column} <>", ""))
        newest, = rows.ask(f"MAX({column})")
    dated, oldest, expired = 0, None, 0
    if newest and _day(newest) >= str(FIRST):
        if isinstance(newest, str):
            # A text of another form would sort in a wrong place and could be deleted too early
            forms = [("NOT LIKE", "____-__-__%")] if "-" in newest else [
                ("NOT LIKE", "_" * len(newest)), *(("LIKE", f"%{sign}%") for sign in "-/. ")]
            for test, form in forms:
                if odd := rows.ask("COUNT(*)", (f"{column} <>", ""), (f"{column} {test}", form))[0]:
                    raise Unclear(f"날짜 칸에 형식이 다른 글자가 {odd:,}건 섞여 있습니다. 같은 형식으로 고치고, 날짜가 없으면 비우세요.")
            zone = newest[10:].lstrip("T0123456789:., ")  # what follows the time, for example Z or +00:00
            if zone and not zone.startswith("+09"):
                cutoff -= datetime.timedelta(days=1)
        rows.tests.append((f"{column} >=", _written(FIRST, newest)))
        dated, oldest = rows.ask(f"COUNT(*), MIN({column})")
        rows.tests.append((f"{column} <", _written(cutoff, newest)))
        expired, = rows.ask("COUNT(*)")
    no_date = max(matching - dated, 0)  # others can add rows between the two counts
    entry |= {"cutoff": str(cutoff), "expired": expired, "no_date": no_date, "result": NOTHING}
    lines = [f"{cutoff}보다 앞선 자료 {expired:,}건. 표 전체 {total:,}건"
             + (f", 조건(equals)에 맞는 것 {matching:,}건" if equals else "")
             + (f". 날짜는 {_day(oldest)}부터 {_day(newest)}까지." if oldest else ".")]
    if total and not matching:
        lines.append("조건에 맞는 자료가 하나도 없습니다. equals의 칸 이름과 값을 맞게 적었는지 확인하세요.")
    if no_date:
        lines.append(f"날짜가 없는 자료 {no_date:,}건은 지우지 않습니다. 비어 있는 것이 맞는지 확인하세요.")
    return total, lines


def clean(db: _Database, rule: Rule, entry: dict, *, today: datetime.date, delete: bool, holds: dict[str, str],
          expected: int | None, max_percent: float, record: Callable[[dict], None]) -> list[str]:
    """Count the expired rows of one rule, and delete them if that is wanted and nothing speaks against it.

    `entry` is the line for the proof file, and `record` writes it. Returns the lines for the screen. Only names,
    dates and numbers.
    """
    rows, lines = _Rows(db, rule.table), [f"보관 {rule.keep_days:,}일. 이유: {rule.reason_ko}"]
    try:
        along, unseen = db.along(rule.table)
        if unseen:  # what the database does not show, the rule has to say
            along = sorted({*along, *(rule.also_deletes or [])})
        total, counted = _count(rows, rule, entry, today - datetime.timedelta(days=rule.keep_days))
        lines += counted
        expired = entry["expired"]
        if along:
            entry["also_deletes"] = along
            lines.append("이 표에서 지우면 데이터베이스가 다른 표의 자료도 함께 지웁니다(ON DELETE CASCADE 같은 설정): "
                         f"{', '.join(along)}. 몇 건인지는 세지 않았습니다.")
        held = [holds[name] for name in (_bare(rule.table), *map(_bare, along)) if name in holds]
        if expired and unseen and rule.also_deletes is None:
            lines.append("이 도구가 보지 못한 다른 표에서도 자료가 함께 지워질 수 있습니다. 표에 트리거(DB가 저절로 하는 동작)가 있거나, 표가 "
                         "아니라 뷰(다른 표를 골라 보여 주는 것)이거나, 계정의 권한이 모자라거나(MySQL은 REFERENCES), 이 도구가 모르는 "
                         "데이터베이스입니다. 개발자에게 확인해 달라고 하세요.")
        if expired and held:
            entry["result"] = HELD
            lines.append(f"지우지 않습니다. 보류한 표: {held[0]}")
        elif expired and (unseen and rule.also_deletes is None
                          or not {*map(_bare, along)} <= {*map(_bare, rule.also_deletes or [])}):
            entry["result"] = REFUSED
            lines.append("그 자료를 남겨야 하면(주문과 결제 기록은 적어도 5년) 개발자에게 표 사이의 연결을 바꿔 달라고 하세요. 함께 지워도 되면 "
                         f'이 규칙에 이렇게 더하세요: "also_deletes": {json.dumps(along, ensure_ascii=False)}' if along else
                         '함께 지워도 되는 표가 있으면 이 규칙에 적고, 없으면 이렇게 적으세요: "also_deletes": []')
        elif expired and not delete:
            entry["result"] = FOUND
        elif expired and expected not in (None, expired):
            entry["result"] = REFUSED
            lines.append(f"--expect에는 {expected:,}건으로 적혀 있습니다. 왜 다른지 확인하세요.")
        elif expired and expected is None and 100 * expired > max_percent * total:
            entry["result"] = REFUSED
            lines += [f"한꺼번에 표의 {max_percent:g}%가 넘게 사라집니다. 날짜 칸이나 보관 기간을 잘못 적었을 수 있으니 몇 건을 직접 열어 보세요.",
                      f'모두 지울 자료가 맞으면 이번만 이렇게 붙여 다시 실행하세요: --expect "{rule.name_ko}" {expired}']
        elif expired:
            entry["deleted"] = None  # not known until the rows are counted again
            record(entry | {"result": STARTED})
            entry["result"] = UNKNOWN
            gone, why = [], "그사이 새로 들어왔거나 지울 권한이 없을 수 있습니다."
            try:
                for number in rows.delete(db.name(rule.date_column)):
                    gone.append(number)
            except Exception as exc:
                db.connection.rollback()
                why = (f"오류가 난 묶음은 되돌렸습니다({type(exc).__name__}). "
                       "다른 표가 이 자료를 쓰고 있거나, 지울 권한이 없거나, 데이터베이스가 바쁠 수 있습니다.")
            left, = rows.ask("COUNT(*)")
            entry |= {"deleted": sum(gone) if min(gone, default=0) >= 0 else expired - left, "result": LEFT if left else DELETED}
            lines.append(f"{entry['deleted']:,}건을 지웠고, 다시 세어 보니 {left:,}건이 남았습니다." + (f" {why}" if left else ""))
    except Unclear as exc:
        lines.append(str(exc))
    except OSError:  # the proof file, not the database
        raise
    except Exception as exc:  # every driver has its own errors, and their texts can repeat a value from the table
        advice = ("일부는 지워졌을 수 있습니다. 다시 실행하세요." if entry["deleted"] is None
                  else "칸의 이름, equals의 값, 연결, 권한을 확인하세요." if db.opens(rule.table)
                  else f"{rule.table} 표를 열 수 없습니다. 이름, 연결, 권한을 확인하세요. 우리에게 없는 표이면 설정 파일에서 이 규칙을 지우세요."
                       " 표가 분명히 있으면 다른 프로그램이 데이터베이스를 쓰는 중일 수 있으니 잠시 뒤 다시 실행하세요."
                       " DB파일에 SQLite가 아닌 파일(.sql 백업 등)을 적어도 이렇게 나옵니다.")
        lines.append(f"데이터베이스에서 오류가 났습니다({type(exc).__name__}). {advice}")
    finally:  # an open transaction keeps others from changing the table, even if it only reads
        db.undo()
    return lines


def run(connection: Any, rules: list[Rule], *, placeholder: str = "?", delete: bool = False, proof: str | pathlib.Path | None = None,
        expected: dict[str, int] | None = None, max_percent: float = MAX_PERCENT, today: datetime.date | None = None) -> int:
    """Go through the rules, print what was found, in Korean, and return the exit code. Commits and rolls back."""
    expected, today = expected or {}, today or datetime.datetime.now(KOREA).date()
    _need(placeholder in ("?", "%s"), 'placeholder에는 "?"나 "%s"만 쓸 수 있습니다.')
    _need(expected.keys() <= {rule.name_ko for rule in rules}, "--expect에 적은 이름의 규칙이 설정 파일에 없습니다.")
    _need(0 < max_percent <= 100, "--max-percent에 100 이하의 숫자를 쓰세요.")
    _need(proof or not delete, "지운 기록을 남길 파일(proof)을 정하세요.")
    # Not every driver can tell. What the caller has not saved yet would be undone, or saved half finished
    _need(not getattr(connection, "in_transaction", False), "이 연결에 아직 저장(commit)하지 않은 변경이 있습니다. 새 연결로 실행하세요.")
    db = _Database(connection, placeholder)
    # A hold counts for every rule of the same table
    holds = {_bare(rule.table): f"{rule.table}. 이유: {rule.hold_ko}" for rule in rules if rule.hold_ko}
    print(f"오늘 {today}(한국 시간)을 기준으로 {'기간이 지난 자료를 지웁니다.' if delete else '세기만 합니다. 아무것도 지우지 않습니다.'}")
    results = []
    with open(proof, "a", encoding="utf-8", newline="\n") if delete else contextlib.nullcontext() as file:
        def record(entry: dict) -> None:
            if file:
                now = datetime.datetime.now(KOREA).isoformat(timespec="seconds")
                file.write(json.dumps({"time": now} | entry, ensure_ascii=False) + "\n")
                file.flush()
                os.fsync(file.fileno())  # really on the disk, even if the power fails now

        for rule in rules:
            entry = {"rule": rule.name_ko, "table": rule.table, "cutoff": None, "expired": None, "no_date": None,
                     "deleted": 0, "result": UNKNOWN}
            try:
                lines = clean(db, rule, entry, today=today, delete=delete, holds=holds, max_percent=max_percent,
                              expected=expected.get(rule.name_ko), record=record)
            finally:  # also when somebody presses Ctrl+C in the middle
                record(entry)
            results.append(entry["result"])
            print(f"\n[{entry['result']}] {rule.name_ko} (표 {rule.table}, 날짜 칸 {rule.date_column})", *lines, sep="\n  ", flush=True)
    print(f"\n규칙 {len(rules)}개: " + ", ".join(f"{result} {results.count(result)}" for result in EXIT if result in results))
    if FOUND in results:
        print("지우려면 날짜와 건수가 맞는지 먼저 보고, 되돌릴 수 있게 백업한 뒤 --delete를 붙여 다시 실행하세요.")
    if delete:
        print(f"증빙 파일: {pathlib.Path(proof).resolve()}\n지웠다는 기록일 뿐 보호 장치가 아닙니다. 다른 곳에도 한 부 두세요.\n"
              "백업, 복사본, 내려받은 파일, 메일에는 같은 자료가 남아 있습니다. 그곳도 기간을 정해 지우세요.\n"
              "데이터베이스 파일에도 지운 자료의 조각이 한동안 남을 수 있습니다. SQLite라면 백업한 뒤 VACUUM(파일을 새로 쓰는 명령)으로 없애세요.")
    return max(EXIT[result] for result in results)


def main(argv: list[str] | None = None, *, connection: Any = None, placeholder: str = "?") -> int:
    """`connection`: an open connection to another database. Without it the first argument is an SQLite file."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="보관 기간이 지난 자료를 세고, --delete를 붙이면 지웁니다.", allow_abbrev=False)
    if connection is None:
        ap.add_argument("database", metavar="DB파일", help="SQLite 파일. MySQL이나 PostgreSQL은 이 프로그램 파일의 맨 위 설명을 보세요.")
    ap.add_argument("settings", metavar="설정파일", help="templates/sme-ops/retention.example.json을 복사해 고친 파일")
    ap.add_argument("--delete", action="store_true", help="실제로 지웁니다. 없으면 세기만 합니다.")
    ap.add_argument("--expect", nargs=2, metavar=("규칙", "건수"), action="append", default=[],
                    help="많이 지우게 되어 멈춘 규칙을 이번만 허락합니다. 건수가 똑같아야 지웁니다.")
    ap.add_argument("--max-percent", metavar="숫자", type=float, default=MAX_PERCENT, help=f"한꺼번에 지워도 되는 표의 비율(기본 {MAX_PERCENT})")
    ap.add_argument("--proof", metavar="파일", help="지운 기록을 쌓을 파일(기본은 설정 파일 옆의 retention-proof.jsonl)")
    args = ap.parse_args(argv)
    try:
        rules = read_rules(args.settings)
        _need(all(number.isdecimal() for _, number in args.expect), '--expect "탈퇴한 회원" 120처럼 규칙의 이름과 건수를 쓰세요.')
        if connection is None:
            _need(pathlib.Path(args.database).is_file(), "데이터베이스 파일이 없습니다. 경로와 이름을 확인하세요.")
            connection = sqlite3.connect(args.database)
        with contextlib.closing(connection):
            return run(connection, rules, placeholder=placeholder, delete=args.delete, max_percent=args.max_percent,
                       expected={name: int(number) for name, number in args.expect},
                       proof=args.proof or pathlib.Path(args.settings).with_name("retention-proof.jsonl"))
    except ValueError as exc:
        print(f"확인하지 못했습니다. {exc}", file=sys.stderr)
    except (sqlite3.Error, OSError) as exc:
        print(f"멈췄습니다. 데이터베이스나 증빙 파일을 열거나 쓸 수 없습니다({type(exc).__name__}). "
              "지울 것을 증빙 파일에 먼저 적지 못하면 지우지 않습니다.", file=sys.stderr)
    except KeyboardInterrupt:
        print("중간에 멈췄습니다. 이미 지운 것은 돌아오지 않습니다. 다시 실행하면 남은 것부터 이어서 합니다.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
