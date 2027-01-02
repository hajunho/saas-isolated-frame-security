"""Monthly check of the security housekeeping of a small company: what is missing, too old or left open.

What it checks: one JSON file that you fill in by hand. It lists backups, people, accounts, passwords and
keys, outside companies, servers and devices, protection that was switched off "for now", personal data, logs,
the incident plan and payments.

WHY: nobody needs a clever attack when something was forgotten. The account of somebody who left still works.
A key was not changed after the person who knew it had gone. Every backup can be deleted from the server that
gets encrypted. A maintenance company has a door that is always open. An account made for one business trip is
still there years later. Going through one list every month finds these.

    python sme_ops_check.py inventory.json

templates/sme-ops/ has a filled example and explains every key. `--today YYYY-MM-DD` is for tests.
Exit codes: 0 = checked, at most warnings (주의) are left. 1 = something must be fixed, or an answer is missing.
2 = the file could not be checked.

Honest limit: it believes what you write and never connects to anything. It does not find a server or an
account that is not in the file, or an answer that is wrong, and it does not judge the limits you set yourself.
It compares whole days, not hours, and two locations only by their text. It refuses pasted keys of the usual long
shapes, but it cannot recognise a short password.
"""
from __future__ import annotations

import argparse
import datetime
import json
import math
import re
import sys
import unicodedata
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator

LEVELS = BLOCKED, UNKNOWN, WARNING = "막힘", "모름", "주의"


@dataclass(frozen=True)
class Finding:
    level: str  # one of LEVELS
    place: str  # where in the file, for example "backups/주문 DB"
    problem: str  # what is wrong
    action: str  # what to do
    code: str  # problem codes of this repository, for example "P05, P11"


# ---------------------------------------------------------------------------
# 1. Reading one value. A reader returns the clean value or raises ValueError with a hint in Korean.
#    The hint never repeats the value: it could be a secret or a name.
# ---------------------------------------------------------------------------
Reader = Callable[[object, datetime.date], object]
# People write these instead of an answer, also as "(해당 없음)", "--" or "n/a". They must not pass as an answer.
_NO_ANSWER = {"", "x", "없음", "해당없음", "해당사항없음", "아직없음", "없습니다", "모름", "모르겠음", "미정", "미지정", "미확인", "확인중", "확인필요",
              "모릅니다", "몰라요", "모르겠습니다", "모르겠어요", "없다", "없어요", "안함", "안합니다", "하지않음", "준비중", "예정",
              "none", "null", "unknown", "na", "no", "tbd", "todo"}
# A key in the shape of a UUID, or 40 characters in one piece where / and + split the letters
_KEY = re.compile("[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}|(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40}(?![A-Za-z0-9+/])")


def _text(value: object, today: datetime.date) -> str | None:
    if not isinstance(value, str):
        raise ValueError("따옴표로 묶은 글자로 쓰세요.")
    text = " ".join(unicodedata.normalize("NFC", value).split())  # Hangul copied from a Mac can be NFD
    if not text.isprintable():
        raise ValueError("보이지 않는 특수 문자를 지우세요.")
    if _KEY.search(text) or any(len(run) >= 20 and not run.isalpha() for run in re.findall("[A-Za-z0-9]+", text)):
        raise ValueError("접속키처럼 보입니다. 비밀번호와 키의 값은 적지 말고 이름만 쓰세요.")
    return None if "".join(filter(str.isalnum, text)).casefold() in _NO_ANSWER else text


def _flag(value: object, today: datetime.date) -> bool:
    if not isinstance(value, bool):
        raise ValueError("따옴표 없이 true 또는 false로 쓰세요.")
    return value


def _number(value: object, today: datetime.date) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 10**12:
        raise ValueError("따옴표 없이 0 이상의 숫자로 쓰세요.")
    return value


def _positive(value: object, today: datetime.date) -> float:
    """Not 0: people write 0 for "there is no limit" or "never agreed", and that must not pass."""
    if _number(value, today) == 0:
        raise ValueError("0보다 큰 숫자로 쓰세요.")
    return value


def _limit(value: object, today: datetime.date) -> float:
    """true, false or the amount."""
    try:
        return value if isinstance(value, bool) else _positive(value, today)
    except ValueError:
        raise ValueError("한도를 따옴표 없이 숫자로 쓰세요. 한도가 없으면 false로 쓰세요.") from None


def _port(value: object, today: datetime.date) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError("포트 번호는 1부터 65535까지의 숫자로 쓰세요.")
    return value


def _day(future: bool = False, none: bool = False) -> Reader:
    """A date. `future`: may be later than today. `none`: "none" is an answer too, there is no such day."""
    def read(value: object, today: datetime.date) -> datetime.date:
        if none and value == "none":
            return datetime.date.max
        try:
            day = datetime.date.fromisoformat(value)
        except (TypeError, ValueError):
            day = None
        if day is None or day.isoformat() != value:  # fromisoformat() also takes 20270131 and 2027-W04-7
            raise ValueError("날짜는 2027-01-31처럼 쓰세요." + (' 정해진 날이 없으면 "none"으로 쓰세요.' if none else ""))
        if day > today and not future:
            raise ValueError("아직 오지 않은 날짜입니다.")
        return day
    return read


def _one_of(*allowed: str) -> Reader:
    def read(value: object, today: datetime.date) -> object:
        if value not in allowed:
            raise ValueError(f"다음 중 하나로 쓰세요: {', '.join(allowed)}")
        return value
    return read


def _list(value: object, today: datetime.date) -> list:
    if not isinstance(value, list):
        raise ValueError("대괄호 [ ]로 묶은 목록으로 쓰세요.")
    return value


def _list_of(read_one: Reader) -> Reader:
    def read(value: object, today: datetime.date) -> list:
        clean = []
        for number, item in enumerate(_list(value, today), 1):
            try:
                clean.append(read_one(item, today))
            except ValueError as exc:
                raise ValueError(f"{number}번째 값: {exc}") from exc
        if None in clean:
            raise ValueError("빈 값이 있습니다. 하나도 없으면 [ ]로 쓰세요.")
        return clean
    return read


# ---------------------------------------------------------------------------
# 2. The questions. key: (problem code, reader, question). A missing answer is 모름. OPTIONAL ones do not
#    always apply, so the rules in part 3 decide about them.
# ---------------------------------------------------------------------------
OPTIONAL = "optional"
BACKUP = {
    "name": ("P16", _text, "백업하는 자료 이름"),
    "primary_location": ("P23", _text, "원본이 있는 건물이나 지역"),
    "every_hours": ("P16", _positive, "몇 시간마다 백업하는지"),
    "last_success": ("P16", _day(), "마지막으로 성공한 날"),
    "copies": ("P16", _list, "원본 말고 따로 둔 사본"),
    "last_restore_test": ("P16", _day(), "마지막으로 복구해 본 날"),
    "restore_took_minutes": ("P16", _positive, "복구에 걸린 시간(분)"),
}
COPY = {
    "location": ("P23", _text, "사본이 있는 건물이나 지역"),
    "offline_or_immutable": ("P16", _flag, "연결을 끊어 두었거나 지울 수 없게 잠갔는지"),
    "deletable_with_daily_account": ("P16", _flag, "평소 쓰는 관리자 계정이나 유지보수 업체가 지울 수 있는지"),
}
PERSON = {
    "id": ("P10", _text, "직원 번호나 별명"),
    "status": ("P10", _one_of("active", "left"), "근무 중인지 퇴사했는지"),
    "left_on": ("P10", _day(future=True), "퇴사한 날", OPTIONAL),
}
ACCOUNT = {
    "system": ("P04", _text, "어느 시스템의 계정인지"),
    "account": ("P04", _text, "계정 이름"),
    "owner": ("P10", _text, "주인의 id"),
    "kind": ("P04", _one_of("person", "service", "shared", "temporary"), "한 사람용인지, 프로그램용인지, 함께 쓰는지, 잠깐 쓰려고 만든 것인지"),
    "admin": ("P04", _flag, "관리자 권한이 있는지"),
    "mfa": ("P04", _flag, "2단계 인증을 켰는지"),
    "last_used": ("P13", _day(), "마지막으로 쓴 날"),
    "ends_on": ("P33", _day(future=True), "잠깐 쓰는 계정을 끄기로 한 날", OPTIONAL),
}
_STORES = ("secret_manager", "env_file_restricted", "hardware", "code", "laptop", "chat_or_mail", "vendor")
SECRET = {
    "name": ("P06", _text, "무엇의 비밀번호나 키인지"),
    "kind": ("P06", _text, "종류"),
    "owner": ("P06", _text, "관리하는 사람의 id"),
    "stored_in": ("P06", _one_of(*_STORES), "보관하는 곳"),
    "known_by": ("P10", _list_of(_text), "아는 사람과 업체"),
    "last_rotated": ("P07", _day(), "마지막으로 바꾼 날"),
    "max_age_days": ("P07", _positive, "며칠마다 바꾸기로 했는지"),
    "expires": ("P07", _day(future=True, none=True), "만료되는 날"),
}
VENDOR = {
    "name": ("P11", _text, "업체 이름"),
    "access": ("P11", _one_of("none", "data", "api_key", "remote"), "우리 쪽에 어떻게 접근하는지"),
    "always_open": ("P05", _flag, "원격 접속이 늘 열려 있는지", OPTIONAL),
    "mfa": ("P05", _flag, "업체가 2단계 인증을 쓰는지", OPTIONAL),
    "separate_account": ("P11", _flag, "업체 전용 계정이나 키를 쓰는지", OPTIONAL),
    "notify_within_hours": ("P11", _positive, "사고가 나면 몇 시간 안에 알려 주기로 했는지"),
    "contract_ends": ("P11", _day(future=True, none=True), "계약이 끝나는 날"),
    "deletion_confirmed_on": ("P18", _day(), "개인정보를 지웠다고 확인받은 날", OPTIONAL),
    "shares_personal_data": ("P11", _flag, "개인정보를 넘겨주는지"),
}
SERVER = {
    "name": ("P13", _text, "서버나 기기 이름"),
    "public": ("P13", _flag, "인터넷에서 바로 접속되는지"),
    "in_use": ("P13", _flag, "지금도 쓰는지"),
    "owner": ("P13", _text, "담당자의 id"),
    "last_patched": ("P13", _day(), "마지막으로 업데이트한 날"),
    "support_ends": ("P13", _day(future=True, none=True), "제조사 지원이 끝나는 날"),
    "open_admin_ports": ("P05", _list_of(_port), "열려 있는 관리용 포트"),
    "default_password_changed": ("P24", _flag, "처음 비밀번호를 바꿨는지"),
    "test_with_real_data": ("P18", _flag, "시험용인데 진짜 고객 정보가 들어 있는지"),
}
EXCEPTION = {
    "name": ("P33", _text, "무엇을 잠깐 끄거나 미뤘는지"),
    "reason": ("P33", _text, "그렇게 한 이유"),
    "owner": ("P33", _text, "되돌릴 사람의 id"),
    "since": ("P33", _day(), "끄거나 미룬 날"),
    "ends_on": ("P33", _day(future=True), "되돌리기로 한 날"),
    "stopgap": ("P33", _text, "그동안 대신 막는 방법"),
}
PERSONAL_DATA = {
    "name": ("P18", _text, "개인정보 묶음의 이름"),
    "purpose": ("P18", _text, "모으는 이유"),
    "has_resident_number": ("P18", _flag, "주민등록번호가 있는지"),
    "legal_basis_for_resident_number": ("P18", _text, "주민등록번호를 모으는 법 조항", OPTIONAL),
    "encrypted": ("P17", _flag, "암호화해서 저장하는지"),
    "retention_days": ("P18", _number, "며칠 보관하기로 했는지"),
    "oldest_record": ("P18", _day(), "가장 오래된 기록의 날짜"),
    "last_purge": ("P18", _day(none=True), "마지막으로 지운 날"),
}
LOGS = {
    "retention_days": ("P19", _number, "접속기록을 며칠 보관하는지"),
    "needs_two_years": ("P19", _flag, "2년 보관 대상인지"),
    "copy_outside_server": ("P19, P20", _flag, "기록을 서버 밖에도 두는지"),
    "last_review": ("P19", _day(), "마지막으로 기록을 살펴본 날"),
    "alert_tested_on": ("P19", _day(), "마지막으로 알림을 시험한 날"),
    "night_and_weekend_alerts_to": ("P19", _text, "밤과 주말에 알림을 받는 사람", OPTIONAL),
}
INCIDENT_PLAN = {
    "decision_maker": ("P20", _text, "사고 때 결정하는 사람"),
    "deputy": ("P20", _text, "결정하는 사람이 없을 때 대신할 사람"),
    "contacts": ("P20", _list_of(_text), "사고 때 연락할 곳"),
    "last_drill": ("P20", _day(), "마지막으로 연습한 날"),
    "notice_template_ready": ("P20", _flag, "고객 통지문과 신고서 초안이 있는지"),
    "network_cut_decider": ("P20", _text, "인터넷을 끊을지 정하는 사람"),
    "outage_plan_ready": ("P32", _flag, "시스템이 며칠 멈춰도 일하는 방법을 적어 두었는지"),
}
MONEY = {
    "can_pay_or_transfer": ("P21, P22", _flag, "돈이나 포인트, 코인을 보낼 수 있는지"),
    "two_person_approval": ("P21, P22", _flag, "두 사람이 승인해야 나가는지", OPTIONAL),
    "daily_limit": ("P21, P22", _limit, "하루 한도", OPTIONAL),
    "allowed_accounts_only": ("P21, P22", _flag, "미리 등록한 곳으로만 보내는지", OPTIONAL),
    "changed_account_confirmed_by_phone": ("P27", _flag, "거래처 계좌가 바뀌면 전부터 알던 번호로 전화해 확인하는지"),
}


# ---------------------------------------------------------------------------
# 3. The rules. They skip a missing answer (None): it is in the list as 모름 already.
# ---------------------------------------------------------------------------
def _unanswered(place: str, shape: dict, key: str) -> Finding:
    code, _, question, *_ = shape[key]
    return Finding(UNKNOWN, place, f"'{question}' 칸에 답이 없습니다({key}).",
                   "확인해서 채우고, 한 적이 없는 일이면 먼저 하고 적으세요.", code)


def _age(day: datetime.date | None, today: datetime.date) -> int:
    """Days since `day`; below zero when it is still to come."""
    return 0 if day is None else (today - day).days


def _same_location(a: str, b: str) -> bool:
    """Also when one text is inside the other: "사무실" and "사무실 NAS" burn down together."""
    a, b = a.replace(" ", "").casefold(), b.replace(" ", "").casefold()
    return a in b or b in a


def _backup_rules(place: str, b: dict, today: datetime.date) -> Iterator[Finding]:
    days, every, copies = _age(b["last_success"], today), b["every_hours"], b["copies"]
    # A date has no time of day, "yesterday" can be an hour ago. So round up to whole days before blocking.
    if every and days > math.ceil(2 * every / 24):
        yield Finding(BLOCKED, place, f"마지막으로 성공한 백업이 {days}일 전 것입니다.", "백업이 왜 멈췄는지 찾고, 오늘 한 번 직접 돌려 성공을 확인하세요.", "P16")
    elif every and days * 24 > 2 * every:
        yield Finding(WARNING, place, f"마지막으로 성공한 백업이 {days}일 전 것이라 늦었을 수 있습니다.", "백업 기록에서 마지막으로 성공한 시각을 확인하세요.", "P16")
    if copies is not None and len(copies) < 2:
        yield Finding(BLOCKED, place, f"원본 말고 따로 둔 사본이 {len(copies)}개로, 2개보다 적습니다.", "다른 건물에 하나, 연결을 끊거나 지울 수 없게 잠근 것으로 하나, 모두 2개 이상 두세요.", "P16")
    if copies:
        original = b["primary_location"]
        if original and all(c["location"] and _same_location(c["location"], original) for c in copies):
            yield Finding(BLOCKED, place, "사본이 모두 원본과 같은 곳에 있습니다.", "사본 하나는 다른 건물이나 다른 지역에 두세요.", "P23")
        if all(c["offline_or_immutable"] is False for c in copies):
            yield Finding(BLOCKED, place, "연결을 끊어 두었거나 지울 수 없게 잠근 사본이 없습니다.", "사본 하나는 평소에 연결을 끊어 두거나, 정한 기간 동안 아무도 지울 수 없게 잠그세요.", "P16")
        if all(c["deletable_with_daily_account"] for c in copies):
            yield Finding(BLOCKED, place, "평소 쓰는 관리자 계정이나 유지보수 업체가 사본을 모두 지울 수 있습니다.", "사본 하나는 따로 보관하는 다른 계정으로만 지울 수 있게 하세요.", "P16")
    days = _age(b["last_restore_test"], today)
    if days > 180:
        yield Finding(BLOCKED, place, f"복구해 본 지 {days}일이 지났습니다.", "이번 달에, 쓰고 있는 자료 위가 아닌 다른 곳에 복구해 보고 걸린 시간을 적으세요.", "P16")


def _person_rules(place: str, p: dict, today: datetime.date) -> Iterator[Finding]:
    if p["status"] == "left" and p["left_on"] is None:
        yield _unanswered(place, PERSON, "left_on")
    if p["status"] == "active" and _age(p["left_on"], today) > 0:
        yield Finding(BLOCKED, place, "퇴사한 날이 지났는데 아직 근무 중(active)으로 적혀 있습니다.", "left로 바꾸고 이 사람의 계정과 키를 정리하세요.", "P10")


def _account_rules(place: str, a: dict, today: datetime.date) -> Iterator[Finding]:
    if a["kind"] == "shared":
        yield Finding(BLOCKED if a["admin"] else WARNING, place,
                      f"여러 사람이 함께 쓰는 {'관리자 ' if a['admin'] else ''}계정입니다.",
                      "사람마다 계정을 따로 만들고, 로그인되는지 확인한 뒤 이 계정은 끄세요.", "P04")
    if a["admin"] and a["mfa"] is False:
        yield Finding(BLOCKED, place, "관리자 계정인데 2단계 인증이 꺼져 있습니다.", "2단계 인증을 켜고 복구 코드를 따로 보관하되, 프로그램이 쓰는 계정이면 관리자 권한을 빼세요.", "P04")
    elif a["mfa"] is False and a["kind"] in ("person", "shared", "temporary"):  # a program cannot do a second step
        yield Finding(WARNING, place, "사람이 쓰는 계정인데 2단계 인증이 꺼져 있습니다.", "2단계 인증을 켜고 복구 코드를 따로 보관하세요.", "P04")
    days = _age(a["last_used"], today)
    if days > 90:
        yield Finding(WARNING, place, f"{days}일 동안 쓰지 않은 계정입니다.", "필요한 계정인지 확인하고, 아니면 끄세요.", "P13")
    if a["kind"] == "temporary" and a["ends_on"] is None:
        yield _unanswered(place, ACCOUNT, "ends_on")
    days = _age(a["ends_on"], today)
    if days > 0:
        yield Finding(BLOCKED, place, f"끄기로 한 날이 {days}일 지난 계정입니다.", "오늘 끄고, 더 필요하면 이유를 확인한 뒤 새 날짜를 정하세요.", "P33")
    elif a["kind"] == "temporary" and days < -90:
        yield Finding(WARNING, place, f"잠깐 쓰는 계정인데 끄기로 한 날이 {-days}일 뒤입니다.", "연도를 잘못 쓰지 않았는지 보고, 90일 안의 날짜로 정하세요.", "P33")


def _secret_rules(place: str, s: dict, today: datetime.date) -> Iterator[Finding]:
    exposed = {"code": "프로그램 코드 안", "laptop": "직원 PC", "chat_or_mail": "메신저나 메일"}.get(s["stored_in"])
    if exposed:
        yield Finding(BLOCKED, place, f"비밀번호나 키를 {exposed}에 두었습니다.", "새 값으로 바꿔 비밀번호 관리 도구에 넣고, 예전 값은 못 쓰게 하세요.", "P06")
    days, limit = _age(s["last_rotated"], today), s["max_age_days"]
    if limit and days > limit:
        yield Finding(BLOCKED, place, f"바꾼 지 {days}일이 지나 정한 기한 {limit}일을 넘겼습니다.", "새 값으로 바꾸고 바꾼 날짜를 적으세요.", "P06, P07")
    if s["expires"]:
        left = (s["expires"] - today).days
        if left < 0:
            yield Finding(BLOCKED, place, f"만료된 지 {-left}일이 지났습니다.", "오늘 새로 발급받아 바꾸고, 쓰지 않는 것이면 폐기하고 목록에서 지우세요.", "P07")
        elif left <= 30:
            yield Finding(WARNING, place, f"{left}일 뒤에 만료됩니다." if left else "오늘 만료됩니다.", "만료되기 전에 새로 발급받아 바꾸세요.", "P07")


def _vendor_rules(place: str, v: dict, today: datetime.date) -> Iterator[Finding]:
    # An API key cannot do a second step of login, but it must be a key of its own
    needed = {"remote": ("always_open", "mfa", "separate_account"), "api_key": ("separate_account",)}.get(v["access"], ())
    for key in needed:
        if v[key] is None:
            yield _unanswered(place, VENDOR, key)
    if v["always_open"]:  # an open door counts, whatever `access` says
        yield Finding(BLOCKED, place, "업체의 원격 접속이 늘 열려 있습니다.", "평소에는 닫아 두고, 작업할 때만 시간을 정해 여세요.", "P05, P11")
    if "mfa" in needed and v["mfa"] is False:
        yield Finding(BLOCKED, place, "업체가 2단계 인증 없이 원격으로 들어옵니다.", "2단계 인증을 켤 때까지 원격 접속을 막으세요.", "P05, P11")
    if "separate_account" in needed and v["separate_account"] is False:
        yield Finding(BLOCKED, place, "업체가 전용 계정이나 키 없이 우리 것을 함께 씁니다.", "업체 전용 계정이나 키를 따로 만들고, 함께 쓰던 것은 바꾸세요.", "P11")
    hours = v["notify_within_hours"]
    if hours and hours > 24:
        yield Finding(WARNING, place, f"사고가 나도 {hours}시간 안에만 알려 주면 되는 계약입니다.", "우리가 신고하고 알릴 기한이 24시간과 72시간이므로, 계약을 24시간 안으로 고치세요.", "P11, P20")
    if _age(v["contract_ends"], today) > 0:
        if v["access"] not in (None, "none"):
            yield Finding(BLOCKED, place, "계약이 끝났는데 접근 권한이 남아 있습니다.", "오늘 이 업체의 계정, 키, 원격 접속을 모두 끄고, 자료도 더 보내지 마세요.", "P11")
        if v["shares_personal_data"] and (v["deletion_confirmed_on"] or datetime.date.min) < v["contract_ends"]:
            # An older confirmation says nothing about the data that was sent until the end
            yield Finding(BLOCKED, place, "계약이 끝난 뒤에 넘겨준 개인정보를 지웠다는 확인이 없습니다.", "남은 자료가 없다는 삭제 확인서를 받고 받은 날을 적으세요.", "P18")


def _server_rules(place: str, s: dict, today: datetime.date) -> Iterator[Finding]:
    days = _age(s["last_patched"], today)
    if s["public"] and days > 30:
        yield Finding(BLOCKED, place, f"인터넷에 열려 있는데 {days}일 동안 업데이트하지 않았습니다.", "이번 주에 업데이트하고 되는 기기는 자동 업데이트를 켜고, 새로 나온 것이 없으면 확인한 날을 적으세요.", "P13")
    if _age(s["support_ends"], today) > 0:
        yield Finding(BLOCKED, place, "제조사 지원이 끝나 보안 업데이트가 더 나오지 않습니다.", "지원되는 제품으로 바꾸고, 그때까지 인터넷에서 떼어 놓으세요.", "P13")
    if s["in_use"] is False:
        yield Finding(BLOCKED if s["public"] else WARNING, place,
                      f"쓰지 않는데 {'인터넷에 열린 채 ' if s['public'] else ''}켜져 있습니다.",
                      "필요한 자료를 옮긴 뒤 끄고 목록에서 지우세요.", "P13")
    if s["public"] and s["open_admin_ports"]:
        yield Finding(BLOCKED, place, f"관리용 포트({', '.join(map(str, s['open_admin_ports']))})가 인터넷에 열려 있습니다.",
                      "VPN이나 정해진 주소로 들어가지는지 먼저 확인하고, 다른 곳에서는 못 들어오게 막으세요.", "P05")
    if s["default_password_changed"] is False:
        yield Finding(BLOCKED, place, "처음 나올 때의 기본 비밀번호를 그대로 씁니다.", "오늘 길고 새로운 비밀번호로 바꾸세요.", "P24")
    if s["test_with_real_data"]:
        yield Finding(BLOCKED, place, "시험용인데 진짜 고객 정보가 들어 있습니다.", "지어낸 자료로 바꾸고, 진짜 자료가 꼭 필요하면 운영 서버만큼 잠그고 쓴 뒤 바로 지우세요.", "P18")


def _exception_rules(place: str, e: dict, today: datetime.date) -> Iterator[Finding]:
    days = _age(e["ends_on"], today)
    if days > 0:
        yield Finding(BLOCKED, place, f"되돌리기로 한 날이 {days}일 지났습니다.", "오늘 되돌리고, 더 필요하면 결정하는 사람이 이유와 새 날짜를 다시 승인하세요.", "P33")
    if e["since"] and e["ends_on"] and (e["ends_on"] - e["since"]).days > 90:
        yield Finding(WARNING, place, f"예외가 모두 {(e['ends_on'] - e['since']).days}일로 90일을 넘습니다.", "잠깐이 아니면 예외로 두지 말고, 바꾸거나 없앨 방법을 정하세요.", "P33")


def _personal_data_rules(place: str, d: dict, today: datetime.date) -> Iterator[Finding]:
    if d["has_resident_number"] and not re.search("[0-9] ?조", d["legal_basis_for_resident_number"] or ""):
        yield Finding(BLOCKED, place, "주민등록번호를 모으는데 근거가 되는 법 조항이 없습니다.",
                      "'소득세법 제164조'처럼 조항까지 찾아 적고, 없으면 모으지 말고 가진 것도 지우세요.", "P18")
    if d["has_resident_number"] and d["encrypted"] is False:
        yield Finding(BLOCKED, place, "주민등록번호를 암호화하지 않고 저장합니다.", "암호화해서 저장하세요.", "P17")
    days, limit = _age(d["oldest_record"], today), d["retention_days"]
    if limit is not None and days > limit:
        yield Finding(BLOCKED, place, f"{limit}일만 보관하기로 했는데 {days}일 된 기록이 있습니다.", "기간이 지난 기록을 지우고, 앞으로는 자동으로 지워지게 하세요.", "P18")


def _log_rules(place: str, g: dict, today: datetime.date) -> Iterator[Finding]:
    kept, needed = g["retention_days"], 730 if g["needs_two_years"] else 365
    if kept is not None and kept < needed:
        yield Finding(BLOCKED, place, f"접속기록을 {kept}일만 보관해서 필요한 {needed}일보다 짧습니다.", "보관 기간을 늘리세요(주민등록번호나 건강 정보를 다루거나 5만 명 이상이면 730일).", "P19")
    if g["copy_outside_server"] is False:
        yield Finding(BLOCKED, place, "기록이 그 서버 안에만 있어 침입자가 지울 수 있습니다.", "기록을 다른 서버나 다른 계정의 저장소에도 바로 보내세요.", "P19, P20")
    days = _age(g["last_review"], today)
    if days > 31:
        yield Finding(BLOCKED, place, f"접속기록을 살펴본 지 {days}일이 지났습니다.", "이번 주에 살펴보고, 매달 보는 날을 정하세요.", "P19")
    days = _age(g["alert_tested_on"], today)
    if days > 180:
        yield Finding(WARNING, place, f"알림을 시험해 본 지 {days}일이 지났습니다.", "일부러 알림을 한 번 울려 담당자에게 가는지 확인하세요.", "P19")
    if g["night_and_weekend_alerts_to"] is None:
        yield Finding(BLOCKED, place, "밤과 주말에 알림을 받을 사람이 없습니다.", "받을 사람을 정해 적으세요.", "P19")


def _plan_rules(place: str, i: dict, today: datetime.date) -> Iterator[Finding]:
    if i["contacts"] == []:
        yield Finding(BLOCKED, place, "사고 때 연락할 곳이 하나도 없습니다.", "신고 기관, 서버 업체, 도와줄 전문가의 연락처를 적으세요.", "P20")
    if i["deputy"] and i["deputy"] == i["decision_maker"]:
        yield Finding(BLOCKED, place, "결정하는 사람과 대신하는 사람이 같습니다.", "그 사람과 연락이 안 될 때 결정할 다른 사람을 정하세요.", "P20")
    days = _age(i["last_drill"], today)
    if days > 365:
        yield Finding(BLOCKED, place, f"사고 대응을 연습한 지 {days}일이 지났습니다.", "한 시간을 잡아, 새벽에 서버가 잠겼다고 치고 누가 무엇을 할지 순서대로 말해 보세요.", "P20")
    if i["notice_template_ready"] is False:
        yield Finding(BLOCKED, place, "고객 통지문과 신고서 초안이 없습니다.", "기한 안에 보낼 수 있게 지금 초안을 써 두세요.", "P20")
    if i["outage_plan_ready"] is False:
        yield Finding(BLOCKED, place, "시스템이 며칠 멈췄을 때 일하는 방법이 없습니다.", "주문, 결제, 연락을 손으로 하는 방법을 적어 종이로 뽑아 두세요.", "P32")


def _money_rules(place: str, m: dict, today: datetime.date) -> Iterator[Finding]:
    if m["changed_account_confirmed_by_phone"] is False:  # everybody pays bills, also without a payment system
        yield Finding(BLOCKED, place, "계좌를 바꿔 달라는 연락을 전화로 확인하지 않습니다.", "메일에 적힌 번호가 아니라 전부터 알던 번호로 전화해 확인한 뒤에만 바꾸세요.", "P27")
    if not m["can_pay_or_transfer"]:
        return
    for key, problem, action in (
        ("two_person_approval", "한 사람이 혼자서 돈을 보낼 수 있습니다.", "다른 사람이 승인해야 나가게 하세요."),
        ("daily_limit", "하루에 보낼 수 있는 한도가 없습니다.", "하루 한도를 정해 은행이나 시스템에 설정하세요."),
        ("allowed_accounts_only", "등록하지 않은 곳으로도 돈을 보낼 수 있습니다.", "미리 등록한 곳으로만 보낼 수 있게 하세요."),
    ):
        if m[key] is None:
            yield _unanswered(place, MONEY, key)
        elif m[key] is False:
            yield Finding(BLOCKED, place, problem, action, "P21, P22")


def _who_rules(data: dict[str, list], today: datetime.date) -> Iterator[Finding]:
    """Owners, people who know a secret and people in the incident plan, compared with who is still here."""
    staff: dict[str, datetime.date | None] = {}  # id -> the day this person left, None = still here
    for _, p in data["people"]:
        gone = p["status"] == "left" or _age(p["left_on"], today) > 0
        staff[p["id"]] = (p["left_on"] or today) if gone else None  # left on an unknown day: assume the worst
    staff[None] = None  # a missing owner is reported as 모름 already
    companies = {v["name"]: v["contract_ends"] if _age(v["contract_ends"], today) > 0 else None for _, v in data["vendors"]}
    everyone = {**companies, **staff}

    for section in ("accounts", "secrets", "servers", "exceptions"):
        for place, entry in data[section]:
            if entry["owner"] not in staff:
                yield Finding(BLOCKED, place, "주인(owner)이 people 목록에 없습니다.", "id를 확인하고, 업체가 쓰는 것이면 우리 쪽 담당자를 적고, 퇴사한 사람은 left로 남겨 두세요.", "P10")
    for place, entry in data["accounts"]:
        if staff.get(entry["owner"]):
            yield Finding(BLOCKED, place, "퇴사한 사람의 계정이 남아 있습니다.", "오늘 끄고, 꼭 필요한 계정이면 새 주인을 정한 뒤 비밀번호와 2단계 인증을 바꾸세요.", "P10")
    for place, entry in data["servers"]:
        if staff.get(entry["owner"]):
            yield Finding(BLOCKED, place, "담당자가 이미 퇴사했습니다.", "새 담당자를 정하고, 퇴사한 사람이 알던 비밀번호를 바꾸세요.", "P10, P13")
    for place, entry in data["exceptions"]:
        if staff.get(entry["owner"]):
            yield Finding(BLOCKED, place, "되돌릴 사람이 이미 퇴사했습니다.", "새 담당자를 정하고, 아직 필요한 예외인지 오늘 확인하세요.", "P10, P33")
    for place, entry in data["secrets"]:
        if staff.get(entry["owner"]):  # also when the value was changed since: nobody looks after it now
            yield Finding(BLOCKED, place, "담당자가 이미 퇴사했습니다.", "새 담당자를 정해 적으세요.", "P06, P10")
        known, changed = set(entry["known_by"] or ()), entry["last_rotated"]
        if entry["stored_in"] == "vendor" and entry["known_by"] is not None and known.isdisjoint(companies):
            yield Finding(UNKNOWN, place, "업체가 보관한다고 적었는데 어느 업체인지 적지 않았습니다(known_by).", "그 업체의 이름도 known_by에 적으세요.", "P06, P11")
        elif entry["known_by"] == [] and entry["stored_in"] not in (None, "hardware"):  # somebody can always look it up
            yield Finding(UNKNOWN, place, "아는 사람을 한 명도 적지 않았습니다(known_by).", "값을 알거나 볼 수 있는 사람을 모두 적으세요.", "P10")
        strangers = known - everyone.keys()
        if strangers:
            yield Finding(BLOCKED, place, f"아는 사람(known_by) 가운데 {len(strangers)}명이 people에도 vendors에도 없습니다.",
                          "이름을 확인하고, 떠난 사람과 업체는 값을 바꿀 때까지 목록에 남겨 두세요.", "P10")
        # Changed on the day somebody left does not count: nobody knows which came first
        if any(changed and everyone.get(who) and everyone[who] >= changed for who in known | {entry["owner"]}):
            yield Finding(BLOCKED, place, "이 값을 알던 사람이나 업체가 떠난 뒤에 바꾼 기록이 없습니다.", "오늘 새 값으로 바꾸고 예전 값은 못 쓰게 하세요(떠난 날에 바꾼 것은 세지 않습니다).", "P07, P10")
    for section, shape, keys in (("logs", LOGS, ("night_and_weekend_alerts_to",)),
                                 ("incident_plan", INCIDENT_PLAN, ("decision_maker", "deputy", "network_cut_decider"))):
        for place, entry in data[section]:
            for key in keys:
                code, _, question, *_ = shape[key]
                if entry[key] not in everyone:
                    yield Finding(BLOCKED, place, f"'{question}' 칸에 적은 이름이 people에도 vendors에도 없습니다({key}).",
                                  "people의 id나 vendors의 업체 이름을 똑같이 적으세요.", code)
                elif everyone[entry[key]]:
                    yield Finding(BLOCKED, place, f"'{question}' 칸에 떠난 사람이나 업체가 적혀 있습니다({key}).", "지금 맡을 수 있는 사람으로 바꾸세요.", "P10, P20")


# ---------------------------------------------------------------------------
# 4. The whole file
# ---------------------------------------------------------------------------
# section: (problem code, name in Korean, questions, rules)
SECTIONS = {
    "backups": ("P16", "백업", BACKUP, _backup_rules),
    "people": ("P10", "직원", PERSON, _person_rules),
    "accounts": ("P04", "계정", ACCOUNT, _account_rules),
    "secrets": ("P06", "비밀번호와 키", SECRET, _secret_rules),
    "vendors": ("P11", "외부 업체", VENDOR, _vendor_rules),
    "servers": ("P13", "서버와 기기", SERVER, _server_rules),
    "exceptions": ("P33", "예외", EXCEPTION, _exception_rules),
    "personal_data": ("P18", "개인정보", PERSONAL_DATA, _personal_data_rules),
    "logs": ("P19", "기록과 알림", LOGS, _log_rules),
    "incident_plan": ("P20", "사고 대응 계획", INCIDENT_PLAN, _plan_rules),
    "money": ("P21, P22", "돈 보내기", MONEY, _money_rules),
}
SINGLE = ("logs", "incident_plan", "money")  # one { } entry; all other sections are lists
NONE_BECAUSE = {name: (code, _text, title, OPTIONAL) for name, (code, title, _, _) in SECTIONS.items() if name not in SINGLE}


def _shown(key: str) -> str:
    """A key in full if it looks like one. Anything else may be a pasted secret: at most 4 characters."""
    return key if re.fullmatch("[a-z_]{1,40}", key) else repr(key[:4]) + "..."


def _unknown_keys(raw: dict, allowed: Iterable[str], place: str) -> list[str]:
    return [f"{place}{_shown(key)}: 모르는 이름입니다. 쓸 수 있는 이름: {', '.join(allowed)}" for key in raw if key not in allowed]


def _read(raw: object, shape: dict, place: str, today: datetime.date, errors: list[str], findings: list[Finding]) -> dict:
    """Check one { } entry. The result has every key of the shape, with None for a missing answer."""
    clean: dict = dict.fromkeys(shape)
    if not isinstance(raw, dict):
        errors.append(f"{place}: 중괄호 {{ }}로 묶어 쓰세요.")
        return clean
    errors += _unknown_keys(raw, shape, f"{place}/")
    for key, (_, read, _, *optional) in shape.items():
        value = raw.get(key)
        if value is not None and value != "":
            try:
                clean[key] = read(value, today)
            except ValueError as exc:
                errors.append(f"{place}/{key}: {exc}")
                continue
        if clean[key] is None and not optional:
            findings.append(_unanswered(place, shape, key))
    return clean


def _place(section: str, number: int, raw: object, today: datetime.date) -> str:
    """How the owner finds an entry. Ids of people and names of accounts are never printed, only the position."""
    label = None
    if isinstance(raw, dict) and section != "people":
        try:
            label = _text(raw.get("system" if section == "accounts" else "name"), today)
        except ValueError:
            pass  # _read() reports it
    if section == "accounts":
        return f"{section}/{number}번째" + (f"({label})" if label else "")
    return f"{section}/{label or f'{number}번째'}"


def check_inventory(inventory: dict, today: datetime.date) -> list[Finding]:
    """Returns the findings, the worst level first. An empty list means that nothing has to be fixed.

    Raises ValueError when something is not understood: an unknown key, a wrong type, a date that has not come
    yet. The message has one line in Korean for every mistake, with its exact place.
    """
    if not isinstance(inventory, dict):
        raise ValueError("파일 전체를 중괄호 { }로 묶어 쓰세요.")
    findings: list[Finding] = []
    errors = _unknown_keys(inventory, (*SECTIONS, "none_because"), "")
    none_because = inventory.get("none_because")
    reasons = _read({} if none_because is None else none_because, NONE_BECAUSE, "none_because", today, errors, findings)
    data: dict[str, list] = {section: [] for section in SECTIONS}
    for section, (code, title, shape, _) in SECTIONS.items():
        raw, single = inventory.get(section), section in SINGLE
        if raw is None:
            findings.append(Finding(UNKNOWN, section, f"'{title}' 부분({section})이 없습니다.",
                                    "예시 파일에서 이 부분을 복사해 채우세요.", code))
        elif not isinstance(raw, dict if single else list):
            errors.append(f"{section}: {'중괄호 { }' if single else '대괄호 [ ]'}로 묶어 쓰세요.")
        elif raw == [] and reasons[section] is None:
            findings.append(Finding(UNKNOWN, section, f"'{title}' 목록({section})이 비어 있습니다.",
                                    "채우거나, 정말 없으면 none_because에 이유를 적으세요.", code))
        else:
            for number, entry in enumerate([raw] if single else raw, 1):
                place = section if single else _place(section, number, entry, today)
                data[section].append((place, _read(entry, shape, place, today, errors, findings)))
    for place, backup in data["backups"]:
        backup["copies"] = backup["copies"] and [
            _read(copy, COPY, f"{place}/copies/{number}번째", today, errors, findings)
            for number, copy in enumerate(backup["copies"], 1)]
    # Names must be unique to find the entry. known_by mixes people and companies, so these two share their names.
    for group in (("people", "vendors"), ("backups",), ("secrets",), ("servers",), ("exceptions",), ("personal_data",)):
        seen: set[str] = set()
        for place, entry in (pair for section in group for pair in data[section]):
            name = entry["id"] if "id" in entry else entry["name"]
            if name in seen:
                errors.append(f"{place}: 같은 이름이 앞에 또 있습니다. 서로 다르게 쓰세요.")
            elif name:
                seen.add(name)
    if errors:
        raise ValueError("\n".join(errors))

    if any(entry["has_resident_number"] for _, entry in data["personal_data"]):
        for _, logs in data["logs"]:
            logs["needs_two_years"] = True  # a resident number is a unique identifier, whatever was answered
    for section, (_, _, _, rules) in SECTIONS.items():
        for place, entry in data[section]:
            findings.extend(rules(place, entry, today))
    findings.extend(_who_rules(data, today))
    return sorted(findings, key=lambda finding: LEVELS.index(finding.level))


def load_inventory(path: str) -> object:
    """Read the JSON file. Raises ValueError, in Korean, when it cannot be read or has a key twice."""
    repeated: list[str] = []

    def no_repeats(pairs: list[tuple[str, object]]) -> dict:
        seen: dict = {}
        for key, value in pairs:
            if key in seen:  # json alone would silently keep only the last one
                repeated.append(f"{_shown(key)}: 한 괄호 안에 두 번 있습니다. 하나로 합치세요.")
            seen[key] = value
        return seen

    try:
        with open(path, encoding="utf-8-sig") as file:
            inventory = json.load(file, object_pairs_hook=no_repeats)
    except OSError as exc:
        raise ValueError("파일을 열 수 없습니다. 경로와 이름을 확인하세요.") from exc
    except UnicodeDecodeError as exc:
        raise ValueError("파일을 UTF-8 형식으로 다시 저장하세요.") from exc
    except (ValueError, RecursionError) as exc:
        where = f" {exc.lineno}번째 줄과 바로 윗줄에서 쉼표, 따옴표, 괄호를 확인하세요. 예와 아니요는 true와 false로 씁니다." if isinstance(exc, json.JSONDecodeError) else ""
        raise ValueError(f"JSON 형식이 아닙니다.{where}") from exc
    if repeated:
        raise ValueError("\n".join(repeated))
    return inventory


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description="한 달에 한 번, 회사의 보안 살림에서 빠진 것을 찾습니다.")
    parser.add_argument("path", metavar="파일", help="채워 넣은 JSON 파일")
    parser.add_argument("--today", metavar="YYYY-MM-DD", help="오늘 대신 쓸 날짜(시험용)")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse has already said what is wrong, in English
        if not exc.code:
            return 0  # --help
        print("점검할 파일 하나만 적으세요. 경로에 빈칸이 있으면 따옴표로 묶으세요.", file=sys.stderr)
        return 2
    try:
        today = datetime.date.today()
        if args.today is not None:
            today = _day(future=True)(args.today, today)
        inventory = load_inventory(args.path)
        findings = check_inventory(inventory, today)
    except ValueError as exc:
        print("점검하지 못했습니다. 아래를 고치고 다시 실행하세요. 모르는 답은 따옴표 없이 null로 쓰세요.", file=sys.stderr)
        print(exc, file=sys.stderr)
        return 2
    print(f"{today} 기준으로 점검했습니다.")
    print("적힌 개수: " + ", ".join(f"{title} {len(inventory.get(name) or ())}" for name, (_, title, _, _) in SECTIONS.items()
                                if name not in SINGLE))
    for f in findings:
        print(f"\n[{f.level}] {f.place} ({f.code})\n  문제: {f.problem}\n  할 일: {f.action}")
    counts = {level: sum(f.level == level for f in findings) for level in LEVELS}
    print("\n" + ", ".join(f"{level} {count}개" for level, count in counts.items()))
    if findings:
        print("끄거나 바꾸거나 지우기 전에 templates/sme-ops/README.md의 '고치기 전에 확인할 것'을 읽으세요.")
    if counts[BLOCKED] or counts[UNKNOWN]:
        print("막힘이나 모름이 남아 있어 통과가 아닙니다.")
        return 1
    print("막힘과 모름이 없습니다. 목록에서 빠진 서버나 계정이 없는지 한 번 더 보세요.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
