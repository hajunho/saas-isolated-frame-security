"""Regular look through the access log: who opened how many people's data, and what a person must ask about.

WHY: logs were kept for years and nobody ever read them, while staff looked up people without any reason.
Somebody else read a few records every day for two months and stayed below every limit per hour. The Korean
safety standard (Article 8(2)) wants a fixed interval for checking the access log and the downloads.

    python access_log_review.py access-2026-12.log --before access-2026-11.log --hours 8-20

It reads the lines that reference/backend-node/auditChain.js writes: one JSON object per line with `at`,
`actor`, `action`, `source`, `subject` and `result`. Your own program may write the same names. Run
verifyAuditChain() first: this tool believes what the log says.

It prints a page in Korean to fill in and keep: what is unusual, the downloads, and some entries picked at
random. Ask the person behind each picked entry what it was for. That question is the real protection.

Exit code: 0 = nothing unusual, 1 = there is something to ask about, 2 = the log could not be read completely.

Honest limit: it only counts. It does not know whether a look-up had a reason, and a theft that looks like
normal work stays invisible. Without --before it cannot tell what is normal for an account. It compares names
letter by letter, so the log needs the id of the account and not what somebody typed. Keep the output like the log
itself: it contains account names and customer numbers.
"""
from __future__ import annotations

import argparse
import datetime
import json
import random
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable

FIELDS = ("actor", "action", "source", "subject", "result")
# An action counts as a download when its name contains one of these
DOWNLOADS = ("export", "download", "print", "excel", "csv", "다운로드", "내려받기", "출력", "인쇄", "엑셀")
MAX_LINE = 20_000
SHOWN = 30  # questions and downloads on paper, the rest is counted


@dataclass
class Person:
    """What one account did in the period."""
    subjects: set[str] = field(default_factory=set)
    days: dict[datetime.date, set[str]] = field(default_factory=lambda: defaultdict(set))
    sources: set[str] = field(default_factory=set)
    off_hours: int = 0
    refused: int = 0
    entries: int = 0


@dataclass
class Log:
    people: dict[str, Person] = field(default_factory=lambda: defaultdict(Person))
    downloads: list[tuple[datetime.datetime, str, str, str]] = field(default_factory=list)
    sample: list[tuple[datetime.datetime, str, str, str]] = field(default_factory=list)
    days: Counter = field(default_factory=Counter)
    unreadable: list[int] = field(default_factory=list)
    entries: int = 0


def clean(text: str, limit: int = 60) -> str:
    """Names come from outside. Control characters in them could rewrite the screen of the reader."""
    shown = "".join(c if c.isprintable() else "?" for c in text)
    return shown if len(shown) <= limit else shown[:limit] + "..."


def read_log(lines: Iterable[str], *, hours: tuple[int, int] | None, utc_offset: float, sample: int, rng: random.Random) -> Log:
    log = Log()
    zone = datetime.timezone(datetime.timedelta(hours=utc_offset))
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            if len(line) > MAX_LINE:
                raise ValueError
            line.encode()  # fails for a line that was not UTF-8: names and "다운로드" would be unreadable in it
            entry = json.loads(line)
            actor, action, source, subject, result = (entry[name] for name in FIELDS)
            at = datetime.datetime.fromisoformat(entry["at"])
            if at.tzinfo is None or not all(isinstance(v, str) and v for v in (actor, action, source, subject, result)):
                raise ValueError
            at = at.astimezone(zone)
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            log.unreadable.append(number)
            continue
        person = log.people[actor]
        person.entries += 1
        person.subjects.add(subject)
        person.days[at.date()].add(subject)
        person.sources.add(source)
        if hours and not hours[0] <= at.hour < hours[1]:
            person.off_hours += 1
        if result.casefold() not in ("ok", "success", "allowed", "성공", "허용"):
            person.refused += 1
        log.days[at.date()] += 1
        log.entries += 1
        row = (at, actor, action, subject)
        if any(word in action.casefold() for word in DOWNLOADS):
            log.downloads.append(row)
        # Every entry has the same chance, without keeping the whole log in memory
        if len(log.sample) < sample:
            log.sample.append(row)
        elif sample and (place := rng.randrange(log.entries)) < sample:
            log.sample[place] = row
    return log


def unusual(log: Log, before: Log | None, max_people: int | None) -> list[str]:
    """Sentences about what does not fit. Simple comparisons that an owner can follow."""
    found, empty, logged = [], [], sorted(log.days)
    for day, after in zip(logged, logged[1:]):
        if (after - day).days > 60:
            found.append(f"{day} 다음 기록이 {after}에 있습니다. 기록이 멈췄습니까, 서버 시계가 틀렸습니까?")
        else:
            between = (day + datetime.timedelta(days=n) for n in range(1, (after - day).days))
            empty += [str(d) for d in between if d.weekday() < 5]
    if empty:
        found.append(f"기록이 하나도 없는 평일이 {len(empty)}일 있습니다: {', '.join(empty[:10])}. 쉬는 날이었습니까, 기록이 멈췄습니까?")
    for name, person in sorted(log.people.items(), key=lambda item: -len(item[1].subjects)):
        who, opened = clean(name), len(person.subjects)
        old = before.people.get(name) if before else None
        if max_people is not None and opened > max_people:
            found.append(f"{who}: {opened:,}명의 정보를 열었습니다. 정해 둔 {max_people:,}명보다 많습니다.")
        if before and old is None and opened >= 20:
            found.append(f"{who}: 지난 기간에는 없던 계정인데 {opened:,}명의 정보를 열었습니다.")
        if old and opened >= 20 and opened > 3 * len(old.subjects):
            found.append(f"{who}: 지난 기간 {len(old.subjects):,}명에서 {opened:,}명으로 세 배 넘게 늘었습니다.")
        most = max(map(len, person.days.values()))
        typical = sorted(map(len, person.days.values()))[(len(person.days) - 1) // 2]
        if most >= 20 and most > 5 * typical:
            day = max(person.days, key=lambda d: len(person.days[d]))
            found.append(f"{who}: {day}에 {most:,}명을 열었습니다. 평소 하루는 {typical:,}명입니다.")
        dates = {day.toordinal() for day in person.days}
        if opened >= 20 and any(sum(first + n in dates for n in range(20)) >= 19 for first in dates):
            found.append(f"{who}: 쉬는 날이 거의 없이 조회했습니다(조회한 날 {len(dates)}일). 사람이 쓰는 계정이 맞습니까? 프로그램용 키라면 읽는 양이 일에 맞습니까?")
        if person.off_hours >= 5 and person.off_hours >= 0.2 * person.entries:
            found.append(f"{who}: 업무 시간 밖의 기록이 {person.off_hours:,}건입니다(전체 {person.entries:,}건).")
        if person.refused >= 10 and person.refused >= 0.3 * person.entries:
            found.append(f"{who}: 거절된 시도가 {person.refused:,}건입니다(전체 {person.entries:,}건).")
        if old and (new := person.sources - old.sources) and len(person.sources) > len(old.sources) + 2:
            found.append(f"{who}: 지난 기간에 없던 접속 주소가 {len(new):,}개입니다.")
    return found


def report(log: Log, found: list[str]) -> str:
    def rows(entries: list[tuple[datetime.datetime, str, str, str]], shown: int | None = None) -> list[str]:
        out = [f"  [ ] {at:%m-%d %H:%M}  {clean(actor)}  {clean(action)}  {clean(subject)}  이유: ____________" for at, actor, action, subject in sorted(entries)[:shown]]
        rest = Counter(actor for _, actor, *_ in sorted(entries)[len(out):])  # nobody disappears behind the first lines
        return out + ([f"  ... 그 밖에 {rest.total():,}건: {', '.join(f'{clean(who)} {n:,}건' for who, n in rest.most_common())}"] if rest else [])

    period = f"{min(log.days)} ~ {max(log.days)}" if log.days else "기록 없음"
    out = ["접속기록 점검표", f"기간: {period}   기록 {log.entries:,}건   계정 {len(log.people):,}개", ""]
    if log.unreadable:
        shown = ", ".join(map(str, log.unreadable[:10]))
        out += [f"읽지 못한 줄이 {len(log.unreadable):,}개 있습니다(줄 번호 {shown}). 이 점검은 완전하지 않습니다.", ""]
    out += ["1. 물어볼 것"] + ([f"  [ ] {line}" for line in found[:SHOWN]] or ["  눈에 띄는 것이 없습니다. 그래도 3번은 물어봅니다." if log.entries else "  읽은 기록이 없어 점검하지 못했습니다."])
    if len(found) > SHOWN:
        out.append(f"  ... 그 밖에 {len(found) - SHOWN:,}건")
    out += ["", f"2. 내려받기와 출력 {len(log.downloads):,}건 (이유를 모두 확인합니다)"] + (rows(log.downloads, SHOWN) or ["  없음"])
    out += ["", "3. 무작위로 고른 기록 (담당자에게 왜 열었는지 물어봅니다)"] + (rows(log.sample) or ["  없음"])
    out += ["", "4. 많이 연 계정"]
    for name, person in sorted(log.people.items(), key=lambda item: -len(item[1].subjects))[:10]:
        out.append(f"  {clean(name)}: {len(person.subjects):,}명, {len(person.days)}일")
    return "\n".join([*out, "", "확인한 사람: ____________   날짜: ____________   조치한 것: ________________________"])


def _hours(text: str) -> tuple[int, int]:
    start, _, end = text.partition("-")
    if not (start.isdecimal() and end.isdecimal() and 0 <= int(start) < int(end) <= 24):
        raise argparse.ArgumentTypeError("8-20처럼 쓰세요.")
    return int(start), int(end)


def _count(text: str) -> int:
    if not text.isdecimal() or int(text) > 10**9:
        raise argparse.ArgumentTypeError("0 이상의 숫자로 쓰세요.")
    return int(text)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description="접속기록에서 물어볼 것을 골라 점검표로 보여 줍니다.")
    parser.add_argument("log", help="이번 기간의 접속기록 파일")
    parser.add_argument("--before", help="지난 기간의 접속기록 파일. 평소와 비교합니다.")
    parser.add_argument("--hours", type=_hours, help="업무 시간. 예: 8-20 (요일은 보지 않습니다)")
    parser.add_argument("--max-people", type=_count, help="한 계정이 이 기간에 열 수 있다고 정한 사람 수")
    parser.add_argument("--sample", type=_count, default=10, help="무작위로 고를 기록 수 (기본 10)")
    parser.add_argument("--utc-offset", type=float, default=9.0, help="표시할 시간대 (기본 9, 한국)")
    args = parser.parse_args(argv)
    logs = []
    try:
        for name in (args.log, *([args.before] if args.before else [])):
            with open(name, encoding="utf-8-sig", errors="surrogateescape") as lines:
                logs.append(read_log(lines, hours=args.hours, utc_offset=args.utc_offset, sample=args.sample, rng=random.SystemRandom()))
    except (OSError, ValueError, OverflowError) as error:
        print(f"기록을 읽지 못했습니다: {error}", file=sys.stderr)
        return 2
    log, before = logs[0], logs[1] if len(logs) > 1 else None
    found = unusual(log, before if before and before.entries else None, args.max_people)
    print(report(log, found))
    if log.unreadable or not log.entries or (before and (before.unreadable or not before.entries)):
        print("\n읽지 못한 줄이 있거나 기록이 비어 있습니다. 기록이 제대로 쌓이는지 먼저 확인하세요.", file=sys.stderr)
        return 2
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
