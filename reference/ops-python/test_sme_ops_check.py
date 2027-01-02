"""Unit tests for the monthly housekeeping check, its example file and its guide."""
from __future__ import annotations

import contextlib
import datetime
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Iterator

import sme_ops_check
from sme_ops_check import BLOCKED, COPY, SECTIONS, SINGLE, UNKNOWN, WARNING, check_inventory, main

TODAY = datetime.date(2027, 1, 2)
ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "templates" / "sme-ops"
GONE = object()  # remove the key instead of replacing its value


def ago(days: int) -> str:
    return (TODAY - datetime.timedelta(days=days)).isoformat()


def good() -> dict:
    """A small company without a single finding. Every test changes something in it."""
    return {
        "backups": [{
            "name": "주문 DB", "primary_location": "서울 사무실", "every_hours": 24, "last_success": ago(1),
            "copies": [
                {"location": "서울 사무실", "offline_or_immutable": False, "deletable_with_daily_account": True},
                {"location": "부산 창고", "offline_or_immutable": True, "deletable_with_daily_account": False},
            ],
            "last_restore_test": ago(30), "restore_took_minutes": 40,
        }],
        "people": [
            {"id": "p1", "status": "active"},
            {"id": "p2", "status": "active", "left_on": None},
            {"id": "p3", "status": "left", "left_on": ago(40)},
        ],
        "accounts": [
            {"system": "관리자 화면", "account": "a1", "owner": "p1", "kind": "person", "admin": True, "mfa": True, "last_used": ago(1)},
            {"system": "주문 DB", "account": "a2", "owner": "p2", "kind": "service", "admin": False, "mfa": False, "last_used": ago(0)},
        ],
        "secrets": [{
            "name": "결제 키", "kind": "API 키", "owner": "p1", "stored_in": "secret_manager", "known_by": ["p2", "서버관리"],
            "last_rotated": ago(10), "max_age_days": 180, "expires": "none",
        }],
        "vendors": [
            {"name": "서버관리", "access": "remote", "always_open": False, "mfa": True, "separate_account": True,
             "notify_within_hours": 24, "contract_ends": "none", "shares_personal_data": True},
            {"name": "택배", "access": "api_key", "separate_account": True,
             "notify_within_hours": 12, "contract_ends": ago(-100), "shares_personal_data": True},
        ],
        "servers": [
            {"name": "쇼핑몰", "public": True, "in_use": True, "owner": "p1", "last_patched": ago(5),
             "support_ends": ago(-400), "open_admin_ports": [], "default_password_changed": True, "test_with_real_data": False},
            {"name": "카메라", "public": False, "in_use": True, "owner": "p2", "last_patched": ago(200),
             "support_ends": "none", "open_admin_ports": [80], "default_password_changed": True, "test_with_real_data": False},
        ],
        "exceptions": [{"name": "카메라 업데이트 미룸", "reason": "방문 기사 예약", "owner": "p2", "since": ago(20), "ends_on": ago(-10), "stopgap": "인터넷에서 떼어 둠"}],
        "personal_data": [{
            "name": "주문", "purpose": "배송", "has_resident_number": False, "encrypted": True,
            "retention_days": 1825, "oldest_record": ago(1000), "last_purge": "none",
        }],
        "logs": {"retention_days": 365, "needs_two_years": False, "copy_outside_server": True,
                 "last_review": ago(3), "alert_tested_on": ago(3), "night_and_weekend_alerts_to": "p1"},
        "incident_plan": {"decision_maker": "p1", "deputy": "p2", "contacts": ["KISA 118"], "last_drill": ago(100),
                          "notice_template_ready": True, "network_cut_decider": "p2", "outage_plan_ready": True},
        "money": {"can_pay_or_transfer": True, "two_person_approval": True, "daily_limit": 1000000, "allowed_accounts_only": True,
                  "changed_account_confirmed_by_phone": True},
    }


def changed(changes: dict) -> dict:
    """good() with some values replaced, for example {"secrets.0.owner": "p3"}."""
    inventory = good()
    for path, value in changes.items():
        *way, last = [int(step) if step.isdigit() else step for step in path.split(".")]
        spot = inventory
        for step in way:
            spot = spot[step]
        if value is not GONE:
            spot[last] = value
        elif isinstance(spot, list) or last in spot:
            del spot[last]
    return inventory


def found(changes: dict) -> list[tuple[str, str, str]]:
    return [(f.level, f.place, f.code) for f in check_inventory(changed(changes), TODAY)]


def questions() -> Iterator[tuple[str, str, str, tuple]]:
    """Every question in the file: (section, path in good(), key, its definition)."""
    for section, (_, _, shape, _) in SECTIONS.items():
        for key, question in shape.items():
            yield section, f"{section}.{key}" if section in SINGLE else f"{section}.0.{key}", key, question
    for key, question in COPY.items():
        yield "backups", f"backups.0.copies.1.{key}", key, question


class Rules(unittest.TestCase):
    def check(self, *cases: tuple[dict, list[tuple[str, str, str]]]) -> None:
        for changes, expected in cases:
            with self.subTest(changes=changes):
                self.assertEqual(found(changes), expected)

    def test_a_well_kept_company_has_no_findings(self) -> None:
        self.check(({}, []))

    def test_backup_age_in_whole_days(self) -> None:
        late, maybe = [(BLOCKED, "backups/주문 DB", "P16")], [(WARNING, "backups/주문 DB", "P16")]
        for every, last, expected in (
            (24, 2, []), (24, 3, late),
            (168, 14, []), (168, 15, late), (720, 60, []), (720, 61, late),
            (12, 1, []), (12, 2, late),
            # Every hour, last success "yesterday": this can be one hour ago or a day. Not silent, not blocked.
            (1, 0, []), (1, 1, maybe), (1, 2, late),
            (30, 2, []), (30, 3, maybe), (30, 4, late),
        ):
            self.check(({"backups.0.every_hours": every, "backups.0.last_success": ago(last)}, expected))

    def test_backup_copies(self) -> None:
        same = {"location": "서울 사무실", "offline_or_immutable": True, "deletable_with_daily_account": False}
        place = "backups/주문 DB"
        self.check(
            ({"backups.0.copies.0": GONE}, [(BLOCKED, place, "P16")]),
            ({"backups.0.copies": []}, [(BLOCKED, place, "P16")]),
            ({"backups.0.copies.1": same}, [(BLOCKED, place, "P23")]),
            ({"backups.0.copies.1": {**same, "location": " 서울사무실 "}}, [(BLOCKED, place, "P23")]),
            *(({"backups.0.copies.1": {**same, "location": near}}, [(BLOCKED, place, "P23")]) for near in ("서울 사무실 NAS", "서울")),
            ({"backups.0.copies.1.offline_or_immutable": False}, [(BLOCKED, place, "P16")]),
            ({"backups.0.copies.1.deletable_with_daily_account": True}, [(BLOCKED, place, "P16")]),
            ({"backups.0.copies.1.location": None}, [(UNKNOWN, f"{place}/copies/2번째", "P23")]),
            ({"backups.0.last_restore_test": ago(180)}, []),
            ({"backups.0.last_restore_test": ago(181)}, [(BLOCKED, place, "P16")]),
            ({"backups.0.restore_took_minutes": None}, [(UNKNOWN, place, "P16")]),
        )

    def test_people_who_left(self) -> None:
        self.check(
            ({"people.0.left_on": ago(-5)}, []),  # leaves next week
            ({"people.0.left_on": ago(0)}, []),  # the last day at work
            # Nobody changed the status: the accounts, keys and duties of this person are reported as well
            ({"people.1.left_on": ago(1)}, [
                (BLOCKED, "people/2번째", "P10"), (BLOCKED, "accounts/2번째(주문 DB)", "P10"), (BLOCKED, "servers/카메라", "P10, P13"),
                (BLOCKED, "exceptions/카메라 업데이트 미룸", "P10, P33"), (BLOCKED, "secrets/결제 키", "P07, P10"),
                (BLOCKED, "incident_plan", "P10, P20"), (BLOCKED, "incident_plan", "P10, P20")]),
            ({"people.2.left_on": None}, [(UNKNOWN, "people/3번째", "P10")]),
            # Left on an unknown day: nobody can say that the key was changed afterwards
            ({"people.2.left_on": None, "secrets.0.known_by": ["p3"]}, [(BLOCKED, "secrets/결제 키", "P07, P10"), (UNKNOWN, "people/3번째", "P10")]),
            ({"logs.night_and_weekend_alerts_to": "p3"}, [(BLOCKED, "logs", "P10, P20")]),
            # A mistyped id would hide that p3 has left; "nobody yet" is not somebody
            ({"logs.night_and_weekend_alerts_to": "P3"}, [(BLOCKED, "logs", "P19")]),
            ({"incident_plan.network_cut_decider": "담당자 없음"}, [(BLOCKED, "incident_plan", "P20")]),
            ({"incident_plan.deputy": "서버관리"}, []),
            ({"incident_plan.deputy": "택배", "vendors.1.contract_ends": ago(1), "vendors.1.access": "none", "vendors.1.shares_personal_data": False},
             [(BLOCKED, "incident_plan", "P10, P20")]),
            # Two missing answers are not "the account of somebody who left"
            ({"people.2.id": None, "accounts.1.owner": None, "servers.1.owner": None, "incident_plan.deputy": None}, [
                (UNKNOWN, "people/3번째", "P10"), (UNKNOWN, "accounts/2번째(주문 DB)", "P10"), (UNKNOWN, "servers/카메라", "P13"), (UNKNOWN, "incident_plan", "P20")]),
        )

    def test_accounts(self) -> None:
        first, second = "accounts/1번째(관리자 화면)", "accounts/2번째(주문 DB)"
        self.check(
            ({"accounts.0.owner": "p3"}, [(BLOCKED, first, "P10")]),
            ({"accounts.0.owner": "p9"}, [(BLOCKED, first, "P10")]),
            ({"accounts.0.owner": "서버관리"}, [(BLOCKED, first, "P10")]),  # a company is not one of our people
            ({"accounts.0.kind": "shared"}, [(BLOCKED, first, "P04")]),
            ({"accounts.1.kind": "shared", "accounts.1.mfa": True}, [(WARNING, second, "P04")]),
            ({"accounts.0.mfa": False}, [(BLOCKED, first, "P04")]),
            *(({"accounts.1.kind": kind, "accounts.1.ends_on": ago(-1)}, [(WARNING, second, "P04")]) for kind in ("person", "temporary")),  # mfa is off
            ({"accounts.0.last_used": ago(90)}, []),
            ({"accounts.0.last_used": ago(91)}, [(WARNING, first, "P13")]),
            # Made for a few days: without an end date nobody will ever switch it off
            ({"accounts.0.kind": "temporary"}, [(UNKNOWN, first, "P33")]),
            ({"accounts.0.kind": "temporary", "accounts.0.ends_on": ago(0)}, []),
            ({"accounts.0.kind": "temporary", "accounts.0.ends_on": ago(1)}, [(BLOCKED, first, "P33")]),
            ({"accounts.0.kind": "temporary", "accounts.0.ends_on": ago(-90)}, []),
            ({"accounts.0.kind": "temporary", "accounts.0.ends_on": ago(-91)}, [(WARNING, first, "P33")]),  # perhaps a mistyped year
            ({"accounts.0.ends_on": ago(-91)}, []),
            ({"accounts.1.ends_on": ago(1)}, [(BLOCKED, second, "P33")]),  # an end date counts for every kind
        )

    def test_secrets(self) -> None:
        place = "secrets/결제 키"
        unsafe = [(BLOCKED, place, "P06")]
        for store, expected in (("code", unsafe), ("laptop", unsafe), ("chat_or_mail", unsafe),
                                ("secret_manager", []), ("env_file_restricted", []), ("hardware", []), ("vendor", [])):
            self.check(({"secrets.0.stored_in": store}, expected))
        late = [(BLOCKED, place, "P07, P10")]
        nobody = [(BLOCKED, place, "P06, P10")]  # the owner has left, so nobody looks after the key
        for who, always in (({"secrets.0.known_by": ["p2", "p3"]}, []), ({"secrets.0.owner": "p3"}, nobody)):
            self.check(
                ({**who, "secrets.0.last_rotated": ago(41)}, always + late),
                ({**who, "secrets.0.last_rotated": ago(40)}, always + late),  # changed on the day p3 left: not enough
                ({**who, "secrets.0.last_rotated": ago(39)}, always),
            )
        self.check(
            # A company that knew the key and whose contract is over
            ({"vendors.0.contract_ends": ago(10), "vendors.0.access": "none", "vendors.0.deletion_confirmed_on": ago(9)}, late),
            ({"vendors.0.contract_ends": ago(11), "vendors.0.access": "none", "vendors.0.deletion_confirmed_on": ago(9)}, []),
            ({"vendors.0.contract_ends": ago(0)}, []),  # the last day of the contract
            ({"vendors.0.contract_ends": ago(1), "vendors.0.access": "none", "vendors.0.deletion_confirmed_on": ago(0)}, late),
            ({"secrets.0.last_rotated": None, "secrets.0.known_by": ["p3"]}, [(UNKNOWN, place, "P07")]),
            ({"secrets.0.known_by": ["p2", "p8", "p9"]}, [(BLOCKED, place, "P10")]),
            ({"secrets.0.owner": "서버관리"}, [(BLOCKED, place, "P10")]),
            # Nobody was named, but the owner at least can look it up. Nobody can read a key out of a device
            ({"secrets.0.known_by": []}, [(UNKNOWN, place, "P10")]),
            ({"secrets.0.known_by": [], "secrets.0.stored_in": "hardware"}, []),
            ({"secrets.0.known_by": [], "secrets.0.stored_in": "vendor"}, [(UNKNOWN, place, "P06, P11")]),
            # Kept by a company, but which one? Nobody would notice when its contract ends
            ({"secrets.0.stored_in": "vendor", "secrets.0.known_by": ["p2"]}, [(UNKNOWN, place, "P06, P11")]),
            ({"secrets.0.stored_in": "vendor", "secrets.0.known_by": None}, [(UNKNOWN, place, "P10")]),
            ({"secrets.0.owner": None}, [(UNKNOWN, place, "P06")]),
            ({"secrets.0.max_age_days": 10}, []),
            ({"secrets.0.max_age_days": 9}, [(BLOCKED, place, "P06, P07")]),
            ({"secrets.0.expires": ago(-31)}, []),
            ({"secrets.0.expires": ago(-30)}, [(WARNING, place, "P07")]),
            ({"secrets.0.expires": ago(0)}, [(WARNING, place, "P07")]),
            ({"secrets.0.expires": ago(1)}, [(BLOCKED, place, "P07")]),
        )

    def test_vendors(self) -> None:
        remote, key = "vendors/서버관리", "vendors/택배"
        self.check(
            ({"vendors.0.always_open": True}, [(BLOCKED, remote, "P05, P11")]),
            ({"vendors.0.always_open": None}, [(UNKNOWN, remote, "P05")]),
            ({"vendors.0.mfa": False}, [(BLOCKED, remote, "P05, P11")]),
            ({"vendors.0.mfa": GONE}, [(UNKNOWN, remote, "P05")]),
            ({"vendors.0.separate_account": False}, [(BLOCKED, remote, "P11")]),
            ({"vendors.0.separate_account": None}, [(UNKNOWN, remote, "P11")]),
            ({"vendors.1.mfa": False}, []),  # an API key has no second step
            ({"vendors.1.always_open": True}, [(BLOCKED, key, "P05, P11")]),  # an open door counts, whatever `access` says
            ({"vendors.1.separate_account": False}, [(BLOCKED, key, "P11")]),
            ({"vendors.1.separate_account": None}, [(UNKNOWN, key, "P11")]),
            ({"vendors.1.access": "data", "vendors.1.separate_account": False}, []),
            ({"vendors.1.notify_within_hours": None}, [(UNKNOWN, key, "P11")]),
            ({"vendors.1.notify_within_hours": 24}, []),
            ({"vendors.1.notify_within_hours": 25}, [(WARNING, key, "P11, P20")]),
            ({"vendors.1.contract_ends": ago(0)}, []),
            ({"vendors.1.contract_ends": ago(1)}, [(BLOCKED, key, "P11"), (BLOCKED, key, "P18")]),
            ({"vendors.1.contract_ends": ago(1), "vendors.1.shares_personal_data": False}, [(BLOCKED, key, "P11")]),
            ({"vendors.1.contract_ends": ago(1), "vendors.1.access": "none"}, [(BLOCKED, key, "P18")]),
            ({"vendors.1.contract_ends": ago(1), "vendors.1.access": "none", "vendors.1.deletion_confirmed_on": ago(0)}, []),
            # Confirmed for an earlier contract: more data was sent since then
            ({"vendors.1.contract_ends": ago(1), "vendors.1.access": "none", "vendors.1.deletion_confirmed_on": ago(2)}, [(BLOCKED, key, "P18")]),
            ({"vendors.1.contract_ends": ago(1), "vendors.1.access": "none", "vendors.1.deletion_confirmed_on": ago(1)}, []),
        )

    def test_servers(self) -> None:
        public, inside = "servers/쇼핑몰", "servers/카메라"
        self.check(
            ({"servers.0.last_patched": ago(30)}, []),
            ({"servers.0.last_patched": ago(31)}, [(BLOCKED, public, "P13")]),
            ({"servers.0.support_ends": ago(0)}, []),
            ({"servers.0.support_ends": ago(1)}, [(BLOCKED, public, "P13")]),
            ({"servers.1.support_ends": ago(1)}, [(BLOCKED, inside, "P13")]),
            ({"servers.0.in_use": False}, [(BLOCKED, public, "P13")]),
            ({"servers.1.in_use": False}, [(WARNING, inside, "P13")]),
            ({"servers.0.open_admin_ports": [22, 3389]}, [(BLOCKED, public, "P05")]),
            ({"servers.1.open_admin_ports": [1, 65535]}, []),
            ({"servers.1.default_password_changed": False}, [(BLOCKED, inside, "P24")]),
            ({"servers.1.default_password_changed": None}, [(UNKNOWN, inside, "P24")]),
            ({"servers.1.test_with_real_data": True}, [(BLOCKED, inside, "P18")]),
            ({"servers.1.owner": "p3"}, [(BLOCKED, inside, "P10, P13")]),
            ({"servers.1.owner": "p9"}, [(BLOCKED, inside, "P10")]),
        )

    def test_exceptions(self) -> None:
        place = "exceptions/카메라 업데이트 미룸"
        self.check(
            ({"exceptions.0.ends_on": ago(0)}, []),
            ({"exceptions.0.ends_on": ago(1)}, [(BLOCKED, place, "P33")]),
            ({"exceptions.0.ends_on": None}, [(UNKNOWN, place, "P33")]),  # "for now" without a day is for ever
            ({"exceptions.0.stopgap": "없음"}, [(UNKNOWN, place, "P33")]),
            ({"exceptions.0.since": ago(80)}, []),
            ({"exceptions.0.since": ago(81)}, [(WARNING, place, "P33")]),  # 91 days in all
            ({"exceptions.0.since": None}, [(UNKNOWN, place, "P33")]),
            ({"exceptions.0.owner": "p3"}, [(BLOCKED, place, "P10, P33")]),
            ({"exceptions.0.owner": "서버관리"}, [(BLOCKED, place, "P10")]),
        )

    def test_personal_data(self) -> None:
        place = "personal_data/주문"
        law = {"personal_data.0.has_resident_number": True, "personal_data.0.legal_basis_for_resident_number": "소득세법 제164조", "logs.retention_days": 730}
        self.check(
            (law, []),
            *(({**law, "personal_data.0.legal_basis_for_resident_number": basis}, [(BLOCKED, place, "P18")])
              for basis in (None, "없음", "해당 없음", "찾는 중", "세무서 제출용")),  # no article of a law
            ({**law, "personal_data.0.encrypted": False}, [(BLOCKED, place, "P17")]),
            # A resident number means two years of logs, although needs_two_years says false
            ({**law, "logs.retention_days": 729}, [(BLOCKED, "logs", "P19")]),
            ({"personal_data.0.encrypted": False}, []),
            ({"personal_data.0.retention_days": 1000}, []),
            ({"personal_data.0.retention_days": 999}, [(BLOCKED, place, "P18")]),
            ({"personal_data.0.retention_days": 0}, [(BLOCKED, place, "P18")]),
            ({"personal_data.0.retention_days": None}, [(UNKNOWN, place, "P18")]),
        )

    def test_logs(self) -> None:
        self.check(
            ({"logs.retention_days": 364}, [(BLOCKED, "logs", "P19")]),
            ({"logs.retention_days": 0}, [(BLOCKED, "logs", "P19")]),
            ({"logs.needs_two_years": True, "logs.retention_days": 729}, [(BLOCKED, "logs", "P19")]),
            ({"logs.needs_two_years": True, "logs.retention_days": 730}, []),
            ({"logs.copy_outside_server": False}, [(BLOCKED, "logs", "P19, P20")]),
            ({"logs.last_review": ago(31)}, []),
            ({"logs.last_review": ago(32)}, [(BLOCKED, "logs", "P19")]),
            ({"logs.alert_tested_on": ago(180)}, []),
            ({"logs.alert_tested_on": ago(181)}, [(WARNING, "logs", "P19")]),
            *(({"logs.night_and_weekend_alerts_to": nobody}, [(BLOCKED, "logs", "P19")]) for nobody in (None, GONE, "", "  ", "없음", "-", "None")),
        )

    def test_incident_plan_and_money(self) -> None:
        self.check(
            ({"incident_plan.contacts": []}, [(BLOCKED, "incident_plan", "P20")]),
            ({"incident_plan.last_drill": ago(365)}, []),
            ({"incident_plan.last_drill": ago(366)}, [(BLOCKED, "incident_plan", "P20")]),
            ({"incident_plan.notice_template_ready": False}, [(BLOCKED, "incident_plan", "P20")]),
            ({"incident_plan.outage_plan_ready": False}, [(BLOCKED, "incident_plan", "P32")]),
            ({"incident_plan.deputy": "미정"}, [(UNKNOWN, "incident_plan", "P20")]),
            ({"incident_plan.deputy": "p1"}, [(BLOCKED, "incident_plan", "P20")]),  # the decision maker again
            ({"incident_plan.deputy": None, "incident_plan.decision_maker": None}, [(UNKNOWN, "incident_plan", "P20")] * 2),
            ({"incident_plan.deputy": "p3"}, [(BLOCKED, "incident_plan", "P10, P20")]),
            ({"money.daily_limit": True}, []),
            *(({f"money.{key}": False}, [(BLOCKED, "money", "P21, P22")]) for key in ("two_person_approval", "daily_limit", "allowed_accounts_only")),
            *(({f"money.{key}": GONE}, [(UNKNOWN, "money", "P21, P22")]) for key in ("two_person_approval", "daily_limit", "allowed_accounts_only")),
            ({"money": {"can_pay_or_transfer": False, "changed_account_confirmed_by_phone": True}}, []),
            # Also a company whose system cannot send money pays bills
            ({"money": {"can_pay_or_transfer": False, "changed_account_confirmed_by_phone": False}}, [(BLOCKED, "money", "P27")]),
            ({"money": {"can_pay_or_transfer": False}}, [(UNKNOWN, "money", "P27")]),
            ({"money.can_pay_or_transfer": None}, [(UNKNOWN, "money", "P21, P22")]),
        )

    def test_the_worst_comes_first(self) -> None:
        levels = [level for level, _, _ in found({"backups.0.every_hours": 1, "secrets.0.owner": None, "money.daily_limit": False})]
        self.assertEqual(levels, [BLOCKED, UNKNOWN, WARNING])


class NothingUnknownPasses(unittest.TestCase):
    def test_every_section_is_required(self) -> None:
        for section in SECTIONS:
            for value in (GONE, None):
                with self.subTest(section=section, value=value):
                    self.assertIn((UNKNOWN, section), [(level, place) for level, place, _ in found({section: value})])
        self.assertEqual([(f.level, f.place) for f in check_inventory({}, TODAY)], [(UNKNOWN, section) for section in SECTIONS])

    def test_an_empty_list_needs_a_reason(self) -> None:
        for section in SECTIONS.keys() - set(SINGLE):
            with self.subTest(section=section):
                self.assertIn((UNKNOWN, section), [(level, place) for level, place, _ in found({section: []})])
                reason = found({section: [], "none_because": {section: "혼자 일합니다"}})
                self.assertNotIn(section, [place for _, place, _ in reason])
        for no_reason in (None, {}, {"vendors": None}, {"vendors": ""}, {"vendors": "없음"}, {"servers": "하나도 없습니다"}):
            with self.subTest(none_because=no_reason):
                self.assertIn((UNKNOWN, "vendors", "P11"), found({"vendors": [], "none_because": no_reason, "secrets.0.known_by": []}))

    def test_every_missing_answer_is_reported(self) -> None:
        for _, path, key, (_, _, _, *optional) in questions():
            for value in (None, GONE, ""):
                with self.subTest(path=path, value=value):
                    unknown = [f for f in check_inventory(changed({path: value}), TODAY) if f.level == UNKNOWN and f"({key})" in f.problem]
                    # The optional ones that apply to good() are covered one by one in Rules
                    self.assertTrue(unknown or optional)
        # Everything asked, nothing answered
        empty = {section: {} if section in SINGLE else [{}] for section in SECTIONS}
        findings = check_inventory(empty, TODAY)
        required = [path for _, path, _, (_, _, _, *optional) in questions() if not optional and ".copies." not in path]
        self.assertEqual(len([f for f in findings if f.level == UNKNOWN]), len(required))

    def test_words_that_are_no_answer(self) -> None:
        for word in ("없음", "해당 없음", "(해당사항 없음)", "아직 없음.", "없습니다", "모름", "모르겠음", "미정", "미지정", "미확인", "확인 중", "확인 필요",
                     "몰라요", "모릅니다.", "없어요", "안 함", "준비 중",
                     "--", "…", "X", "None", "null", "unknown", "N/A", "no", "TBD", "TODO"):
            with self.subTest(word=word):
                self.assertEqual(found({"personal_data.0.purpose": word}), [(UNKNOWN, "personal_data/주문", "P18")])

    def test_odd_values_are_an_error_or_a_finding_but_never_a_crash(self) -> None:
        odd = [None, "", " ", "없음", "none", 0, -1, 1.5, 10**30, float("inf"), float("nan"), True, False, [], {}, [None], [[]], [""], "\ud800", "9999-12-31", ago(0)]
        for _, path, _, _ in questions():
            for value in odd:
                with self.subTest(path=path, value=value), contextlib.suppress(ValueError):
                    check_inventory(changed({path: value}), TODAY)


class InputErrors(unittest.TestCase):
    def message(self, inventory: object) -> str:
        with self.assertRaises(ValueError) as caught:
            check_inventory(inventory, TODAY)
        return str(caught.exception)

    def test_wrong_types_name_the_exact_place(self) -> None:
        places = {"backups": "backups/주문 DB", "people": "people/1번째", "accounts": "accounts/1번째(관리자 화면)", "secrets": "secrets/결제 키",
                  "vendors": "vendors/서버관리", "servers": "servers/쇼핑몰", "exceptions": "exceptions/카메라 업데이트 미룸", "personal_data": "personal_data/주문"}
        for section, path, key, _ in questions():
            place = places.get(section, section)
            if key in ("name", "system"):
                place = f"{section}/1번째"  # the label itself is wrong
            if ".copies." in path:
                place += "/copies/2번째"
            with self.subTest(path=path):
                self.assertTrue(self.message(changed({path: {"x": 1}})).startswith(f"{place}/{key}: "))

    def test_look_alike_types_are_refused(self) -> None:
        for path, value in (
            ("accounts.0.mfa", "true"), ("accounts.0.mfa", 1), ("backups.0.every_hours", "24"), ("backups.0.every_hours", True),
            ("backups.0.every_hours", 0), ("backups.0.restore_took_minutes", 0), ("vendors.0.notify_within_hours", 0), ("money.daily_limit", 0),
            ("servers.0.open_admin_ports", ["22"]), ("servers.0.open_admin_ports", [0]), ("servers.0.open_admin_ports", [65536]), ("servers.0.open_admin_ports", [True]),
            ("accounts.0.kind", "Person"), ("secrets.0.stored_in", "notebook"), ("secrets.0.known_by", "p2"), ("secrets.0.known_by", ["p2", None]),
            ("secrets.0.known_by", ["모름"]), ("incident_plan.contacts", [""]), ("incident_plan.deputy", 7),
            ("backups.0.last_success", "2027.01.01"), ("backups.0.last_success", "20270101"), ("backups.0.last_success", "2026-02-30"),
            ("backups.0.last_success", "2027-01-01T03:00"), ("backups.0.last_success", "none"), ("backups.0.last_success", "9999-12-31"),
            ("backups", {}), ("logs", []), ("people", "p1"), ("people.0", "p1"), ("backups.0", "주문 DB"), ("backups.0.name", "주문\u200bDB"),
            ("backups.0.copies.0", None), ("none_because", []), ("none_because", {"vendors": 1}),
        ):
            with self.subTest(path=path, value=value):
                self.message(changed({path: value}))
        for inventory in (None, [], "x", 1):
            with self.subTest(inventory=inventory):
                self.message(inventory)
        self.assertIn("false로 쓰세요", self.message(changed({"money.daily_limit": "없음"})))
        self.assertIn("/known_by: 2번째 값", self.message(changed({"secrets.0.known_by": ["p2", 7]})))

    def test_only_these_dates_may_lie_in_the_future(self) -> None:
        dates = set()
        for _, path, key, (_, read, *_) in questions():
            try:
                is_date = isinstance(read(ago(0), TODAY), datetime.date)
            except ValueError:
                is_date = False
            if not is_date:
                continue
            dates.add(key)
            with self.subTest(path=path):
                check_inventory(changed({path: ago(0)}), TODAY)
                if key in ("left_on", "support_ends", "expires", "contract_ends", "ends_on"):
                    check_inventory(changed({path: ago(-1)}), TODAY)
                else:
                    self.assertIn(f"/{key}: 아직 오지 않은 날짜", self.message(changed({path: ago(-1)})))
        self.assertEqual(len(dates), 17)

    def test_typing_mistakes_in_keys_are_reported(self) -> None:
        for path, line in (
            ("backup", "backup: "), ("backups.0.last_sucess", "backups/주문 DB/last_sucess: "), ("backups.0.copies.0.place", "backups/주문 DB/copies/1번째/place: "),
            ("logs.review", "logs/review: "), ("people.0.name", "people/1번째/name: "), ("none_because.logs", "none_because/logs: "),
        ):
            with self.subTest(path=path):
                inventory = changed({"none_because": {}, path: "x"})
                self.assertTrue(self.message(inventory).startswith(line + "모르는 이름입니다."))

    def test_all_mistakes_are_reported_at_once(self) -> None:
        text = self.message(changed({"backups.0.every_hours": "24", "logs.review": 1, "money.daily_limit": "많이"}))
        self.assertEqual([line.split(":")[0] for line in text.splitlines()], ["backups/주문 DB/every_hours", "logs/review", "money/daily_limit"])

    def test_names_must_be_unique(self) -> None:
        for path, value, place in (("people.1.id", "p1", "people/2번째"), ("vendors.1.name", "서버관리", "vendors/서버관리"),
                                   ("vendors.1.name", "p3", "vendors/p3"), ("servers.1.name", "쇼핑몰", "servers/쇼핑몰"),
                                   ("exceptions.1", good()["exceptions"][0], "exceptions/카메라 업데이트 미룸")):
            with self.subTest(path=path, value=value):
                inventory = good()
                inventory["exceptions"].append({"name": "다른 예외"})
                section, number, *key = path.split(".")
                if key:
                    inventory[section][int(number)][key[0]] = value
                else:
                    inventory[section][int(number)] = value
                self.assertIn(f"{place}: 같은 이름", self.message(inventory))

    def test_secrets_and_names_are_never_repeated(self) -> None:
        pasted = "AK" + "IA" + "ABCDEFGH" + "12345678"
        for path in ("secrets.0.name", "secrets.0.stored_in", "secrets.0.owner", "backups.0.every_hours", "accounts.0.system", "incident_plan.contacts"):
            with self.subTest(path=path):
                text = self.message(changed({path: pasted}))
                self.assertNotIn(pasted[:5], text)
        for path, value, private in ((f"secrets.0.{pasted}", "x", pasted[:5]), ("people.0.name", "홍길동", "홍길동"), ("logs.우리 회사 전화", "x", "우리 회사")):
            with self.subTest(path=path):
                self.assertNotIn(private, self.message(changed({path: value})))
        for key in ("01234567-89ab-cdef-0123-456789abcdef", "abcdEFGH0123/" * 3 + "x"):
            self.assertIn("접속키처럼", self.message(changed({"secrets.0.name": key})))
        check_inventory(changed({"backups.0.name": "warehouse orders productiondatabaseserver"}), TODAY)  # a long word is no key


class CommandLine(unittest.TestCase):
    def run_main(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def run_file(self, content: bytes | str | dict) -> tuple[int, str, str]:
        if isinstance(content, dict):
            content = json.dumps(content, ensure_ascii=False)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.json"
            path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
            return self.run_main(str(path), "--today", TODAY.isoformat())

    def test_exit_codes(self) -> None:
        shared = {"accounts.1.kind": "shared", "accounts.1.mfa": True}
        for changes, expected in (({}, 0), (shared, 0), ({"money.daily_limit": None}, 1), ({"money.daily_limit": False}, 1)):
            with self.subTest(changes=changes):
                code, out, err = self.run_file(changed(changes))
                self.assertEqual((code, err), (expected, ""))
                self.assertEqual("통과가 아닙니다" in out, expected == 1)
                self.assertEqual("고치기 전에 확인할 것" in out, bool(changes))
        self.assertIn("[주의] accounts/2번째(주문 DB) (P04)", self.run_file(changed(shared))[1])
        self.assertIn("막힘 1개, 모름 0개, 주의 0개", self.run_file(changed({"money.daily_limit": False}))[1])

    def test_the_date_is_today_unless_told_otherwise(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.json"
            path.write_text("{}", encoding="utf-8")
            code, out, _ = self.run_main(str(path))
            self.assertEqual(code, 1)
            self.assertIn("백업 0, 직원 0, ", out)
            self.assertIn(out[:10], {(datetime.date.today() - datetime.timedelta(days=days)).isoformat() for days in (0, 1)})
            self.assertEqual(self.run_main(str(path), "--today", "2099-01-01")[0], 1)

    def test_files_that_cannot_be_checked(self) -> None:
        text = json.dumps(good(), ensure_ascii=False)
        for content, hint in (
            ("", "JSON 형식이 아닙니다"), ("{", "JSON"), ('{\n"backups": []\n"people": []}', "3번째 줄과 바로 윗줄"), ('{"a": True}', "true와 false"), ("null", "중괄호"), ("[]", "중괄호"),
            ("[" * 200_000, "JSON"), ('{"backups": ' + "1" * 5000 + "}", "JSON"), (text.encode("cp949"), "UTF-8"), (text.encode("utf-16"), "UTF-8"),
            (text[:-1] + ', "accounts": []}', "accounts: 한 괄호 안에 두 번"), (text.replace('"mfa": true', '"mfa": false, "mfa": true', 1), "mfa: 한 괄호 안에 두 번"),
        ):
            with self.subTest(hint=hint, content=content[:30]):
                code, out, err = self.run_file(content)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(hint, err)
        self.assertEqual(self.run_file(text.encode("utf-8-sig"))[0], 0)  # Windows Notepad may add a byte order mark

    def test_wrong_calls(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(self.run_main(folder)[0], 2)
            self.assertEqual(self.run_main(str(Path(folder) / "missing.json"))[0], 2)
        for args in ((), ("C:/My", "Company/inventory.json"), ("inventory.json", "--tody", "2027-01-02")):
            with self.subTest(args=args):
                code, out, err = self.run_main(*args)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("점검할 파일 하나만 적으세요", err)
        self.assertEqual(self.run_main("--help")[0], 0)
        for day in ("", "2027-02-30", "오늘"):
            self.assertEqual(self.run_main(str(GUIDE / "inventory.example.json"), "--today", day)[0], 2)

    def test_people_and_account_names_stay_off_the_screen(self) -> None:
        inventory = changed({
            "people.1": {"id": "private-id", "status": "left", "left_on": ago(5)}, "accounts.1.owner": "private-id", "accounts.1.account": "private-account",
            "secrets.0.known_by": ["private-id", "private-stranger"], "servers.1.owner": "private-id", "exceptions.0.owner": "private-id", "logs.night_and_weekend_alerts_to": "private-id",
            "incident_plan": {"decision_maker": "private-id", "deputy": "private-id", "contacts": ["private-phone"], "network_cut_decider": "private-id"},
        })
        code, out, err = self.run_file(inventory)
        self.assertEqual(code, 1)
        self.assertNotIn("private", out + err)

    def test_a_console_without_korean_letters_does_not_crash(self) -> None:
        example = str(GUIDE / "inventory.example.json")
        for args, expected in (([example, "--today", TODAY.isoformat()], 1), (["missing.json"], 2), ([], 2)):
            with self.subTest(args=args), io.TextIOWrapper(io.BytesIO(), encoding="ascii") as console:
                with contextlib.redirect_stdout(console), contextlib.redirect_stderr(console):
                    self.assertEqual(main(args), expected)
        # Once as a real program: the exit code must reach the caller
        done = subprocess.run([sys.executable, "-W", "error", sme_ops_check.__file__, example, "--today", TODAY.isoformat()],
                              capture_output=True, env={**os.environ, "PYTHONIOENCODING": "ascii"}, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (1, b""))


class ExampleAndGuide(unittest.TestCase):
    def test_the_guide_shows_the_real_output_of_the_example(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([str(GUIDE / "inventory.example.json"), "--today", "2027-01-02"])
        self.assertEqual(code, 1)
        self.assertEqual({level for level in (BLOCKED, UNKNOWN, WARNING) if f"[{level}]" in out.getvalue()}, {BLOCKED, UNKNOWN, WARNING})
        out.getvalue().encode("cp949")  # every letter exists on a Korean Windows console
        guide = (GUIDE / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"```text\n{out.getvalue().strip()}\n```", guide)
        self.assertIn("\n### 고치기 전에 확인할 것\n", guide)  # the output sends the reader there

    def test_the_guide_explains_every_key_choice_and_problem_code(self) -> None:
        guide = (GUIDE / "README.md").read_text(encoding="utf-8")
        source = Path(sme_ops_check.__file__).read_text(encoding="utf-8")
        for section, _, key, _ in questions():
            part = guide.split(f"### `{section}`", 1)[1].split("\n### ", 1)[0]
            with self.subTest(section=section, key=key):
                self.assertIn(f"| `{key}` |", part)
        choices = re.findall(r'"(\w+)"', " ".join(re.findall(r"(?:_one_of\(|_STORES = \()([^)*]+)\)", source)))
        self.assertGreater(len(choices), 15)
        for choice in choices:
            self.assertIn(f"`{choice}`", guide)
        catalogue = json.loads((ROOT / "docs" / "KOREA_INCIDENTS_2025_2026.json").read_text(encoding="utf-8"))
        names = {problem["id"]: problem["name_ko"] for problem in catalogue["problems"]}
        for code in set(re.findall(r"\bP\d\d\b", source)):
            self.assertIn(f"| [{code}](../../docs/KOREA_INCIDENTS_2025_2026.md#{code.lower()}) | {names[code]} |", guide)


if __name__ == "__main__":
    unittest.main()
