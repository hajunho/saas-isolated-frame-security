import contextlib
import datetime
import io
import json
import pathlib
import random
import shutil
import subprocess
import tempfile
import unittest

import access_log_review as review

KST = datetime.timezone(datetime.timedelta(hours=9))


def line(day, hour=10, actor="u-1", action="view_customer", subject="c-1", source="203.0.113.7", result="ok", **extra):
    at = datetime.datetime(2026, 12, 1, hour, tzinfo=KST) + datetime.timedelta(days=day - 1)
    return json.dumps({"at": at.astimezone(datetime.timezone.utc).isoformat().replace("+00:00", "Z"), "actor": actor, "action": action,
                       "source": source, "subject": subject, "result": result, **extra}, ensure_ascii=False) + "\n"


def workdays():
    return [d for d in range(1, 32) if datetime.date(2026, 12, d).weekday() < 5]


def normal_month():
    """Two people who each help three to five customers on every working day."""
    return [line(d, 9 + n, actor, subject=f"c-{d}-{actor}-{n}") for d in workdays() for actor in ("u-1", "u-2") for n in range(3 + d % 3)]


class AccessLogReview(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)

    def run_tool(self, lines, *options, before=None, raw=None):
        log = self.folder / "log.jsonl"
        log.write_bytes(raw if raw is not None else "".join(lines).encode())
        args = [str(log), *options]
        if before is not None:
            (self.folder / "before.jsonl").write_text("".join(before), encoding="utf-8")
            args += ["--before", str(self.folder / "before.jsonl")]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = review.main(args)
        return code, out.getvalue() + err.getvalue()

    def test_a_normal_month_still_asks_about_some_entries(self):
        code, out = self.run_tool(normal_month(), "--hours", "8-20", before=normal_month())
        self.assertEqual(code, 0, out)
        self.assertIn("눈에 띄는 것이 없습니다", out)
        self.assertEqual(out.count("이유: ____"), 10)
        self.assertIn("2026-12-01 ~ 2026-12-31", out)

    def test_a_slow_thief_who_never_takes_a_day_off(self):
        slow = [line(d, h, "report-key", subject=f"c-{d}-{h}") for d in range(1, 32) for h in range(0, 24, 3)]
        code, out = self.run_tool(normal_month() + slow, "--hours", "8-20", before=normal_month() + slow[:40])
        self.assertEqual(code, 1)
        for text in ("report-key: 지난 기간 40명에서 248명으로", "report-key: 쉬는 날이 거의 없이 조회했습니다(조회한 날 31일)", "report-key: 업무 시간 밖의 기록이 124건"):
            self.assertIn(text, out)
        self.assertNotIn("[ ] u-1:", out)

    def test_a_thief_who_starts_later_or_a_wrong_clock_do_not_hide_it(self):
        late = [line(d, subject=f"s-{d}", actor="late") for d in range(8, 32)]
        for extra in ([], [line(-20000, actor="late")], [line(-20000, actor="other")]):
            self.assertIn("late: 쉬는 날이 거의 없이", self.run_tool(normal_month() + late + extra)[1])
        six_days = [line(d, subject=f"s-{d}", actor="shop") for d in range(1, 32) if datetime.date(2026, 12, d).weekday() < 6]
        self.assertNotIn("shop: 쉬는 날", self.run_tool(normal_month() + six_days)[1])

    def test_a_clock_that_jumped_is_one_question_and_not_a_list_of_years(self):
        entry = json.dumps({**json.loads(line(1)), "at": "9990-01-01T00:00:00Z"}) + "\n"
        code, out = self.run_tool(normal_month() + [entry])
        self.assertEqual(code, 1)
        self.assertIn("2026-12-31 다음 기록이 9990-01-01에", out)
        self.assertNotIn("하나도 없는 평일", out)

    def test_one_day_with_far_more_than_usual(self):
        code, out = self.run_tool(normal_month() + [line(10, 14, "u-2", subject=f"bulk-{n}") for n in range(100)])
        self.assertEqual(code, 1)
        self.assertIn("u-2: 2026-12-10에 104명을 열었습니다", out)
        two_days = [line(1, subject="a")] + [line(2, subject=f"b-{n}") for n in range(500)]
        self.assertIn("평소 하루는 1명입니다", self.run_tool(two_days)[1])

    def test_own_limit_new_account_new_addresses_and_refusals(self):
        busy = [line(d, 10, "u-9", subject=f"n-{d}", source=f"198.51.100.{d}") for d in workdays()]
        code, out = self.run_tool(normal_month() + busy, "--max-people", "50", before=normal_month())
        self.assertEqual(code, 1)
        self.assertIn("정해 둔 50명보다 많습니다", out)
        self.assertIn("정해 둔 0명보다 많습니다", self.run_tool([line(1)], "--max-people", "0")[1])
        self.assertIn("u-9: 지난 기간에는 없던 계정인데 23명", out)
        code, out = self.run_tool(normal_month() + busy, before=normal_month() + busy[:1])
        self.assertIn("u-9: 지난 기간에 없던 접속 주소가 22개", out)
        code, out = self.run_tool(normal_month() + [line(3, 10, "u-5", subject=f"c-{n}", result="denied") for n in range(12)])
        self.assertIn("u-5: 거절된 시도가 12건", out)

    def test_where_each_question_begins(self):
        def many(n, hour=10, result="ok", days=(1,), tag="c", **more):
            return [line(d, hour, subject=f"{tag}-{d}-{k}", result=result, **more) for d in days for k in range(n)]

        def addresses(n):
            return [line(1, source=f"192.0.2.{k}") for k in range(n)]
        for text, silent, asked, before, options in (
            ("정해 둔 50명", many(50), many(51), None, ["--max-people", "50"]),
            ("없던 계정인데", many(19), many(20), [line(1, actor="u-2")], []),
            ("세 배 넘게", many(21), many(22), many(7), []),
            ("세 배 넘게", many(19), many(20), many(1), []),
            ("평소 하루는", many(4) + many(20, days=(2,)), many(4) + many(21, days=(2,)), None, []),
            ("평소 하루는", many(1) + many(19, days=(2,)), many(1) + many(20, days=(2,)), None, []),
            ("쉬는 날이 거의", many(2, days=range(1, 19)), many(2, days=range(1, 20)), None, []),
            ("쉬는 날이 거의", many(1, days=range(1, 20)), many(1, days=range(1, 21)), None, []),
            ("쉬는 날이 거의", many(2, days=[*range(1, 10), *range(11, 20), 21]), many(2, days=[*range(1, 10), *range(11, 21)]), None, []),
            ("업무 시간 밖", many(4, 20), many(5, 20), None, ["--hours", "8-20"]),
            ("업무 시간 밖", many(21) + many(5, 7), many(20) + many(5, 7), None, ["--hours", "8-20"]),
            ("업무 시간 밖", many(5, 19) + many(5, 8), many(5, 0), None, ["--hours", "8-20"]),
            ("업무 시간 밖", many(5, 0) + many(5, 23), many(5, 0), None, ["--hours", "0-24"]),
            ("거절된 시도", many(9, result="denied"), many(10, result="denied"), None, []),
            ("거절된 시도", many(21) + many(9, result="denied"), many(23) + many(10, result="denied"), None, []),
            ("접속 주소가", addresses(4), addresses(5), [line(1, source="192.0.2.0"), line(1, source="192.0.2.1")], []),
            ("다음 기록이", [line(1), line(61)], [line(1), line(62)], None, []),
        ):
            with self.subTest(text=text, asked=len(asked)):
                self.assertNotIn(text, self.run_tool(silent, *options, before=before)[1])
                if options != ["--hours", "0-24"]:
                    self.assertIn(text, self.run_tool(asked, *options, before=before)[1])

    def test_every_download_is_listed(self):
        names = ("export_customers", "CSV-download", "명단 다운로드", "엑셀 저장")
        code, out = self.run_tool(normal_month() + [line(4, 11, action=name) for name in names])
        self.assertIn("2. 내려받기와 출력 4건", out)
        for name in names:
            self.assertIn(name, out)
        code, out = self.run_tool(normal_month() + [line(4, 11, action="export", subject=f"c-{n}") for n in range(200)])
        self.assertIn("그 밖에 170건: u-1 170건", out)
        # Somebody whose only download comes after the lines that are shown
        code, out = self.run_tool([line(1, action="export")] * 30 + [line(2, actor="thief", action="export")])
        self.assertIn("그 밖에 1건: thief 1건", out)

    def test_the_whole_sample_is_shown(self):
        self.assertEqual(self.run_tool([line(1)] * 1200, "--sample", "1100")[1].count("이유: ____"), 1100)

    def test_working_days_without_any_entry(self):
        gap = [row for row in normal_month() if not any(f"2026-12-{d:02}T" in row for d in (15, 16))]
        code, out = self.run_tool(gap)
        self.assertEqual(code, 1)
        self.assertIn("평일이 2일 있습니다: 2026-12-15, 2026-12-16", out)

    def test_lines_that_cannot_be_read_are_counted_and_never_ignored(self):
        good = json.loads(line(1))
        broken = ["not json\n", "[]\n", "7\n", "null\n", json.dumps({**good, "actor": 7}) + "\n", json.dumps({**good, "at": "2026-12-01T10:00:00"}) + "\n",
                  json.dumps({**good, "at": "yesterday"}) + "\n", json.dumps({**good, "at": 1800000000}) + "\n", json.dumps({**good, "subject": ""}) + "\n",
                  json.dumps({k: v for k, v in good.items() if k != "result"}) + "\n", "[" * 15000 + "\n", '{"at":"' + "x" * 30000 + '"}\n',
                  json.dumps({**good, "at": "0001-01-01T00:00:00+14:00"}) + "\n"]
        code, out = self.run_tool(normal_month() + broken + ["\n", "  \n"])
        self.assertEqual(code, 2)
        self.assertIn(f"읽지 못한 줄이 {len(broken)}개", out)

    def test_empty_missing_and_odd_files(self):
        code, out = self.run_tool([])
        self.assertEqual(code, 2)
        self.assertNotIn("눈에 띄는 것이 없습니다", out)
        code, out = self.run_tool(normal_month(), before=[])  # nothing to compare with is not "everybody is new"
        self.assertEqual(code, 2)
        self.assertNotIn("없던 계정", out)
        # An old Korean encoding would turn every name into the same signs
        code, out = self.run_tool(None, raw=line(1, actor="김", action="다운로드").encode("cp949"))
        self.assertEqual(code, 2)
        self.assertIn("읽지 못한 줄이 1개 있습니다(줄 번호 1)", out)
        code, out = self.run_tool(None, raw=b"\xef\xbb\xbf" + line(1).encode() + b"\xff\xfe\x00\n")
        self.assertEqual(code, 2)
        self.assertIn("기록 1건", out)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(review.main([str(self.folder / "missing")]), 2)
        self.assertIn("읽지 못했습니다", err.getvalue())

    def test_names_cannot_rewrite_the_screen(self):
        code, out = self.run_tool([line(1, actor="u\x1b[2J\r\n눈에 띄는 것이 없습니다\u202e", subject="c" * 400)])
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)
        self.assertNotIn("c" * 61, out)
        self.assertIn("u?[2J??", out)

    def test_times_are_shown_in_korean_time(self):
        entry = {**json.loads(line(1)), "at": "2026-12-31T15:30:00.000Z"}
        code, out = self.run_tool([json.dumps(entry)])
        self.assertIn("2027-01-01 ~ 2027-01-01", out)
        code, out = self.run_tool([json.dumps(entry)], "--utc-offset", "0")
        self.assertIn("2026-12-31 ~ 2026-12-31", out)

    def test_every_entry_has_the_same_chance_to_be_picked(self):
        rng, picked = random.Random(1), [0] * 20
        rows = [line(1, subject=str(n)) for n in range(20)]
        for _ in range(2000):
            for *_, subject in review.read_log(rows, hours=None, utc_offset=9, sample=5, rng=rng).sample:
                picked[int(subject)] += 1
        self.assertTrue(all(400 < n < 600 for n in picked), picked)
        self.assertEqual(review.read_log(rows, hours=None, utc_offset=9, sample=0, rng=rng).sample, [])

    def test_wrong_options_are_refused(self):
        for options in (["--hours", "20-8"], ["--hours", "8-8"], ["--hours", "8-25"], ["--hours", "8"], ["--sample", "-1"], ["--max-people", "x"]):
            with self.assertRaises(SystemExit) as stop, contextlib.redirect_stderr(io.StringIO()):
                review.main(["log", *options])
            self.assertEqual(stop.exception.code, 2)
        for offset in ("99", "inf", "nan"):
            self.assertEqual(self.run_tool(normal_month(), "--utc-offset", offset)[0], 2)

    @unittest.skipUnless(shutil.which("node"), "needs Node.js")
    def test_reads_what_the_node_module_writes(self):
        module = pathlib.Path(__file__).resolve().parents[1] / "backend-node" / "auditChain.js"
        script = ("const {createAuditChain}=require(process.argv[1]);const log=createAuditChain({key:'k'.repeat(32),write:(l)=>{process.stdout.write(l)},nowFn:()=>1796000000});"
                  "log.record({actor:'u-1',action:'view_customer',source:'203.0.113.7',subject:'c-1',result:'ok'});")
        lines = subprocess.run(["node", "-e", script, str(module)], capture_output=True, check=True, timeout=30).stdout.decode()
        log = review.read_log(lines.splitlines(), hours=None, utc_offset=9, sample=1, rng=random.Random(1))
        self.assertEqual((log.entries, log.unreadable, list(log.people)), (1, [], ["u-1"]))


if __name__ == "__main__":
    unittest.main()
