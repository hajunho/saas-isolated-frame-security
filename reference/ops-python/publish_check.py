"""Look for personal data and keys in a file before it is published or sent (Python 3.11+ stdlib only).

What it checks: resident and foreigner registration numbers, mobile phone numbers, e-mail addresses, payment
card numbers, keys and tokens, and account numbers that stand behind a word like "account". It reads txt,
csv, tsv, json, html, xml and md, and all text inside docx, xlsx, pptx, hwpx, odt and ods: also hidden sheets
and columns, comments, speaker notes, document properties and the workbook behind a pasted chart.

Why: lists of donors, results and patients were put on a homepage or mailed to a wrong address. Nobody had
noticed the registration numbers in a hidden column, on the second sheet or in an old copy of the table.

How to run, before the file goes out:

    python publish_check.py list.xlsx notice.hwpx
    python publish_check.py contact.html --allow phone,email

Exit code 0: nothing found. 1: take something out first. 2: it could not look inside, a person has to check.
The patterns come from ../backend-python-fastapi/security_gateway.py, so keep both folders together.

Honest limit: it knows the shape of numbers, not their meaning. Names, addresses, diagnoses, passport and
licence numbers are not found, nor a number that is spread over two cells or has two blanks or a slash inside. An
account number without dashes or below a column title is usually missed. Parcel numbers, the registration numbers of companies and a few bar codes
can have the same shape, so a person decides; five or more Korean bar codes are taken for a list of products. A
file with a picture inside is never a 0, but the preview picture, the printer settings and the fonts that office
programs add are skipped. It does not know whether the address of the mail is right.
"""
from __future__ import annotations

import argparse
import html
import io
import os
import re
import sys
import zipfile
from pathlib import Path
from typing import Iterator, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend-python-fastapi"))
from security_gateway import _luhn_valid, audit_text_pii_and_opsec  # noqa: E402

MAX_PARTS = 5_000
MAX_PART_BYTES = 50_000_000
MAX_TOTAL_BYTES = 100_000_000

TEXT_FILES = (".txt", ".csv", ".tsv", ".json", ".html", ".htm", ".xml", ".md")
OFFICE_FILES = {  # where the main text has to be
    ".docx": "word/", ".xlsx": "xl/", ".pptx": "ppt/", ".hwpx": "Contents/", ".odt": "content.xml", ".ods": "content.xml",
}
KINDS = {
    "kr_resident_or_foreigner_id": "주민등록번호나 외국인등록번호",
    "kr_mobile_phone": "휴대전화 번호",
    "email_address": "이메일 주소",
    "payment_card_pan": "카드 번호",
    "private_key_or_cloud_secret": "비밀 키나 토큰",
    "bank_account": "계좌번호",
}
ALLOW_WORDS = {"phone": "kr_mobile_phone", "email": "email_address", "account": "bank_account"}
PLACES = {  # where to look for a part in the office program
    ".rels": "링크", "embeddings/": "붙여 넣은 차트나 표의 원본", "notesslides/": "발표자 메모", "comments": "메모",
    "docprops/": "문서 속성", "meta.xml": "문서 속성", "sharedstrings": "셀, 숨긴 시트와 열 포함", "worksheets/": "시트, 숨긴 열 포함",
    "word/document": "본문", "contents/section": "본문", "content.xml": "본문", "slides/": "슬라이드",
}
CANNOT_LOOK = (
    "이 도구는 안을 볼 수 없으니 사람이 직접 확인해야 합니다. PDF, 그림, 암호를 건 파일은 만들기 전의 원본을, "
    "hwp·doc·xls는 hwpx·docx·xlsx로 다시 저장한 파일을 검사하세요."
)

# Characters that mean the same to a reader: full-width forms, other dashes, middle dots and spaces; invisible ones go.
_LOOKALIKES = {
    **{code: code - 0xFEE0 for code in range(0xFF01, 0xFF5F)},
    **dict.fromkeys((*range(0x2010, 0x2016), 0x2212, 0x2500, 0x3161, 0xFE63, 0xB7, 0x318D, 0x30FB), "-"),
    **dict.fromkeys((0xA0, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x3000), " "),
    **dict.fromkeys((0xAD, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)),
}
# The patterns want a number to stand alone, but words touch it: 전화010-1234-5678로, TEL010-..., scan_9001011234567.pdf.
# The underscores of a key (ghp_...) and in front of an @ stay.
_WORD_EDGE_RX = re.compile(
    r"[^\x00-\x7f]|(?<!gh[opsur])(?<!github)(?<!_pat)_(?!@)"
    r"|(?<=[A-Za-z])(?=\d{3,6}-\d|01[016789]\d{7,8}(?!\d))|(?:(?<=-\d{4})|(?<=-\d{7}))(?=[A-Za-z])"
)
# The shared pattern leaves out JCB (35), UnionPay (62) and the cards that only work in Korea (9).
_MORE_CARDS_RX = re.compile(r"(?<!\d)(?<!\d-)(?:35|62|9\d)\d\d([- ]?)\d{4}\1\d{4}\1\d{4}(?![\d-])")
# Some programs write the cell 9001011234567 as 9.001011234567E12.
_EXPONENT_RX = re.compile(r"(?<![\w.])\d\.\d+[Ee]\+?(?:0?9|1[0-2])(?![\w.])")
# 12.3456789012345 is a calculated value, but 1.01012345678 is the first phone number of a list.
_CALCULATED_RX = re.compile(r"(?<!\d)0\.\d{10,}|(?<=\d\d)\.\d{13,}|(?<=\d)\.\d{14,}")
# One in five bar codes of Korean products (880..., the last digit is a check digit) has the shape of a registration number.
_BAR_CODE_RX = re.compile(r"(?<![\d.-])880\d{10}(?![\d-])")
# A spreadsheet drops the zero in front of a number. Alone in a cell or line, 1023456789 was 010-2345-6789
# (after 010 comes 2 to 9), and 501013234567 was 050101-3234567 (born from 2001 to 2009). Some add ".0".
_LOST_ZERO_RX = re.compile(r"(?<![^,;\t\n])(?:10[2-9]\d{4}(?!000)\d{3}|[1-9]\d{4}[3478]\d{6})(?=(?:\.0)?(?:[,;\t\n]|\Z))")
_ACCOUNT_WORD_RX = re.compile(r"계좌|예금주|account", re.IGNORECASE)
_DASHED_NUMBER_RX = re.compile(r"(?<![\d-])\d+(?:-\d+)+(?![\d-])")
_PHONE_RX = re.compile(r"0\d{1,2}-\d{3,4}-\d{4}")
_JSON_ESCAPE_RX = re.compile(r"\\(?:u([0-9a-fA-F]{4})|.)", re.DOTALL)
# Neighbouring tags, with the indentation between them. A reader does not see them inside a number if one is
# a text run, bold type or a mark of the office program, and none ends a paragraph, a cell or a line.
_TAGS_RX = re.compile(r"(?:<[^<>]*>(?:[ \t\r]*\n\s*(?=<))?)+")
_RUN_RX = re.compile(
    r"</?(?:[\w.-]+:)?(?:r|t|run|span|a|b|i|u|s|em|strong|font|mark|small|su[bp]|ins|del|nobr|wbr"
    r"|markpen\w+|bookmark[\w-]*|(?:insert|delete)(?:Begin|End)|soft-page-break)[\s/>]",
    re.IGNORECASE,
)
_END_RX = re.compile(
    r"</?(?:[\w.-]+:)?(?:p|h\d?|br|cr|tab|line-?break|si|is|comment|tr|td|th|li|dt|dd|div|option)[\s/>]",
    re.IGNORECASE,
)
_SIGN_RX = re.compile(r"<(?:[\w.-]+:)?(?:(noBreakHyphen|hyphen)|nbSpace|fwSpace)\b[^<>]*>")  # a tag for one dash or blank
# Written into a page or an xml file: a picture, or a format that packs its text or splits it up.
_PACKED_RX = re.compile(
    r";\s*base64,|bin(?:ary-?)?data>|^(?:\{\\rtf|%PDF-|Content-Transfer-Encoding:)", re.IGNORECASE | re.MULTILINE
)
_MEDIA_RX = re.compile(r"\.(?:png|jpe?g|gif|bmp|tiff?|emf|wmf|wdp|webp|mp[34]|m4[av]|wav|wm[av]|avi|mov)$", re.IGNORECASE)
# Made by the office program itself: previews of the text that is checked anyway, printer settings, fonts.
_DERIVED_RX = re.compile(
    r"^(?:docProps/thumbnail\.|Thumbnails/|Preview/PrvImage\.|ObjectReplacements/|layout-cache$)"
    r"|/printerSettings\d*\.bin$|\.(?:odttf|fntdata|ttf|otf)$",
    re.IGNORECASE,
)


def decode(data: bytes, encodings: Sequence[str] = ("utf-8-sig", "cp949")) -> str:
    """Read utf-16 with BOM, utf-8 or cp949 (Korean Windows). ValueError if nothing fits."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        encodings = ("utf-16",)
    for encoding in encodings:
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        if "\0" not in text:  # a NUL means: another encoding, or no text at all
            return text
    raise ValueError("글자를 읽을 수 없는 파일입니다.")


def count_accounts(text: str) -> int:
    """Numbers like 110-234-567890 with a word like "account" in the 20 characters before them."""
    return sum(
        10 <= len(number[0].replace("-", "")) <= 14
        and bool(_ACCOUNT_WORD_RX.search(text[max(0, number.start() - 20) : number.start()]))
        and not (_PHONE_RX.fullmatch(number[0]) or audit_text_pii_and_opsec(number[0]))
        for number in _DASHED_NUMBER_RX.finditer(text)
    )


def count_values(text: str) -> dict[str, int]:
    """Return {kind of value: how often}. The values themselves are never returned."""
    text = text.translate(_LOOKALIKES).replace("%40", "@")  # %40 stands for it inside a link
    text = "\n".join(filter(None, map(str.strip, text.splitlines())))
    text = _EXPONENT_RX.sub(lambda m: f"{float(m[0]):.0f}", text)
    text = _CALCULATED_RX.sub("", text)
    text = re.sub(r"@\dx(?=[\w.-]*\.(?:png|jpe?g|webp|gif|svg|avif)\b)", "", text)  # logo@2x.png is no address
    apart = text  # an account number in front of a dash or "_" and the next number: 110-234-567890_20260102
    text = re.sub(r"(?<=\d) *[-_] *\n?(?=\d)", "-", text)  # 900101 - 1234567, 900101_1234567, or the line ends at the dash
    text = re.sub(r"(?<![\d-])(0\d{1,2})\) *(?=\d)", r"\1-", text)  # 010)1234-5678
    text = re.sub(r"(?<![\d.-])\+?82\)?(?=[- ]?10[- ]?\d{4}[- ]?\d{4}(?!\d))", "+82", text)  # 821012345678, +82)10-...
    text = _LOST_ZERO_RX.sub(r"0\g<0>", text)
    codes = {c for c in _BAR_CODE_RX.findall(text) if (sum(map(int, c[::2])) + 3 * sum(map(int, c[1::2]))) % 10 == 0}
    if len(codes) >= 5:  # a list of products, while a single one could be a person born in 1988
        text = _BAR_CODE_RX.sub(lambda m: "" if m[0] in codes else m[0], text)
    counts = {}
    for finding in audit_text_pii_and_opsec(_WORD_EDGE_RX.sub("|", text)):
        kind, _, number = finding.partition(":count=")
        counts[kind] = int(number or 1)
    if cards := sum(_luhn_valid(card[0]) for card in _MORE_CARDS_RX.finditer(text)):
        counts["payment_card_pan"] = counts.get("payment_card_pan", 0) + cards
    if accounts := max(count_accounts(text), count_accounts(apart)):
        counts["bank_account"] = accounts
    return counts


def joined_text(markup: str) -> str:
    """Text without tags. A number that bold type or a spelling mark had split is in one piece again."""

    def gap(tags: re.Match[str]) -> str:
        return "" if _RUN_RX.search(tags[0]) and not _END_RX.search(tags[0]) else "\n"

    markup = markup.replace("<!-- -->", "")  # React puts this between two pieces of one text
    markup = _SIGN_RX.sub(lambda sign: "-" if sign[1] else " ", markup)
    return html.unescape(_TAGS_RX.sub(gap, markup))


def find(name: str, text: str) -> dict[str, int]:
    """Count the values in the text of a file or of one part of an office file; `name` tells the format."""
    suffix = Path(name).suffix.lower()
    if suffix in (".txt", ".csv", ".tsv"):
        readings = [text.replace('"', "")]  # cells may stand in quotes
    elif suffix == ".json":
        readings = [text, _JSON_ESCAPE_RX.sub(lambda m: chr(int(m[1], 16)) if m[1] else "\n", text)]
    else:  # once with everything inside the tags, once as the reader sees it
        if suffix == ".md":
            text = re.sub(r"\\(?=[^A-Za-z0-9\s])|\*", "", text)  # 010\-1234\-5678 and **010**-1234-5678
        readings = [html.unescape(text), joined_text(text)]
    counts: dict[str, int] = {}
    for reading in dict.fromkeys(readings):
        for kind, count in count_values(reading).items():
            counts[kind] = max(count, counts.get(kind, 0))
    return counts


def office_parts(data: bytes) -> Iterator[tuple[str, Optional[str]]]:
    """Yield (part name, text) for everything in an office file. None: only a person can look at this part."""
    left = MAX_TOTAL_BYTES
    parts = 0
    todo = [("", data)]
    while todo:
        place, blob = todo.pop()
        parts += blob.count(b"PK\x01\x02")  # one for each part, counted before ZipFile() lists them all
        if parts > MAX_PARTS:
            raise ValueError("파일 안에 든 것이 너무 많습니다.")
        try:
            archive = zipfile.ZipFile(io.BytesIO(blob))
            if blob.count(b"PK\x01\x02", archive.start_dir) != len(archive.infolist()):
                raise zipfile.BadZipFile("damaged: the list of parts has more entries than zipfile sees")
        except Exception:  # zipfile reports broken data with many kinds of errors
            yield place, None
            continue
        with archive:
            for info in archive.infolist():
                name = f"{place} > {info.filename}" if place else info.filename
                if info.is_dir() or _DERIVED_RX.search(info.filename):
                    continue
                text = None
                if not _MEDIA_RX.search(name) and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    limit = min(MAX_PART_BYTES, left)
                    left -= limit  # a part that breaks off has used up its share
                    try:
                        with archive.open(info) as part:
                            content = part.read(limit + 1)  # the size in the header may be a lie
                        left += max(0, limit - len(content))
                        if len(content) <= limit:
                            if content.startswith(b"PK\x03\x04"):
                                todo.append((name, content))
                                continue
                            # In utf-16 without BOM the second byte of the first letter is zero
                            text = decode(content, ("utf-16-le",) if content[1:2] == b"\0" else ("utf-8-sig", "cp949"))
                    except Exception:  # broken, locked with a password, or no text
                        pass
                yield name, text


def check_file(path: str) -> tuple[list[tuple[str, str, int]], list[str]]:
    """Return ([(part, kind, count)], [parts that only a person can check]).

    OSError: cannot open the file. ValueError: cannot look inside at all.
    """
    name = os.path.basename(path)
    suffix = Path(name).suffix.lower()
    with open(path, "rb") as fh:
        if suffix not in TEXT_FILES and suffix not in OFFICE_FILES:
            raise ValueError("이 형식은 검사할 수 없습니다.")
        data = fh.read(MAX_TOTAL_BYTES + 1)
    if len(data) > MAX_TOTAL_BYTES:
        raise ValueError("파일이 너무 큽니다.")
    if suffix in OFFICE_FILES:
        texts = list(office_parts(data))
        if not any(part.startswith(OFFICE_FILES[suffix]) for part, _ in texts):
            raise ValueError("암호가 걸렸거나 깨졌거나 이름과 형식이 다른 파일입니다.")
    else:
        texts = [("", decode(data))]
        if not texts[0][1].strip():
            raise ValueError("빈 파일입니다.")
    findings = [("파일 이름", kind, count) for kind, count in count_values(name).items()]
    unseen = []
    for part, text in texts:
        if text is None or _PACKED_RX.search(text):
            unseen.append(part or "본문에 넣은 그림이나 파일")
        if text is not None:
            findings += [(part, kind, count) for kind, count in find(part or name, text).items()]
    return findings, unseen


def _shown(name: str) -> str:
    """The name for the output: on one line, and cut off if it contains a phone number or the like itself."""
    name = f"{name[:4]}..." if count_values(name) else name
    return "".join(char if char.isprintable() else "?" for char in name)


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="파일을 올리거나 보내기 전에 개인정보와 비밀 키가 들어 있는지 확인합니다.")
    ap.add_argument("files", nargs="+", metavar="FILE", help="검사할 파일")
    ap.add_argument("--allow", default="", metavar="WORDS", help="공개해도 되는 것: phone, email, account (쉼표로 구분)")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("명령을 잘못 썼습니다. 예: python publish_check.py 명단.xlsx", file=sys.stderr)
        return int(exc.code or 0)
    words = [word.strip() for word in args.allow.split(",") if word.strip()]
    if any(word not in ALLOW_WORDS for word in words):
        print("--allow에는 phone, email, account만 쓸 수 있습니다. 나머지는 허용할 수 없습니다.", file=sys.stderr)
        return 2
    allowed = {ALLOW_WORDS[word] for word in words}

    bad = unchecked = 0
    for path in args.files:
        print(f"[{_shown(path)}]")
        try:
            findings, unseen = check_file(path)
        except OSError:
            unchecked += 1
            print("  파일을 열 수 없습니다. 이름과 위치를 확인하세요.")
            continue
        except ValueError as exc:
            unchecked += 1
            print(f"  {exc} {CANNOT_LOOK}")
            continue
        for part, kind, count in findings:
            hint = next((f": {text}" for key, text in PLACES.items() if key in part.lower()), "")
            place = f" ({_shown(part)}{hint})" if part else ""
            note = " - 허용함" if kind in allowed else ""
            print(f"  {KINDS.get(kind, kind)} 모양: {count}곳{place}{note}")
        if unseen:
            more = f" 외 {len(unseen) - 5}개" if len(unseen) > 5 else ""
            print(f"  그림처럼 글자로 읽을 수 없는 부분: {', '.join(map(_shown, unseen[:5]))}{more}. {CANNOT_LOOK}")
        if not findings and not unseen:
            print("  찾은 것이 없습니다.")
        if any(kind not in allowed for _, kind, _ in findings):
            bad += 1
        elif unseen:
            unchecked += 1

    if bad:
        print(f"결과: 파일 {bad}개에서 개인정보나 비밀 키로 보이는 것을 찾았습니다. 아직 올리거나 보내지 마세요.")
        print("파일을 열어 그 내용을 확인하고 뺀 다음 다시 검사하세요. 법인등록번호나 바코드처럼 모양만 같은 숫자일 수도 있습니다.")
    if unchecked:
        print(f"결과: 파일 {unchecked}개는 다 확인하지 못했습니다. 사람이 확인한 뒤에 올리거나 보내세요.")
    if not bad and not unchecked:
        print("결과: 문제를 찾지 못했습니다. 이름, 주소, 병명, 두 칸에 나눠 적은 번호는 이 도구가 모르니 한 번 더 읽어 보세요.")
    return 1 if bad else 2 if unchecked else 0


if __name__ == "__main__":
    sys.exit(main())
