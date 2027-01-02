"""Unit tests for publish_check.py. All names and numbers are invented."""
from __future__ import annotations

import contextlib
import io
import random
import struct
import tempfile
import time
import tracemalloc
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import publish_check as pc

ID, PHONE, EMAIL, CARD, ACCOUNT = "900101-1234567", "010-1234-5678", "hong@example.com", "4111-1111-1111-1111", "110-234-567890"
# In pieces, so that secret scanners do not take it for a real key
KEY = "AK" + "IA" + "IOSFODNN7EXAMPLE"
RRN, TEL, MAIL, PAN, SECRET, BANK = pc.KINDS  # the finding codes, in the order of the table
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 504  # also the start of every office file with a password


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = pc.main(list(argv))
    return code, out.getvalue()


def zipped(parts: dict[str, str | bytes]) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in parts.items():
            archive.writestr(name, content)
    return data.getvalue()


def set_field(data: bytes, local_offset: int, central_offset: int, fmt: str, value: int) -> bytes:
    """Change one header field of the last part of a zip file, in the part and in the directory."""
    changed = bytearray(data)
    for signature, offset in ((b"PK\x03\x04", local_offset), (b"PK\x01\x02", central_offset)):
        struct.pack_into(fmt, changed, changed.rfind(signature) + offset, value)
    return bytes(changed)


class FileTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def write(self, name: str, content: str | bytes | dict[str, str | bytes]) -> str:
        data = zipped(content) if isinstance(content, dict) else content.encode() if isinstance(content, str) else content
        path = self.tmp / name
        path.write_bytes(data)
        return str(path)

    def found(self, name: str, content: str | bytes | dict[str, str | bytes]) -> set[tuple[str, str]]:
        findings, unseen = pc.check_file(self.write(name, content))
        self.assertEqual(unseen, [])
        return {(part, kind) for part, kind, _ in findings}


class TestText(FileTest):
    def test_all_kinds_are_counted_and_no_value_is_printed(self) -> None:
        text = f"이름,{ID}\n{ID},{PHONE}\n{EMAIL} {CARD}\n{KEY}\n예금주 홍길동 {ACCOUNT}\n"
        self.assertEqual(pc.count_values(text), {RRN: 2, TEL: 1, MAIL: 1, PAN: 1, SECRET: 1, BANK: 1})
        code, output = run(self.write("list.csv", text))
        self.assertEqual(code, 1)
        self.assertIn("주민등록번호나 외국인등록번호 모양: 2곳", output)
        for value in (ID, PHONE, EMAIL, CARD, KEY, ACCOUNT):
            self.assertNotIn(value[:5], output.replace(str(self.tmp), ""))

    def test_numbers_the_way_korean_text_writes_them(self) -> None:
        for text, kind in (
            (f"주민번호{ID}입니다", RRN), (f"{ID}_진단서", RRN), (f"진단서_{ID}.pdf", RRN), ("900101 - 1234567", RRN),
            ("９００１０１－１２３４５６７", RRN), ("900101\u20131234567", RRN), ("900101\u20111234567", RRN), ("9001011234567", RRN),
            ("900101\u00ad-1234\u200b567", RRN), ("1) 900101-1234567", RRN), ("1.900101-1234567", RRN), ("ID900101-5234567", RRN),
            (f"전화{PHONE}로 주세요", TEL), ("010)1234-5678", TEL), ("(010) 1234-5678", TEL),
            ("010\u00a01234\u00a05678", TEL), ("010ㅡ1234ㅡ5678", TEL), ("010·1234ㆍ5678", TEL), ("010・1234・5678", TEL),
            (f"메일{EMAIL}으로", MAIL), (f"키:{KEY}입니다", SECRET), ("카드4111 1111 1111 1111번", PAN),
            ("1.01012345678", TEL), ("10.01012345678", TEL), ("1.9001011234567", RRN),
            (f"TEL{PHONE}FAX02-123-4567", TEL), (f"{ID}abc", RRN), ("821012345678", TEL), ("8.21012345678E11", TEL),
            ("82-10-1234-5678", TEL), ("(+82)10-1234-5678", TEL), ("+82) 10-1234-5678", TEL), ("+82 (0)10-1234-5678", TEL),
            # In the names of files and fields
            (f"hong_{ID}.pdf", RRN), (f"{ID}_scan_2", RRN), ("scan_9001011234567_2.pdf", RRN), ("900101_1234567", RRN),
            (f"user_{PHONE}", TEL), ("tel_01012345678", TEL), ("010_1234_5678", TEL), ("HP01012345678", TEL),
            ("hong_@example.com", MAIL), ("?to=hong%40example.com", MAIL), (f"{EMAIL}_old", MAIL), (f"old_{KEY}", SECRET),
            ("old_gh" + "p_" + "1a" * 12, SECRET), ("git" + "hub_pat_" + "1a" * 12, SECRET),
            # The line ends at the dash
            ("900101-\n1234567", RRN), ("010-1234- \r\n 5678", TEL),
            # JCB, UnionPay and a card that only works in Korea
            ("3530111333300000", PAN), ("6200 0000 0000 0005", PAN), ("1.9999-9999-9999-9995", PAN), ("카드-9999999999999995", PAN),
            # A spreadsheet has dropped the zero in front: 010-2345-6789 and 050101-3234567
            ("이름\t전화\n홍길동\t1023456789", TEL), ("홍길동,501013234567,서울", RRN), ("1.023456789E9", TEL), ("5.01013234567E11", RRN),
            ("이름,전화\n홍길동,1023456789.0", TEL), ("1.023456789e+09", TEL), ("9.001011234567000e+12", RRN),
        ):
            self.assertEqual(pc.count_values(text), {kind: 1}, text)

    def test_harmless_numbers(self) -> None:
        for text in (
            "", "2026-12-31 18:00", "접수번호 20261231-0001", "평균 12.3456789012345점", "0.4123456789012349", "0.9001011234567",
            "1234.9001011234567", "7.4123456789012349", "대표전화 02-123-4567", "123-45-67890", "900101-1******", "010-****-5678",
            '<img srcset="logo@2x.png 2x, logo@3x-3f2a.webp 3x">', "1821012345678", "820101234567", "4111-1111-1111-1112",
            "버전 3.11.15", "260102건1234567원",
            "번호 1023456789", "1023456789원", "1050000000", "1012345678", "501011234567", "513013234567",
            "9999-9999-9999-9994", "12349999999999999995", "1234-9999-9999-9999-9995", "0.6200000000000005",
            "KakaoTalk_20260102_123456789.jpg", "https://app.example.com/%40shop/a%401.2.3",
        ):
            self.assertEqual(pc.count_values(text), {}, text)
        self.assertEqual(pc.count_values("kim@2x.example"), {MAIL: 1})

    def test_list_of_products_is_no_list_of_persons(self) -> None:
        codes = ["8801011000001", "8801021000008", "8801031000005", "8801041000002", "8801051000009"]
        self.assertEqual(pc.count_values(",".join(codes)), {})
        self.assertEqual(pc.count_values(",".join(codes[:4] * 2)), {RRN: 8})  # too few different ones to be sure
        for person in ("9001011234567", "8801011000007", ID):  # the second one begins like a bar code
            self.assertEqual(pc.count_values(",".join([*codes, person])), {RRN: 1}, person)

    def test_account_number_needs_a_word_in_front(self) -> None:
        for text in (
            f"입금계좌: 나라은행 {ACCOUNT}", f"예금주 홍길동\n{ACCOUNT}", f"Account No. {ACCOUNT}", f"계좌{'가' * 18}{ACCOUNT}",
            "계좌 3333-01-1234567", "계좌 1234-56-7890", "계좌 (2026-01-02) 123456-78-901234", "계좌 110 - 234 - 567890",
            f"계좌_{ACCOUNT}_20260102.jpg", f"계좌 {ACCOUNT} - 2026년까지",
        ):
            self.assertEqual(pc.count_values(text), {BANK: 1}, text)
        for text in (
            ACCOUNT, f"주문번호 {ACCOUNT}", f"계좌{'가' * 19}{ACCOUNT}", f"{ACCOUNT} 계좌", "계좌 110234567890", "계좌 12-345-6789",
            "계좌 1234-5678-9012-345", "계좌 문의 02-1234-5678", "계좌이체 2026-01-02",
        ):
            self.assertEqual(pc.count_values(text), {}, text)
        self.assertEqual(pc.count_values(f"예금주 홍길동 {PHONE}, 계좌 {ID}"), {TEL: 1, RRN: 1})

    def test_values_hidden_by_tags_and_escapes(self) -> None:
        for name, text, kind in (
            ("a.html", "<p>900101<b>-1234567</b></p>", RRN), ("a.html", "<td>&#57;00101&#45;1234567</td>", RRN),
            ("a.html", f"<!-- {ID} -->", RRN), ("a.html", f"<input type='hidden' value='{ID}'>", RRN),
            ("a.htm", f'<a href="mailto:{EMAIL}">메일</a>', MAIL), ("a.md", "전화: 010-<span>1234</span>-5678", TEL),
            ("a.md", "전화: 010\\-1234\\-5678", TEL), ("a.md", "**900101**-1234567", RRN),
            ("a.html", "<p>900101<!-- -->-<!-- -->1234567</p>", RRN),
            ("a.html", "<p>9001<del>01</del><ins>-</ins><nobr>1234567</nobr></p>", RRN),
            ("a.xml", f"<user><tel>{PHONE}</tel></user>", TEL), ("a.xml", f"<user tel='{PHONE}'/>", TEL),
            ("a.json", '{"memo": "\\uc804\\ud654\\n010-1234-5678"}', TEL), ("a.json", '["\\u0030\\u0031\\u0030-1234-5678"]', TEL),
            ("a.csv", '"홍길동","1023456789"\r\n', TEL), ("a.html", "<td>\n    1023456789\n  </td>", TEL),
        ):
            self.assertEqual(self.found(name, text), {("", kind)}, (name, text))

    def test_neighbours_are_not_glued_together(self) -> None:
        for name, text in (
            ("a.html", "<tr><td>260102</td><td>1234567</td></tr>"), ("a.html", "<td><b>260102</b></td><td><b>1234567</b></td>"),
            ("a.html", "<li><a>260102</a></li><li><a>1234567</a></li>"), ("a.html", "260102<br>1234567"),
            ("a.html", "<section>260102</section><!-- --><section>1234567</section>"),
            ("a.xml", "<day>260102</day><sum>1234567</sum>"), ("a.csv", "260102,1234567"), ("a.tsv", "260102\t1234567"),
            ("a.html", "<input type='hidden' value='1023456789'>"),  # a number of the program, not a cell
        ):
            self.assertEqual(self.found(name, text), set(), text)

    def test_picture_inside_a_page_needs_a_person(self) -> None:
        picture = "data:image/png;base64,iVBORw0KGgo="
        for name, text in (
            ("a.html", f'<p>공지</p><img src="{picture}">'), ("a.md", f"![명단]({picture})"),
            # "Save as XML" in Word, two generations
            ("a.xml", "<pkg:binaryData>iVBORw0KGgo=</pkg:binaryData>"), ("a.xml", '<w:binData w:name="a">iVBORw0KGgo=</w:binData>'),
            ("a.txt", "%PDF-1.7\n1 0 obj"),  # with the wrong name
        ):
            self.assertEqual(run(self.write(name, text))[0], 2, text)
        self.assertEqual(run(self.write("a.html", f'<p>{ID}</p><img src="{picture}">'))[0], 1)

    def test_encodings(self) -> None:
        text = f"홍길동의 번호는 {ID}"
        for encoding in ("utf-8", "utf-8-sig", "cp949", "utf-16"):
            self.assertEqual(self.found("a.txt", text.encode(encoding)), {("", RRN)}, encoding)
        self.assertEqual(self.found("a.txt", b"\xfe\xff" + text.encode("utf-16-be")), {("", RRN)})
        for data in (text.encode("utf-16-le"), text.encode("utf-32"), b"\x80\xff caf\xe9 ", PNG, OLE, b"", b"\xef\xbb\xbf", b" \r\n"):
            code, output = run(self.write("a.txt", data))
            self.assertEqual(code, 2, data[:20])
            self.assertIn(pc.CANNOT_LOOK, output)

    def test_awkward_text_does_not_take_long(self) -> None:
        started = time.perf_counter()
        for text in ("<a>" + "\n" * 300_000, "1" + " " * 300_000, "<" * 300_000, "1-" * 150_000, "<t>1</t>" * 40_000):
            pc.find("a.xml", text)
        self.assertLess(time.perf_counter() - started, 10)


class TestOffice(FileTest):
    def test_docx(self) -> None:
        document = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="w"><w:body>'
            '<w:p w:rsidR="00A1"><w:r><w:t>번호 9001</w:t></w:r><w:proofErr w:type="gramStart"/><w:r><w:rPr><w:b/></w:rPr>'
            '<w:t>01-12</w:t></w:r><w:r>\n  <w:t xml:space="preserve">34567</w:t></w:r></w:p>'
            "<w:p><w:r><w:t>Kim</w:t><w:tab/><w:t>010-12</w:t></w:r><w:r><w:t>34-5678</w:t></w:r></w:p>"
            "<w:p><w:r><w:t>계좌 110</w:t><w:noBreakHyphen/><w:t>234</w:t><w:noBreakHyphen/><w:t>567890</w:t></w:r></w:p>"
            "</w:body></w:document>"
        )
        self.assertEqual(self.found("a.docx", {
            "[Content_Types].xml": "<Types/>",
            "word/document.xml": document,
            "word/comments.xml": f"<w:comments><w:comment w:id='1'><w:p><w:r><w:t>{CARD}</w:t></w:r></w:p></w:comment></w:comments>",
            "word/_rels/document.xml.rels": f'<Relationships><Relationship Target="mailto:{EMAIL}"/></Relationships>',
            "docProps/custom.xml": f"<Properties><property><vt:lpwstr>{PHONE}</vt:lpwstr></property></Properties>",
        }), {
            ("word/document.xml", RRN), ("word/document.xml", TEL), ("word/document.xml", BANK), ("word/comments.xml", PAN),
            ("word/_rels/document.xml.rels", MAIL), ("docProps/custom.xml", TEL),
        })

    def test_xlsx_with_hidden_sheet_and_column(self) -> None:
        self.assertEqual(self.found("a.xlsx", {
            "xl/workbook.xml": '<workbook><sheets><sheet name="공개"/><sheet name="원본" state="hidden"/></sheets></workbook>',
            "xl/worksheets/sheet1.xml": '<worksheet><cols><col min="3" max="3" hidden="1"/></cols><sheetData><row>'
            '<c r="A1" t="s"><v>0</v></c><c r="C1"><v>1023456789</v></c></row></sheetData></worksheet>',
            "xl/worksheets/sheet2.xml": '<worksheet><sheetData><row><c r="A1"><v>9.001011234567E12</v></c></row></sheetData></worksheet>',
            "xl/worksheets/sheet3.xml": f'<x:worksheet><x:c t="str"><x:f>A1&amp;B1</x:f><x:v>{ID}</x:v></x:c></x:worksheet>',
            "xl/worksheets/sheet4.xml": '<worksheet><sheetData><row><c r="A1" s="1"><v>501013234567</v></c></row></sheetData></worksheet>',
            "xl/sharedStrings.xml": "<sst><si><r><t>900101</t></r><r><rPr><b/></rPr><t>-1234567</t></r></si></sst>",
            "xl/comments1.xml": f"<comments><comment><text><r><t>{EMAIL}</t></r></text></comment></comments>",
            "xl/pivotCache/pivotCacheRecords1.xml": f'<pivotCacheRecords><r><s v="{PHONE}"/></r></pivotCacheRecords>',
        }), {
            ("xl/worksheets/sheet1.xml", TEL), ("xl/worksheets/sheet2.xml", RRN), ("xl/worksheets/sheet3.xml", RRN),
            ("xl/worksheets/sheet4.xml", RRN), ("xl/sharedStrings.xml", RRN), ("xl/comments1.xml", MAIL),
            ("xl/pivotCache/pivotCacheRecords1.xml", TEL),
        })

    def test_pptx_notes_and_the_workbook_behind_a_chart(self) -> None:
        workbook = zipped({"xl/workbook.xml": "<workbook/>", "xl/sharedStrings.xml": f"<sst><si><t>{ID}</t></si></sst>"})
        self.assertEqual(self.found("a.pptx", {
            "ppt/slides/slide1.xml": "<p:sld><a:p><a:r><a:t>실적</a:t></a:r></a:p></p:sld>",
            "ppt/notesSlides/notesSlide1.xml": "<p:notes><a:p><a:r><a:t>010-12</a:t></a:r><a:r><a:t>34-5678</a:t></a:r></a:p></p:notes>",
            "ppt/embeddings/Microsoft_Excel_Sheet1.xlsx": workbook,
        }), {
            ("ppt/notesSlides/notesSlide1.xml", TEL), ("ppt/embeddings/Microsoft_Excel_Sheet1.xlsx > xl/sharedStrings.xml", RRN),
        })

    def test_hwpx_odt_ods(self) -> None:
        self.assertEqual(self.found("a.hwpx", {
            "mimetype": "application/hwp+zip",
            "Contents/section0.xml": '<hs:sec><hp:p id="0"><hp:run charPrIDRef="1"><hp:t>900101</hp:t></hp:run>'
            '<hp:run charPrIDRef="2"><hp:t>-12<hp:markpenBegin color="#FFFF00"/>34567</hp:t></hp:run></hp:p>'
            "<hp:p><hp:run><hp:t>계좌(나라은행)<hp:fwSpace/>110-234-567890, 010<hp:nbSpace/>1234<hp:nbSpace/>5678</hp:t></hp:run></hp:p></hs:sec>",
            "Preview/PrvText.txt": f"<이름><{PHONE}>\r\n",
            "Preview/PrvImage.png": PNG,
        }), {*(("Contents/section0.xml", kind) for kind in (RRN, BANK, TEL)), ("Preview/PrvText.txt", TEL)})
        self.assertEqual(self.found("a.odt", {
            "content.xml": '<office:text><text:p>900101<text:span text:style-name="T1">-1234567</text:span></text:p></office:text>',
            "meta.xml": f"<office:meta><dc:creator>{EMAIL}</dc:creator></office:meta>",
            "Thumbnails/thumbnail.png": PNG, "layout-cache": b"\0\1\0", "Configurations2/accelerator/current.xml": "",
        }), {("content.xml", RRN), ("meta.xml", MAIL)})
        self.assertEqual(self.found("a.ods", {
            "content.xml": f'<table:table table:display="false"><table:table-cell><text:p>{PHONE}</text:p></table:table-cell></table:table>',
        }), {("content.xml", TEL)})

    def test_clean_files_pass(self) -> None:
        for name, parts in (
            ("a.docx", {"word/document.xml": "<w:document><w:p><w:r><w:t>공지</w:t></w:r></w:p></w:document>", "docProps/Thumbnail.jpeg": PNG,
                        "word/fonts/Nanum-regular.ttf": b"\0\1\0\0\0\x0f"}),
            ("a.xlsx", {
                "xl/worksheets/sheet1.xml": '<row><c r="A1"><v>260102</v></c><c r="B1"><v>1234567</v></c><c r="C1"><v>0.4123456789012349</v></c>'
                '<c t="inlineStr"><is><t>900101</t></is></c><c t="inlineStr"><is><t>1234567</t></is></c></row>',
                "xl/printerSettings/printerSettings1.bin": b"\0\1\2", "xl/customProperty1.bin": "0".encode("utf-16-le"),
            }),
        ):
            code, output = run(self.write(name, parts))
            self.assertEqual(code, 0, output)
            self.assertIn("한 번 더 읽어 보세요", output)

    def test_pictures_and_foreign_objects_need_a_person(self) -> None:
        document = {"word/document.xml": "<w:document/>"}
        for name, content in (
            ("word/media/image1.png", PNG), ("word/embeddings/oleObject1.bin", OLE), ("word/embeddings/Sheet1.xlsx", OLE),
            ("word/embeddings/broken.docx", zipped(document)[:60]), ("word/unknown.dat", bytes(range(256))),
            ("word/comments.xml", f"<w:t>{ID}</w:t>".encode("utf-16-be")),  # without a BOM
            # Some web programs write the whole text of a document into such a part
            ("word/afchunk.mht", "MIME-Version: 1.0\r\nContent-Transfer-Encoding: base64\r\n\r\nOTAwMTAxLTEyMzQ1Njc=\r\n"),
            ("word/afchunk.rtf", "{\\rtf1 {\\b 900101}-1234567}"),
        ):
            path = self.write("a.docx", {**document, name: content})
            self.assertEqual(pc.check_file(path), ([], [name]))
            code, output = run(path)
            self.assertEqual(code, 2, output)
            self.assertIn(name, output)
            self.assertIn(pc.CANNOT_LOOK, output)
        code, output = run(self.write("a.docx", {"word/document.xml": f"<w:t>{ID}</w:t>", "word/media/image1.png": PNG}))
        self.assertEqual(code, 1)  # what was found counts more than what was not seen
        self.assertIn("word/media/image1.png", output)

    def test_locked_damaged_and_renamed_files(self) -> None:
        good = zipped({"[Content_Types].xml": "<Types/>", "word/document.xml": f"<w:t>{ID}</w:t>"})
        short = bytearray(zipped({"word/document.xml": "<w:document/>", "word/comments.xml": f"<w:t>{ID}</w:t>"}))
        first, second, end = short.find(b"PK\x01\x02"), short.rfind(b"PK\x01\x02"), short.rfind(b"PK\x05\x06")
        struct.pack_into("<H", short, first + 32, end - second)  # in the list, the second part is now a comment of the first
        for name, data in (
            ("password.docx", OLE), ("password.odt", zipped({"content.xml": random.Random(1).randbytes(2000)})),
            ("locked.docx", set_field(good, 6, 8, "<H", 1)), ("method.docx", set_field(good, 8, 10, "<H", 12)),
            ("checksum.docx", set_field(good, 14, 16, "<I", 1)), ("cut.docx", good[:-30]), ("empty.docx", b""), ("list.docx", bytes(short)),
            ("nothing.docx", zipped({})), ("text.docx", b"hello"), ("other.docx", zipped({"readme.txt": "hello"})), ("renamed.xlsx", good),
        ):
            code, output = run(self.write(name, data))
            self.assertEqual(code, 2, (name, output))
            self.assertIn(pc.CANNOT_LOOK, output)

    def test_zip_bombs_are_not_unpacked(self) -> None:
        big = zipped({"word/document.xml": "<w:document/>", "word/big.xml": b" " * 30_000_000})
        with mock.patch.multiple(pc, MAX_PART_BYTES=100_000, MAX_TOTAL_BYTES=250_000, MAX_PARTS=50):
            for data in (big, set_field(big, 22, 24, "<I", 10), set_field(big, 22, 24, "<I", 2**32 - 2)):
                path = self.write("a.docx", data)
                tracemalloc.start()
                self.assertEqual(pc.check_file(path), ([], ["word/big.xml"]))
                self.assertLess(tracemalloc.get_traced_memory()[1], 5_000_000)  # and not 30 MB
                tracemalloc.stop()
            parts = {f"word/{number}.xml": b" " * 90_000 for number in range(5)}
            self.assertEqual(pc.check_file(self.write("a.docx", parts)), ([], ["word/2.xml", "word/3.xml", "word/4.xml"]))
            inner = zipped({"word/document.xml": b" " * 90_000})
            for _ in range(5):  # one file inside the other
                inner = zipped({"word/document.xml": b" " * 90_000, "word/embeddings/a.docx": inner})
            self.assertTrue(pc.check_file(self.write("a.docx", inner))[1])
            for name, data in (
                ("a.docx", zipped({f"word/{number}.xml": "" for number in range(51)})), ("a.txt", b"a" * 250_001),
            ):
                with self.assertRaises(ValueError):
                    pc.check_file(self.write(name, data))


class TestCommandLine(FileTest):
    def test_allow(self) -> None:
        path = self.write("contact.html", f"<p>{PHONE} {EMAIL}</p><p>후원계좌 {ACCOUNT}</p>")
        self.assertEqual(run(path)[0], 1)
        self.assertEqual(run(path, "--allow", "phone,email")[0], 1)
        code, output = run(path, "--allow", "phone, email,account")
        self.assertEqual(code, 0)
        self.assertEqual(output.count("허용함"), 3)  # still shown, so that nobody forgets
        self.assertEqual(run(self.write("a.txt", ID), "--allow", "phone,email,account")[0], 1)
        for word in ("id", "rrn", "card", "all", "phone email", "*"):
            self.assertEqual(run(path, "--allow", word)[0], 2, word)

    def test_other_formats_are_never_a_pass(self) -> None:
        for name in ("a.pdf", "a.hwp", "a.png", "a.doc", "a.xls", "a.xlsm", "a.zip", "a.eml", "a", ".txt"):
            code, output = run(self.write(name, "harmless"))
            self.assertEqual(code, 2, name)
            self.assertIn(pc.CANNOT_LOOK, output)

    def test_exit_code_of_several_files(self) -> None:
        clean, bad, other = self.write("a.txt", "공지"), self.write("b.TXT", ID), self.write("c.pdf", "%PDF-1.7")
        missing = str(self.tmp / "missing.txt")
        for argv, expected in (
            ((clean,), 0), ((clean, bad), 1), ((clean, other), 2), ((other, bad, missing), 1), ((clean, missing), 2),
            ((str(self.tmp),), 2), ((), 2), (("--unknown", clean), 2), (("-h",), 0),
        ):
            self.assertEqual(run(*argv)[0], expected, argv)

    def test_names_do_not_give_values_away(self) -> None:
        code, output = run(self.write(f"홍길동 {PHONE}.txt", "공지"))
        self.assertEqual(code, 1)
        self.assertIn("(파일 이름)", output)
        self.assertNotIn("1234", output.replace(str(self.tmp), ""))
        code, output = run(self.write("a.docx", {
            "word/document.xml": "<w:document/>", f"word/media/{ID}.png": PNG, "word/media/\n결과: 문제를 찾지 못했습니다.png": PNG,
        }))
        self.assertEqual(code, 2)
        self.assertNotIn(ID, output)
        self.assertNotIn("\n결과: 문제를 찾지 못했습니다", output)

    def test_console_without_korean(self) -> None:
        with io.TextIOWrapper(io.BytesIO(), encoding="ascii") as console, contextlib.redirect_stdout(console):
            self.assertEqual(pc.main([self.write("명단.txt", ID)]), 1)


if __name__ == "__main__":
    unittest.main()
