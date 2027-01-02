import contextlib
import io
import os
import tempfile
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

from sql_injection_check import LANGUAGE, main, scan_source
from test_file_integrity import make_folder_link


def lines(code: str, suffix: str) -> list[int]:
    return [line for line, _ in scan_source(code, suffix)[0]]


class FindsGluedQueries(unittest.TestCase):
    def check(self, suffix: str, bad: list[str], good: list[str]) -> None:
        for code in bad:
            with self.subTest(bad=code):
                self.assertTrue(lines(code, suffix))
        for code in good:
            with self.subTest(good=code):
                self.assertEqual(lines(code, suffix), [])

    def test_python(self) -> None:
        self.check(".py", [
            'cur.execute(f"SELECT * FROM users WHERE id = {user_id}")',
            'cur.execute("SELECT * FROM users WHERE id = " + user_id)',
            'cur.execute("SELECT name FROM users WHERE id = \'%s\'" % user_id)',
            'cur.execute("DELETE FROM users WHERE id = {}".format(user_id))',
            'q = "INSERT INTO log VALUES (\'" + a + "\', \'" + b + "\')"',
            'q = "SELECT * FROM t WHERE 1=1"\nq += " AND name LIKE \'%" + name + "%\'"',
            'session.execute(text(f"UPDATE users SET name = \'{name}\' WHERE id = 1"))',
        ], [
            'cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
            'cur.execute("SELECT * FROM users "\n            "WHERE id = ?", (user_id,))',
            'cur.execute("SELECT a FROM t " + "WHERE b = 1")',
            'cur.execute(sql.SQL("SELECT {} FROM t").format(sql.Identifier(name)))',
            'print(f"Select a file from {folder}")',
            'print(f"Please update the list and set {name}")',
            '# "SELECT * FROM t WHERE id = " + x\nx = 1',
        ])

    def test_javascript(self) -> None:
        self.check(".ts", [
            'db.query(`SELECT * FROM users WHERE id = ${id}`)',
            'db.query("SELECT * FROM users WHERE id = \'" + id + "\'")',
            'return `SELECT * FROM orders WHERE no = ${no}`',
            'prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`)',
            'const q = "SELECT a, b " +\n  "FROM t WHERE c = " + c;',
            'const q = `SELECT * FROM t`;\nconst w = " AND name = \'" + name + "\'";',
            'knex.raw(`SELECT * FROM t WHERE id = ${id}`)',
            'db.query(String.raw`SELECT * FROM t WHERE id = ${id}`)',
        ], [
            'db.query("SELECT * FROM users WHERE id = $1", [id])',
            'prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`',
            'const q = sql<User>`SELECT * FROM users WHERE id = ${id}`',
            'const label = `Select one from ${list}`',
            '// db.query(`SELECT * FROM users WHERE id = ${id}`)',
            'const q = "SELECT a " + "FROM t WHERE c = 1"',
            "const t = <p>don't</p>; db.query('SELECT * FROM t WHERE id = ?', [id])",
        ])

    def test_java_kotlin_csharp(self) -> None:
        self.check(".java", [
            'String q = "SELECT * FROM MEMBER WHERE ID = \'" + id + "\'";',
            'sb.append("SELECT * FROM MEMBER WHERE ID = \'").append(id).append("\'");',
            'String q = String.format("SELECT * FROM MEMBER WHERE ID = \'%s\'", id);',
        ], ['ps = con.prepareStatement("SELECT * FROM MEMBER " + "WHERE ID = ?");'])
        self.check(".jsp", ['<% rs = st.executeQuery("select * from board where no=" + request.getParameter("no")); %>'], [])
        self.check(".kt", ['exec("SELECT * FROM t WHERE id = $id")', 'exec("""SELECT *\nFROM t WHERE id = ${u.id}""")'],
                   ['exec("SELECT * FROM t WHERE id = ?", listOf(id))'])
        self.check(".cs", ['var q = $"SELECT * FROM t WHERE id = {id}";'], ['var q = "SELECT * FROM t WHERE id = @id";'])

    def test_php_and_classic_asp(self) -> None:
        self.check(".php", [
            '<p>don\'t</p>\n<?php $r = mysqli_query($c, "SELECT * FROM member\n WHERE id = \'$id\'"); ?>',
            "<?php $q = 'SELECT * FROM member WHERE id = ' . $id;",
            '<?php $q = sprintf("SELECT * FROM member WHERE id = \'%s\'", $id);',
            '<?php $q = "UPDATE cart SET n = {$_POST[\'n\']} WHERE id = 1";',
        ], [
            '<?php $s = $pdo->prepare("SELECT * FROM member WHERE id = ?");',
            '<?php echo "Price: \\$5"; $q = "SELECT * FROM member WHERE id = 1";',
        ])
        self.check(".asp", ['sql = "select * from member where id = \'" & Request("id") & "\'"'], ['sql = "select * from member where id = ?"'])
        glued = 'sql = "select * from member where id = \'" & id & "\'"'
        self.check(".inc", [f"<%\n{glued}\n%>", f'<?xml version="1.0"?>\n<% {glued} %>', "<?php $q = \"SELECT * FROM t WHERE id = '$id'\";"],
                   ["<% ' " + glued + " %>", "<p>select * from t where a = 1</p>"])  # functions of ASP stand in .inc files, too

    def test_calls_of_stored_procedures(self) -> None:
        self.check(".asp", ['sql = "exec usp_login \'" & id & "\',\'" & pw & "\'"', 'sql = "EXECUTE dbo.[usp_login] @id = \'" & id & "\'"'],
                   ['sql = "exec usp_login ?, ?"'])
        self.check(".java", ['con.prepareCall("{call shop.sp_login(\'" + id + "\')}");'], ['con.prepareCall("{call sp_login(?)}");'])
        self.check(".php", ['<?php mssql_query("exec usp_login \'$id\'");'], ['<?php echo "Call the shop at $phone";'])
        self.check(".cs", ['q = "EXEC usp_Login \'" + id;'], ['log("execute this " + job);'])

    def test_mapper_files(self) -> None:
        self.check(".xml", [
            '<mapper><select id="a">SELECT * FROM T WHERE NAME = \'${name}\'</select></mapper>',
            '<sqlMap><select id="a">SELECT * FROM T ORDER BY $sort$</select></sqlMap>',
        ], [
            '<mapper><select id="a">SELECT * FROM T WHERE NAME = #{name}</select></mapper>',
            '<mapper><!-- ${old} --></mapper>',
            '<beans><property value="${db.url}"/></beans>',
        ])

    def test_a_condition_that_is_added_later_with_the_value_inside_the_text(self) -> None:
        for suffix, code in (
            (".js", "q = `SELECT * FROM t`;\nq += ` AND name = '${name}'`"),
            (".js", "q = 'SELECT * FROM t';\nq += ` ORDER BY ${sort}`"),
            (".php", "<?php $q = 'SELECT * FROM t';\n$q .= \" AND name = '$name'\";"),
            (".kt", 'q = "SELECT * FROM t"\nq += " AND id = $id"'),
            (".cs", 'q = "SELECT * FROM t";\nq += $" AND id = {id}";'),
            (".java", 'q = "SELECT * FROM T";\nq += String.format(" AND ID = \'%s\'", id);'),
            (".java", 'q = "SELECT * FROM T";\nq += " AND UPPER(ID) NOT LIKE \'%" + id;'),
            (".java", 'sb.append("SELECT A "); sb.append("FROM T ");\nsb.append("WHERE ID = \'" + id + "\'");'),
            (".py", 'q = "SELECT * FROM t"\nq += " AND name = \'%s\'" % name'),
            (".py", 'q = "SELECT * FROM t"\nq += " AND id = {}".format(id)'),
            (".py", 'q = "SELECT * FROM t"\nq += f"{more} AND id = {id}"'),
            (".py", 'q = "SELECT * FROM t"\nq += " ORDER BY a, " + sort'),
        ):
            with self.subTest(code=code):
                self.assertEqual(lines(code, suffix), [2])

    def test_signs_that_hide_the_rest_of_the_file(self) -> None:
        query = '"SELECT * FROM t WHERE id = " + id'
        self.check(".js", ["s.replace(/`/g, '');\nq(`SELECT * FROM t WHERE id = ${id}`)", "s.replace(/\\/*$/, '');\nq(" + query + ")\n/** x */", "s.replace(/[\"/]/g, ''), q(" + query + ")"], [])
        self.check(".java", ["char c = '\"'; String q = " + query + ";", '@Select("SELECT * FROM T WHERE ID = ${id}")'], [])
        self.check(".cs", ['q = @"SELECT *\nFROM t WHERE p = \'\\\' AND id = " + id;', 'q = $@"SELECT *\nFROM t WHERE id = {id}";'], ['q = $"SELECT * FROM t WHERE j = \'{{a}}\'";'])
        self.check(".php", ["<?php $q = <<<SQL\nSELECT * FROM t WHERE id = '$id'\nSQL;", "<?php $x = '<?xml version=\"1.0\"?>'; $q = \"SELECT * FROM t WHERE id = $id\";"],
                   ["<?php $q = <<<'SQL'\nSELECT * FROM t WHERE id = '$id'\nSQL;", '<p>select * from t where a = "$b"</p>'])
        self.check(".asp", ['q = "select * from t where id = \'" + Request("id") + "\'"'], [])
        self.check(".vb", ['q = $"SELECT * FROM t WHERE id = {id}"'], [])

    def test_fixed_queries_and_other_texts_are_no_alarm(self) -> None:
        self.check(".vb", [], ['q = "SELECT * FROM t " & _\r\n    "WHERE id = ?"'])
        self.check(".java", [], ['q = "SELECT * FROM t " + // the table\n "WHERE id = ?";'])
        self.check(".js", [], ["log(`Select a file from ${list.join(',')}`)", "q = `SELECT \\${x} FROM t`",
                               "q = 'SELECT * FROM orders WHERE member_id = ?' // orders + items"])
        self.check(".xml", [], ['<configuration><property name="url" value="${url}"/><mappers><mapper resource="a.xml"/></mappers></configuration>'])

    def test_a_message_or_a_command_with_the_word_call_or_exec_is_no_query(self) -> None:
        self.check(".php", ['<?php $db->query("CALL sp_login(\'$id\')");', '<?php $q = "set nocount on exec usp_list $id";', '<?php $q = "exec usp_a; exec usp_b $id";'], [
            '<?php $log = "Failed to call send_sms ($code)";', '<?php $cmd = "docker exec shop_db mysqldump shop > $file";',
            '<?php $err = "execute batch_member failed: " . $e->getMessage();'])
        self.check(".java", ['con.prepareCall("{? = call shop.sp_login(" + id + ")}");'], ['throw new IllegalStateException("cannot call send_mail for " + id);'])
        self.check(".cs", ['q = $"EXEC dbo.usp_Login {id}";', 'q = "EXEC usp_Login @id = N\'" + id;'], ['log($"could not call external_api for {id}");'])
        self.check(".js", ['db.query(`CALL sp_login(${id})`)'], ['run(`docker exec shop_web php artisan queue:work ${name}`)'])
        self.check(".py", ['cur.execute(f"CALL sp_login({user_id})")'], ['log("could not call external_api for " + name)'])

    def test_time_stays_short_for_odd_files(self) -> None:
        for suffix, code in ((".js", '"' + "select " * 50_000 + '"'), (".py", "x = 1 # " + "select " * 50_000), (".js", "(/[" * 50_000),
                             (".xml", "<mapper>" + "${" * 50_000), (".xml", "<mapper>" + "<!--" * 50_000),
                             (".js", "import a from 'a'\n\n" + "/" * 100_000 + "\n// a\nlet b"), (".js", "'use strict'\n" + "/* - */ /* a */\n" * 5_000 + "a"),
                             (".php", "<?php $a = 'a' " + "# / * \n/**/" * 5_000), (".vb", 'a = "a" ' + "_\n" * 50_000), (".vb", 'a = "a" ' + "_\n\n" * 30), (".asp", 'a = "a"' + " _ " * 50_000),
                             (".js", "/* " * 30_000), (".js", '\\"' * 30_000), (".cs", '\\"' * 30_000), (".js", "\\`" * 30_000), (".php", "<?php " + "\\'" * 30_000),
                             (".js", "x = `select a from b`; y = `${x} and a=" + " " * 20_000 + "`"), (".xml", "<mapper>" + "${a}" * 150_000),
                             (".py", ("x = a" + " + a" * 400 + "\n") * 100), (".php", '<?php $a = "$x ' + "exec a_b " * 30_000 + '";'), (".php", "<?php " + "<<<A\n" * 20_000),
                             (".php", '<?php $a = "' + "$a[" * 90_000 + '";'), (".java", 'a = "' + "${" * 90_000 + '";'), (".java", 'String.format("' + "{0" * 90_000 + '");'),
                             (".js", "\n" * 1_000_000 + "q('select a from b where c=' + d)\n" * 10_000), (".xml", "<mapper>" + "\n" * 1_000_000 + "${a}" * 10_000)):
            with self.subTest(suffix=suffix, code=code[:50]):  # each on its own: one slow rule must not hide behind the others
                started = time.monotonic()
                scan_source(code, suffix)
                self.assertLess(time.monotonic() - started, 5)

    def test_empty_file(self) -> None:
        for suffix in LANGUAGE:  # the shop software Gnuboard has five empty .php files
            with self.subTest(suffix):
                self.assertEqual(scan_source("", suffix), ([], 0))

    def test_comments_and_line_numbers(self) -> None:
        self.check(".vb", [], ["' \"SELECT * FROM t WHERE id = \" & id"])
        self.assertEqual(lines("<mapper>\n<!--\n${a} -->\nORDER BY ${b}</mapper>", ".xml"), [4])


class CommandLine(unittest.TestCase):
    def run_main(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(list(args))
        return code, out.getvalue()

    def test_line_numbers_reasons_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "x.js").write_text("q(`SELECT * FROM t WHERE a = ${a}`)", encoding="utf-8")
            self.assertEqual(self.run_main(folder)[0], 2)  # nothing checked is not a pass
            app = root / "app.js"
            app.write_text("\n\nq(`SELECT * FROM t WHERE a = ${a}`)\n", encoding="utf-8")
            code, out = self.run_main(folder)
            self.assertEqual(code, 1)
            self.assertIn("app.js:3", out)
            self.assertNotIn("node_modules", out)
            app.write_text("// sql-ok: column comes from the fixed list SORTS\nq(`SELECT * FROM t ORDER BY ${SORTS[s]}`)\n", encoding="utf-8")
            code, out = self.run_main(folder)
            self.assertEqual(code, 0)
            self.assertIn("허용한 줄 1곳", out)
            app.write_text("// sql-ok:\nq(`SELECT * FROM t ORDER BY ${s}`)\n", encoding="utf-8")
            self.assertEqual(self.run_main(folder)[0], 1)  # a reason is required
            app.write_text("/* sql-ok: */\nq(`SELECT * FROM t ORDER BY ${s}`)\n", encoding="utf-8")
            self.assertEqual(self.run_main(folder)[0], 1)  # the end of the comment is no reason
            app.write_text("q(`SELECT * FROM t ORDER BY ${S[s]}`) // sql-ok: fixed list\nq(`SELECT * FROM t WHERE a = ${a}`)\n", encoding="utf-8")
            code, out = self.run_main(folder)
            self.assertEqual(code, 1)  # the reason belongs to line 1 only
            self.assertIn("app.js:2", out)
            self.assertNotIn("app.js:1", out)

    def test_help_is_no_folder(self) -> None:
        for argv, code in ((["--help"], 0), (["--no-such-option"], 2)):
            out = io.StringIO()
            with self.subTest(argv), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    main(argv)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual("소스 코드가 든 폴더나 파일" in out.getvalue(), code == 0)
        with contextlib.redirect_stdout(out):
            self.assertEqual(main([]), 2)
        self.assertIn("경로를 적어 주세요", out.getvalue())

    def test_old_korean_encoding_and_broken_files(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            old = Path(folder) / "old.php"
            old.write_bytes("<?php // 회원 조회\n$q = \"SELECT * FROM member WHERE id = '$id'\";".encode("cp949"))
            code, out = self.run_main(folder)
            self.assertEqual(code, 1)
            self.assertIn("old.php:2", out)
            old.unlink()
            (Path(folder) / "broken.py").write_text("def (:", encoding="utf-8")
            with warnings.catch_warnings(record=True) as remarks:
                warnings.simplefilter("always")
                scan_source('x = "\\d"', ".py")
            self.assertEqual(remarks, [])
            self.assertEqual(self.run_main(folder)[0], 2)
            (Path(folder) / "notes.txt").write_text("x", encoding="utf-8")
            self.assertEqual(self.run_main(str(Path(folder) / "notes.txt"))[0], 2)
            (Path(folder) / "broken.py").unlink()
            (Path(folder) / "deep.py").write_text("(" * 5_000, encoding="utf-8")
            self.assertEqual(self.run_main(folder)[0], 2)
            (Path(folder) / "deep.py").unlink()
            (Path(folder) / "big.js").write_bytes(b" " * 2_000_001)
            code, out = self.run_main(folder)
            self.assertEqual(code, 2)
            self.assertIn("big.js (너무 큼)", out)
            (Path(folder) / "ok.js").write_text("x", encoding="utf-8")
            code, out = self.run_main(folder)
            self.assertEqual(code, 2)  # one file was not checked
            self.assertIn("파일 1개 검사, 고칠 곳 0곳, 이유를 적고 허용한 줄 0곳, 검사하지 못한 파일 1개", out)
        self.assertEqual(self.run_main()[0], 2)
        self.assertEqual(self.run_main("does-not-exist")[0], 2)

    def test_text_without_a_mark_of_its_encoding_is_no_pass(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "order.php").write_bytes("<?php $q = \"SELECT * FROM t WHERE id = '$id'\";".encode("utf-16-le"))
            code, out = self.run_main(folder)
            self.assertEqual(code, 2)
            self.assertIn("order.php (글자로 읽을 수 없음)", out)

    def test_a_linked_folder_is_named_and_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as outside:
            (Path(outside) / "order.js").write_text("q(`SELECT * FROM t WHERE a = ${a}`)", encoding="utf-8")
            (Path(folder) / "ok.js").write_text("x", encoding="utf-8")
            make_folder_link(Path(outside), Path(folder) / "app")
            make_folder_link(Path(folder), Path(folder) / "round")  # would never end
            code, out = self.run_main(folder)
            self.assertEqual(code, 2)
            self.assertEqual(out.count("다른 폴더로 이어진 링크"), 2)
            self.assertIn("파일 1개 검사, 고칠 곳 0곳, 이유를 적고 허용한 줄 0곳, 검사하지 못한 파일 2개", out)

    def test_a_file_that_the_system_cannot_look_up_is_not_passed_over(self) -> None:
        real = os.stat

        def look_up(path: str, *args: object, **options: object) -> os.stat_result:
            if str(path).endswith("long.js"):  # on Windows: a path of more than 260 signs
                raise OSError(206, "The filename or extension is too long")
            return real(path, *args, **options)

        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "long.js").write_text("x", encoding="utf-8")
            with mock.patch("sql_injection_check.os.stat", side_effect=look_up):
                self.assertNotIn("파일 0개 검사", self.run_main(folder)[1])

    def test_a_folder_that_cannot_be_opened_is_no_pass(self) -> None:
        real = os.scandir

        def scandir(path: str) -> object:
            if os.path.basename(path) == "closed":
                raise PermissionError(13, "Permission denied", path)
            return real(path)

        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "closed").mkdir()
            (Path(folder) / "ok.js").write_text("x", encoding="utf-8")
            self.assertEqual(self.run_main(folder)[0], 0)
            with mock.patch("os.scandir", side_effect=scandir):
                code, out = self.run_main(folder)
            self.assertEqual(code, 2)
            self.assertIn("closed (폴더를 열 수 없음)", out)
            self.assertIn("검사하지 못한 파일 1개", out)


if __name__ == "__main__":
    unittest.main()
