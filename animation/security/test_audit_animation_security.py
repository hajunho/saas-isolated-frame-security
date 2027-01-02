#!/usr/bin/env python3
"""Unit and adversarial fixture tests for audit_animation_security.py."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import audit_animation_security as auditor


class AnimationSecurityAuditorTests(unittest.TestCase):
    def _scan_snippet(self, filename: str, content: str) -> list[auditor.Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            file_path = root / filename
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_text(content, encoding="utf-8")
            return auditor.scan_file(file_path, root)

    def test_anim01_blocks_desktop_screen_capture(self) -> None:
        code = "var dc = GetDC(IntPtr.Zero); BitBlt(dst, 0, 0, 100, 100, dc, 0, 0, 0);"
        findings = self._scan_snippet("src/BadCapture.cs", code)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("ANIM-01", rule_ids)

    def test_anim03_blocks_topmost(self) -> None:
        code = "SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 100, 100, 0);"
        findings = self._scan_snippet("src/BadTopMost.cs", code)
        self.assertIn("ANIM-03", {f.rule_id for f in findings})

    def test_anim04_and_anim05_enforce_system32_and_dll_allowlist(self) -> None:
        missing_search_path = """
        [DllImport("user32.dll")]
        static extern bool ShowWindow(nint h, int n);
        """
        f1 = self._scan_snippet("src/NoSearchPath.cs", missing_search_path)
        self.assertIn("ANIM-04", {f.rule_id for f in f1})

        bad_dll = """
        [DllImport("evil_hook.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern void HookAll();
        """
        f2 = self._scan_snippet("src/BadDll.cs", bad_dll)
        self.assertIn("ANIM-05", {f.rule_id for f in f2})

        good_dll = """
        [DllImport("user32.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern bool ShowWindow(nint h, int n);
        """
        f3 = self._scan_snippet("src/GoodDll.cs", good_dll)
        self.assertEqual([], f3)

    def test_anim06_blocks_unsafe_code_and_csproj_flag(self) -> None:
        f1 = self._scan_snippet("src/Unsafe.cs", "unsafe { int* p = null; }")
        self.assertIn("ANIM-06", {f.rule_id for f in f1})

        f2 = self._scan_snippet(
            "src/Bad.csproj",
            "<Project><PropertyGroup><AllowUnsafeBlocks>true</AllowUnsafeBlocks></PropertyGroup></Project>",
        )
        self.assertIn("ANIM-06", {f.rule_id for f in f2})

    def test_anim07_blocks_dynamic_execution_and_inline_scripts(self) -> None:
        f1 = self._scan_snippet("src/Dyn.cs", 'XamlReader.Load("<Grid/>"); Process.Start("calc");')
        self.assertIn("ANIM-07", {f.rule_id for f in f1})

        f2 = self._scan_snippet("demo/bad.js", "el.innerHTML = userInput; eval('1+1');")
        self.assertIn("ANIM-07", {f.rule_id for f in f2})

        f3 = self._scan_snippet(
            "demo/bad.html",
            "<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'\"></head><body><script>alert(1)</script></body></html>",
        )
        self.assertIn("ANIM-07", {f.rule_id for f in f3})

    def test_anim08_blocks_network_and_remote_assets(self) -> None:
        f1 = self._scan_snippet("src/Net.cs", "var c = new HttpClient();")
        self.assertIn("ANIM-08", {f.rule_id for f in f1})

        f2 = self._scan_snippet("demo/bad.css", "@import 'https://cdn.example.net/font.css';")
        self.assertIn("ANIM-08", {f.rule_id for f in f2})

    def test_anim09_blocks_disk_clipboard_and_storage(self) -> None:
        f1 = self._scan_snippet("src/Leak.cs", 'File.WriteAllBytes("dump.png", bytes);')
        self.assertIn("ANIM-09", {f.rule_id for f in f1})

        f2 = self._scan_snippet("demo/store.js", "localStorage.setItem('snap', 'x');")
        self.assertIn("ANIM-09", {f.rule_id for f in f2})

    def test_anim10_blocks_unbounded_loop(self) -> None:
        f1 = self._scan_snippet("src/Loop.cs", "while (true) { Render(); }")
        self.assertIn("ANIM-10", {f.rule_id for f in f1})

    def test_anim11_blocks_external_package_reference(self) -> None:
        f1 = self._scan_snippet(
            "src/Deps.csproj",
            '<Project><ItemGroup><PackageReference Include="SomePkg" Version="1.0.0" /></ItemGroup></Project>',
        )
        self.assertIn("ANIM-11", {f.rule_id for f in f1})

    def test_anim13_requires_strict_csp_on_html(self) -> None:
        f1 = self._scan_snippet("demo/nocsp.html", "<!doctype html><html><head></head><body>ok</body></html>")
        self.assertIn("ANIM-13", {f.rule_id for f in f1})

    def test_anim14_blocks_dwmwa_cloak_and_owner_destroy(self) -> None:
        f1 = self._scan_snippet("src/Cloak.cs", "DwmSetWindowAttribute(h, DWMWA_CLOAK, ref v, 4);")
        self.assertIn("ANIM-14", {f.rule_id for f in f1})

    def test_anim15_detects_synthetic_secret_pattern(self) -> None:
        synthetic_key = "".join(["AK", "IA", "1234567890", "ABCDEF"])
        f1 = self._scan_snippet("src/Secret.cs", f'const string K = "{synthetic_key}";')
        self.assertIn("ANIM-15", {f.rule_id for f in f1})

    def test_sarif_schema_and_live_animation_folder_clean(self) -> None:
        anim_root = pathlib.Path(__file__).resolve().parent.parent
        findings = auditor.audit_directory(anim_root)
        self.assertEqual([], findings, f"Live animation folder must pass with 0 findings, got: {findings}")

        sarif = auditor.build_sarif(findings)
        encoded = json.dumps(sarif)
        parsed = json.loads(encoded)
        self.assertEqual("2.1.0", parsed["version"])
        self.assertEqual(15, len(parsed["runs"][0]["tool"]["driver"]["rules"]))


if __name__ == "__main__":
    unittest.main()
