#!/usr/bin/env python3
"""Static and policy security auditor for desktop transparent overlay & 3D UI animation code.

Enforces 15 security controls (ANIM-01..ANIM-15) documented in
animation/02_TECHNICAL_AND_SECURITY_DESIGN.md. Uses Python standard library only
(zero third-party dependencies, zero pickle) and supports CLI, JSON, and SARIF 2.1.0 output.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from dataclasses import asdict, dataclass
from typing import Iterable, Sequence

ALLOWED_NATIVE_DLLS = frozenset({"user32.dll", "dwmapi.dll", "kernel32.dll"})

SCANNABLE_SUFFIXES = frozenset(
    {".cs", ".csproj", ".xaml", ".js", ".mjs", ".cjs", ".ts", ".html", ".css", ".ps1"}
)

IGNORED_DIRS = frozenset({"bin", "obj", ".git", "node_modules", "__pycache__"})

RULES: dict[str, dict[str, str]] = {
    "ANIM-01": {
        "name": "ForbiddenDesktopOrCrossProcessCapture",
        "severity": "error",
        "cwe": "CWE-200",
        "description": "Blocks desktop DC / screen-wide capture APIs (GetDC(0), BitBlt, CopyFromScreen, GetWindowDC).",
    },
    "ANIM-02": {
        "name": "MissingClickThroughOrNoActivateFlags",
        "severity": "error",
        "cwe": "CWE-1021",
        "description": "Ensures overlay interop requires WS_EX_TRANSPARENT, WS_EX_NOACTIVATE, and WS_EX_TOOLWINDOW.",
    },
    "ANIM-03": {
        "name": "ForbiddenPersistentTopMost",
        "severity": "error",
        "cwe": "CWE-1021",
        "description": "Flags HWND_TOPMOST or direct WS_EX_TOPMOST assignment that risks clickjacking / UI redressing.",
    },
    "ANIM-04": {
        "name": "MissingSystem32DllImportSearchPath",
        "severity": "error",
        "cwe": "CWE-427",
        "description": "Requires [DefaultDllImportSearchPaths(DllImportSearchPath.System32)] on every P/Invoke.",
    },
    "ANIM-05": {
        "name": "NonAllowlistedNativeDllImport",
        "severity": "error",
        "cwe": "CWE-829",
        "description": "Restricts P/Invoke DLL imports to allowlisted OS libraries (user32.dll, dwmapi.dll, kernel32.dll).",
    },
    "ANIM-06": {
        "name": "UnsafeMemoryBlockForbidden",
        "severity": "error",
        "cwe": "CWE-119",
        "description": "Forbids unsafe blocks, AllowUnsafeBlocks=true, and raw pointer operations in UI animation code.",
    },
    "ANIM-07": {
        "name": "DynamicCodeOrMarkupExecution",
        "severity": "error",
        "cwe": "CWE-94",
        "description": "Forbids XamlReader.Load, Process.Start, Assembly.Load, eval, new Function, and innerHTML.",
    },
    "ANIM-08": {
        "name": "NetworkOrRemoteAssetInAnimationModule",
        "severity": "error",
        "cwe": "CWE-918",
        "description": "Animation modules and demos must be 100% offline with zero network clients or remote asset URLs.",
    },
    "ANIM-09": {
        "name": "SnapshotDiskClipboardOrRegistryPersistence",
        "severity": "error",
        "cwe": "CWE-312",
        "description": "Forbids writing captured UI snapshots to disk, clipboard, or registry.",
    },
    "ANIM-10": {
        "name": "UnboundedLoopOrMissingDurationCap",
        "severity": "error",
        "cwe": "CWE-404",
        "description": "Forbids unbounded while(true) loops in animation code and verifies hard duration/watchdog caps.",
    },
    "ANIM-11": {
        "name": "ExternalPackageSupplyChainInCore",
        "severity": "error",
        "cwe": "CWE-829",
        "description": "Verifies zero third-party PackageReference dependencies in Core/WinUI3 security animation projects.",
    },
    "ANIM-12": {
        "name": "MissingSensitiveRedactionOrZeroWipe",
        "severity": "error",
        "cwe": "CWE-359",
        "description": "Verifies snapshot buffers call CryptographicOperations.ZeroMemory and sensitive regions are redacted.",
    },
    "ANIM-13": {
        "name": "MissingDisplayAffinityParityOrCsp",
        "severity": "error",
        "cwe": "CWE-200",
        "description": "Verifies HTML preview enforces strict CSP default-src 'none' and native code checks display affinity.",
    },
    "ANIM-14": {
        "name": "ForbiddenOwnerWindowCloseOrDwmCloak",
        "severity": "error",
        "cwe": "CWE-755",
        "description": "Forbids DestroyWindow/CloseWindow on owner or DWMWA_CLOAK (E_ACCESSDENIED risk in standard processes).",
    },
    "ANIM-15": {
        "name": "PotentialSecretOrInternalLeak",
        "severity": "error",
        "cwe": "CWE-798",
        "description": "Blocks private key blocks, cloud keys, GitHub tokens, or hardcoded credentials.",
    },
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str


def _strip_comments_and_optionally_strings(text: str, strip_strings: bool = False) -> str:
    """Replace C/JS-style comments (and optionally string contents) with spaces while preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                out.append("  " if strip_strings else ch + nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
                out.append(ch)
            else:
                out.append("\n" if ch == "\n" else (" " if strip_strings else ch))
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _secret_regex() -> re.Pattern[str]:
    # Constructed dynamically to avoid tripping repo-wide raw secret scanners on the rule itself.
    pem_prefix = "BEGIN " + "(?:[A-Z]+ )?" + "PRIVATE KEY"
    aws_prefix = "(?:AKIA" + "|ASIA)[0-9A-Z]{16}"
    gh_prefix = "gh[opsur]_" + "[A-Za-z0-9]{20,}"
    gh_pat = "github_pat_" + "[A-Za-z0-9_]{20,}"
    return re.compile(f"{pem_prefix}|{aws_prefix}|{gh_prefix}|{gh_pat}")


SECRET_RX = _secret_regex()


def scan_file(path: pathlib.Path, root: pathlib.Path) -> list[Finding]:
    rel = path.relative_to(root).as_posix()
    raw = path.read_text(encoding="utf-8", errors="replace")
    suffix = path.suffix.lower()
    findings: list[Finding] = []
    is_test_file = "/tests/" in f"/{rel}" or path.name.startswith("test_") or ".test." in path.name

    # ANIM-15: secret scan on raw file text (including comments/strings).
    for m in SECRET_RX.finditer(raw):
        findings.append(
            Finding("ANIM-15", "error", rel, _line_number(raw, m.start()), "Potential hardcoded secret or private key detected.")
        )

    if suffix == ".csproj":
        if re.search(r"<AllowUnsafeBlocks>\s*true\s*</AllowUnsafeBlocks>", raw, re.IGNORECASE):
            findings.append(Finding("ANIM-06", "error", rel, 1, "AllowUnsafeBlocks=true is forbidden in animation projects."))
        if re.search(r"<PackageReference\b", raw, re.IGNORECASE):
            findings.append(Finding("ANIM-11", "error", rel, 1, "Third-party PackageReference is forbidden in zero-dependency animation projects."))
        return findings

    if suffix == ".html":
        csp_match = re.search(
            r"""<meta\s+http-equiv=(["'])Content-Security-Policy\1\s+content=(["'])((?:(?!\2).)+)\2""",
            raw,
            re.IGNORECASE,
        )
        if not csp_match or "default-src 'none'" not in csp_match.group(3):
            findings.append(Finding("ANIM-13", "error", rel, 1, "HTML preview must declare strict CSP with default-src 'none'."))
        if re.search(r"<script(?![^>]*\bsrc=)[^>]*>[\s\S]+?</script>", raw, re.IGNORECASE):
            findings.append(Finding("ANIM-07", "error", rel, 1, "Inline <script> block is forbidden; use external self-hosted JS."))
        if re.search(r"<style\b", raw, re.IGNORECASE):
            findings.append(Finding("ANIM-07", "error", rel, 1, "Inline <style> block is forbidden; use external self-hosted CSS."))
        for m in re.finditer(r"""(?:src|href)\s*=\s*["']https?://""", raw, re.IGNORECASE):
            findings.append(Finding("ANIM-08", "error", rel, _line_number(raw, m.start()), "Remote HTTP(S) asset/link forbidden in offline demo."))
        return findings

    if suffix == ".css":
        for m in re.finditer(r"url\(\s*['\"]?https?://|@import\s+['\"]?https?://", raw, re.IGNORECASE):
            findings.append(Finding("ANIM-08", "error", rel, _line_number(raw, m.start()), "Remote font or CSS asset URL forbidden in offline animation stylesheet."))
        return findings

    code_with_strings = (
        _strip_comments_and_optionally_strings(raw, strip_strings=False)
        if suffix in {".cs", ".js", ".mjs", ".cjs", ".ts"}
        else raw
    )
    code = (
        _strip_comments_and_optionally_strings(raw, strip_strings=True)
        if suffix in {".cs", ".js", ".mjs", ".cjs", ".ts"}
        else raw
    )

    # ANIM-01: Forbidden desktop / cross-process screen capture APIs.
    anim01_patterns = [
        (r"\bGetDC\s*\(\s*(?:IntPtr\.Zero|nint\.Zero|0|NULL)\s*\)", "GetDC(NULL) desktop capture is forbidden."),
        (r"\bGetWindowDC\s*\(", "GetWindowDC capture is forbidden."),
        (r"\bBitBlt\s*\(", "GDI BitBlt screen capture is forbidden."),
        (r"\bCopyFromScreen\s*\(", "Graphics.CopyFromScreen captures other apps and is forbidden."),
        (r"\bGraphicsCapturePicker\b", "Interactive cross-app GraphicsCapturePicker is forbidden in stage animation."),
    ]
    for pat, msg in anim01_patterns:
        for m in re.finditer(pat, code):
            findings.append(Finding("ANIM-01", "error", rel, _line_number(code, m.start()), msg))

    # ANIM-03: Persistent TOPMOST assignment.
    for pat, msg in [
        (r"\bHWND_TOPMOST\b", "HWND_TOPMOST is forbidden (use owner-relative Z-order)."),
        (r"\bWS_EX_TOPMOST\b", "Direct WS_EX_TOPMOST constant usage is forbidden."),
        (r"\bSetWindowPos\s*\([^,]+,\s*(?:new\s+(?:IntPtr|nint)\s*\(\s*-1\s*\)|-1)\b", "SetWindowPos with HWND_TOPMOST (-1) is forbidden."),
    ]:
        for m in re.finditer(pat, code):
            findings.append(Finding("ANIM-03", "error", rel, _line_number(code, m.start()), msg))

    # ANIM-04 & ANIM-05: P/Invoke DLL allowlist and System32 search path enforcement.
    if suffix == ".cs":
        lines = code_with_strings.splitlines()
        for idx, line in enumerate(lines, start=1):
            m = re.search(r'\[\s*(?:DllImport|LibraryImport)\s*\(\s*"([^"]+)"', line)
            if not m:
                continue
            dll_name = m.group(1).strip().lower()
            if dll_name not in ALLOWED_NATIVE_DLLS:
                findings.append(
                    Finding(
                        "ANIM-05",
                        "error",
                        rel,
                        idx,
                        f"Native DLL '{dll_name}' is not in allowlist ({', '.join(sorted(ALLOWED_NATIVE_DLLS))}).",
                    )
                )
            window_text = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 3)])
            if "DefaultDllImportSearchPaths" not in window_text or "DllImportSearchPath.System32" not in window_text:
                findings.append(
                    Finding(
                        "ANIM-04",
                        "error",
                        rel,
                        idx,
                        f"P/Invoke to '{dll_name}' is missing [DefaultDllImportSearchPaths(DllImportSearchPath.System32)].",
                    )
                )

    # ANIM-06: Unsafe code blocks.
    if suffix == ".cs":
        for m in re.finditer(r"\bunsafe\b|\bfixed\s*\(", code):
            findings.append(Finding("ANIM-06", "error", rel, _line_number(code, m.start()), "Unsafe block or fixed pointer is forbidden."))

    # ANIM-07: Dynamic markup / script / process execution.
    anim07_patterns = [
        (r"\bXamlReader\.Load\s*\(", "Dynamic XamlReader.Load is forbidden."),
        (r"\bProcess\.Start\s*\(", "Process.Start is forbidden inside UI animation code."),
        (r"\bAssembly\.Load(?:From|File)?\s*\(", "Dynamic Assembly.Load is forbidden."),
        (r"\beval\s*\(", "eval() is forbidden."),
        (r"\bnew\s+Function\s*\(", "new Function() is forbidden."),
        (r"\.(?:innerHTML|outerHTML|insertAdjacentHTML)\b|document\.write\s*\(", "Unsafe HTML injection sink is forbidden."),
    ]
    for pat, msg in anim07_patterns:
        for m in re.finditer(pat, code):
            findings.append(Finding("ANIM-07", "error", rel, _line_number(code, m.start()), msg))

    # ANIM-08: Network calls or remote URLs in code.
    for pat, msg in [
        (r"\b(?:HttpClient|WebClient|HttpWebRequest|TcpClient|UdpClient|Socket)\b", "Network client API is forbidden in animation module."),
        (r"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource)\s*\(", "Browser network API is forbidden in offline animation demo."),
    ]:
        for m in re.finditer(pat, code):
            findings.append(Finding("ANIM-08", "error", rel, _line_number(code, m.start()), msg))
    for m in re.finditer(r"""["']https?://""", code_with_strings):
        findings.append(Finding("ANIM-08", "error", rel, _line_number(code_with_strings, m.start()), "Hardcoded external HTTP(S) URL is forbidden in animation code."))

    # ANIM-09: Persisting snapshot/UI state to disk, clipboard, or registry.
    anim09_patterns = [
        (r"\bFile\.Write(?:AllBytes|AllText|AllLines)|FileStream\b", "Disk file writing is forbidden in animation module."),
        (r"\bClipboard\.Set(?:Content|Text|Image|DataObject)\b", "Clipboard writing is forbidden in animation module."),
        (r"\bRegistry\.SetValue\b|\bRegistryKey\b", "Registry mutation is forbidden in animation module."),
        (r"\b(?:localStorage|sessionStorage|document\.cookie)\b", "Browser storage/cookie access is forbidden in animation demo."),
    ]
    for pat, msg in anim09_patterns:
        for m in re.finditer(pat, code):
            findings.append(Finding("ANIM-09", "error", rel, _line_number(code, m.start()), msg))

    # ANIM-10: Unbounded loops.
    for m in re.finditer(r"\bwhile\s*\(\s*true\s*\)|\bfor\s*\(\s*;\s*;\s*\)", code):
        findings.append(Finding("ANIM-10", "error", rel, _line_number(code, m.start()), "Unbounded loop without explicit frame/watchdog limit is forbidden."))

    # ANIM-14: Forbidden owner window destroy/close or DWMWA_CLOAK calls.
    if suffix == ".cs" and not is_test_file:
        for pat, msg in [
            (r"\bDWMWA_CLOAK\b|\bDwmwaCloak\b", "DWMWA_CLOAK fails with E_ACCESSDENIED in standard/AppContainer processes; use layered alpha hide."),
            (r"\bCloseWindow\s*\(|\bDestroyWindow\s*\(\s*owner", "Never close or destroy the owner window during animation (WinUI 3 0xc0000005 crash risk)."),
        ]:
            for m in re.finditer(pat, code):
                findings.append(Finding("ANIM-14", "error", rel, _line_number(code, m.start()), msg))

    return findings


def verify_structural_invariants(target: pathlib.Path) -> list[Finding]:
    """Cross-file structural assertions when scanning a full animation module."""
    findings: list[Finding] = []
    core_dir = target / "src" / "SecureStageAnimation.Core"
    winui_dir = target / "src" / "SecureStageAnimation.WinUI3"

    if core_dir.is_dir():
        core_text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in sorted(core_dir.glob("*.cs")))
        if "CryptographicOperations.ZeroMemory" not in core_text:
            findings.append(
                Finding("ANIM-12", "error", "src/SecureStageAnimation.Core", 1, "Core module must zero-wipe pixel buffers with CryptographicOperations.ZeroMemory.")
            )
        if "SensitiveRegionRedactor" not in core_text or "IsUnmeasurable" not in core_text:
            findings.append(
                Finding("ANIM-12", "error", "src/SecureStageAnimation.Core", 1, "Core module must implement fail-closed SensitiveRegionRedactor.")
            )
        for required_flag in ("Transparent", "NoActivate", "ToolWindow"):
            if f"OverlayExStyleFlags.{required_flag}" not in core_text:
                findings.append(
                    Finding("ANIM-02", "error", "src/SecureStageAnimation.Core", 1, f"Core policy must validate OverlayExStyleFlags.{required_flag}.")
                )
        if "ValidateDisplayAffinityParity" not in core_text:
            findings.append(
                Finding("ANIM-13", "error", "src/SecureStageAnimation.Core", 1, "Core policy must enforce owner-to-stage display affinity parity.")
            )

    if winui_dir.is_dir():
        winui_text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in sorted(winui_dir.glob("*.cs")))
        if "GetWindowThreadProcessId" not in winui_text or "GetCurrentProcessId" not in winui_text:
            findings.append(
                Finding("ANIM-01", "error", "src/SecureStageAnimation.WinUI3", 1, "WinUI3 adapter must verify owner PID matches current PID.")
            )
        if "SetWindowDisplayAffinity" not in winui_text:
            findings.append(
                Finding("ANIM-13", "error", "src/SecureStageAnimation.WinUI3", 1, "WinUI3 adapter must propagate display affinity to stage overlay.")
            )

    return findings


def iter_scannable_files(target: pathlib.Path) -> Iterable[pathlib.Path]:
    if target.is_file():
        yield target
        return
    for p in sorted(target.rglob("*")):
        if not p.is_file():
            continue
        if any(part in IGNORED_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in SCANNABLE_SUFFIXES:
            continue
        yield p


def audit_directory(target: pathlib.Path) -> list[Finding]:
    resolved = target.resolve()
    root = resolved if resolved.is_dir() else resolved.parent
    findings: list[Finding] = []
    for file_path in iter_scannable_files(resolved):
        findings.extend(scan_file(file_path, root))
    if resolved.is_dir():
        findings.extend(verify_structural_invariants(resolved))
    return findings


def build_sarif(findings: Sequence[Finding]) -> dict[str, object]:
    rules_list = [
        {
            "id": rule_id,
            "name": meta["name"],
            "shortDescription": {"text": meta["description"]},
            "properties": {"tags": ["security", "desktop-ui", meta["cwe"]]},
        }
        for rule_id, meta in sorted(RULES.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": f.severity,
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecureStageAnimationSecurityAuditor",
                        "version": "1.0.0",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit desktop transparent overlay and 3D UI animation code.")
    parser.add_argument("--target", default="animation", help="Target directory or file to scan.")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 if any finding is reported.")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Print findings as JSON.")
    parser.add_argument("--sarif", help="Optional path to write SARIF 2.1.0 output.")
    args = parser.parse_args(argv)

    target = pathlib.Path(args.target)
    if not target.exists():
        print(f"Target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = audit_directory(target)

    if args.sarif:
        sarif_path = pathlib.Path(args.sarif)
        sarif_path.write_text(json.dumps(build_sarif(findings), indent=2), encoding="utf-8")

    if args.as_json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif not findings:
        print(f"Animation security audit PASSED: 0 findings across '{args.target}' ({len(RULES)} controls enforced).")
    else:
        for f in findings:
            print(f"[{f.rule_id}] {f.file}:{f.line} - {f.message}")
        print(f"Animation security audit FAILED: {len(findings)} finding(s).")

    if args.strict and findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
