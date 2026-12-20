"""Tests for PathGuard, NUL-byte sanitization, and ReDoS-hardened regex."""

from __future__ import annotations

from pathlib import Path

import pytest

from ai_io_guard.paths import PathGuard, PathGuardError, sanitize_null_bytes
from ai_io_guard.regex import SafeRegexError, is_safe_regex, safe_findall, safe_search


def test_path_guard_containment_and_arabic_filename(tmp_path: Path) -> None:
    root = tmp_path / "vault"
    root.mkdir()
    good = root / "report.pdf"
    good.write_bytes(b"%PDF-1.4")

    pg = PathGuard([root], allowed_extensions={".pdf"})
    assert pg.resolve_contained("report.pdf") == good.resolve()

    with pytest.raises(PathGuardError):
        pg.resolve_contained("../outside.pdf", must_exist=False)

    with pytest.raises(PathGuardError):
        pg.resolve_contained("evil.exe", must_exist=False)

    cleaned = pg.sanitize_filename(r"..\..\تقرير المبيعات 2026.PDF")
    assert cleaned == "تقرير المبيعات 2026.pdf"


def test_sanitize_null_bytes_recursive() -> None:
    dirty = {"text": "abc\x00def\\u0000ghi", "nested": ["ok\x00", ("x\x00y", 42)]}
    cleaned = sanitize_null_bytes(dirty)
    assert cleaned == {"text": "abcdefghi", "nested": ["ok", ("xy", 42)]}


def test_safe_regex_blocks_redos_and_matches_benign() -> None:
    ok, reason = is_safe_regex(r"(a+)+$")
    assert not ok and reason is not None

    with pytest.raises(SafeRegexError):
        safe_search(r"(a|aa)+$", "aaaaaaaaaaaaaaaaaaaa!", raise_on_unsafe=True)

    m = safe_search(r"\bINV-\d{4}\b", "Invoice INV-2026 approved")
    assert m is not None and m.group(0) == "INV-2026"
    assert safe_findall(r"\d{4}", "Years 2025 and 2026") == ["2025", "2026"]
