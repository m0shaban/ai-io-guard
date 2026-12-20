"""Tests for Magic-Byte, OOXML Macro, Zip-Slip, and Zip-Bomb FileInspector."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from ai_io_guard.files import FileInspector, FileInspectorConfig


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_valid_pdf_json_and_clean_docx() -> None:
    inspector = FileInspector()

    pdf = inspector.inspect_bytes(b"%PDF-1.7\n1 0 obj <<>> endobj\n", "report.pdf")
    assert pdf.is_safe and pdf.detected_type == "pdf" and pdf.extension_matches

    js = inspector.inspect_bytes(b'{"status": "ok"}', "data.json")
    assert js.is_safe and js.detected_type == "json"

    clean_docx = _make_zip_bytes({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"})
    res = inspector.inspect_bytes(clean_docx, "contract.docx")
    assert res.is_safe and res.detected_type == "docx" and res.extension_matches


def test_blocks_executables_scripts_spoofing_macros_zipslip_and_zipbomb(tmp_path: Path) -> None:
    inspector = FileInspector(FileInspectorConfig(max_compression_ratio=20.0, max_decompressed_bytes=5_000_000))

    # Spoofed PE executable pretending to be PDF
    pe = inspector.inspect_bytes(b"MZ\x90\x00\x03\x00\x00\x00", "invoice.pdf")
    assert not pe.is_safe and pe.detected_type == "blocked_executable"

    # Script payload
    xss = inspector.inspect_bytes(b"<html><script>alert(1)</script></html>", "note.txt")
    assert not xss.is_safe and xss.detected_type == "blocked_script"

    # Extension spoofing (PDF bytes with .png extension)
    spoof = inspector.inspect_bytes(b"%PDF-1.7\nbody", "photo.png")
    assert not spoof.is_safe and not spoof.extension_matches

    # VBA Macro inside DOCX
    macro_docx = _make_zip_bytes({"word/document.xml": b"<w:document/>", "word/vbaProject.bin": b"macro"})
    macro_res = inspector.inspect_bytes(macro_docx, "evil.docx")
    assert not macro_res.is_safe and macro_res.detected_type == "ooxml_macro_blocked"

    # Zip-Slip traversal
    slip = _make_zip_bytes({"../../etc/passwd": b"root:x:0:0"})
    slip_res = inspector.inspect_bytes(slip, "archive.docx")
    assert not slip_res.is_safe and slip_res.detected_type == "zip_slip"

    # Zip-Bomb (highly compressible 2 MB of zeros)
    bomb = _make_zip_bytes({"word/document.xml": b"0" * 2_000_000})
    bomb_res = inspector.inspect_bytes(bomb, "bomb.docx")
    assert not bomb_res.is_safe and bomb_res.detected_type == "zip_bomb"

    # Disk file helper
    f = tmp_path / "good.txt"
    f.write_text("مرحبا 2026", encoding="utf-8")
    assert inspector.inspect_file(f).is_safe
