"""Tests for Magic-Byte, OOXML Macro, External Rel, Zip-Slip, and Streaming Zip-Bomb FileInspector."""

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


def test_blocks_executables_scripts_padding_macros_external_rels_ole_zipslip_and_zipbomb(tmp_path: Path) -> None:
    inspector = FileInspector(
        FileInspectorConfig(max_compression_ratio=20.0, max_decompressed_bytes=5_000_000, max_file_bytes=3_000_000)
    )

    # Spoofed PE executable pretending to be PDF
    pe = inspector.inspect_bytes(b"MZ\x90\x00\x03\x00\x00\x00", "invoice.pdf")
    assert not pe.is_safe and pe.detected_type == "blocked_executable"

    # Script payload padded past byte 2048 (Goldfish Major 5 regression)
    padded_xss = (b" " * 2500) + b"<script>alert(1)</script>"
    xss = inspector.inspect_bytes(padded_xss, "note.txt")
    assert not xss.is_safe and xss.detected_type == "blocked_script"

    # NUL byte padded past byte 2048 inside .txt must fail full-buffer text check
    nul_txt = (b"a" * 2500) + b"\x00binary"
    assert not inspector.inspect_bytes(nul_txt, "note.txt").is_safe

    # Legacy OLE office blocked by default (allow_macros=False)
    ole = inspector.inspect_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64, "old.doc")
    assert not ole.is_safe and ole.detected_type == "ole_office_blocked"

    # Extension spoofing (PDF bytes with .png extension)
    spoof = inspector.inspect_bytes(b"%PDF-1.7\nbody", "photo.png")
    assert not spoof.is_safe and not spoof.extension_matches

    # VBA Macro & XLM macrosheet inside OOXML
    macro_docx = _make_zip_bytes({"word/document.xml": b"<w:document/>", "word/vbaProject.bin": b"macro"})
    assert not inspector.inspect_bytes(macro_docx, "evil.docx").is_safe
    xlm_xlsx = _make_zip_bytes({"xl/workbook.xml": b"<wb/>", "xl/macrosheets/sheet1.xml": b"<m/>"})
    assert not inspector.inspect_bytes(xlm_xlsx, "evil.xlsx").is_safe

    # External OOXML relationship (double/single quotes, whitespace, >512 KB padded, chunk-boundary >128B spaces, XML entities, UTF-16)
    chunk_split_pad = b"<!-- " + (b"a" * 65_450) + b" -->"
    for rels_xml in (
        b'<Relationships><Relationship Target="https://evil.example/t.dotm" TargetMode="External"/></Relationships>',
        b"<Relationships><Relationship Target='https://evil.example/t.dotm' TargetMode = 'External'/></Relationships>",
        b"<Relationships><!-- " + (b"x" * 600_000) + b" --><Relationship Target='https://evil.example/t.dotm' TargetMode='External'/></Relationships>",
        b"<Relationships>" + chunk_split_pad + b"<Relationship Target='https://evil.example/t.dotm' TargetMode" + (b" " * 200) + b"='External'/></Relationships>",
        b'<Relationships><Relationship Target="https://evil.example/t.dotm" TargetMode="&#x45;xternal"/></Relationships>',
        '<Relationships><Relationship Target="https://evil.example/t.dotm" TargetMode="External"/></Relationships>'.encode("utf-16"),
    ):
        ext_rel = _make_zip_bytes(
            {
                "word/document.xml": b"<w:document/>",
                "word/_rels/settings.xml.rels": rels_xml,
            }
        )
        ext_res = inspector.inspect_bytes(ext_rel, "phish.docx")
        assert not ext_res.is_safe and ext_res.detected_type == "ooxml_external_ref_blocked"

    # XXE / DOCTYPE in OOXML .rels blocked
    xxe_rel = _make_zip_bytes(
        {
            "word/document.xml": b"<w:document/>",
            "word/_rels/settings.xml.rels": b'<!DOCTYPE r [<!ENTITY x "External">]><Relationships/>',
        }
    )
    xxe_res = inspector.inspect_bytes(xxe_rel, "xxe.docx")
    assert not xxe_res.is_safe and xxe_res.detected_type == "ooxml_xxe_blocked"

    # Zip-Slip traversal (including trailing /.. and exact ..)
    for bad_name in ("../../etc/passwd", "foo/..", ".."):
        slip = _make_zip_bytes({bad_name: b"x"})
        slip_res = inspector.inspect_bytes(slip, "archive.docx")
        assert not slip_res.is_safe and slip_res.detected_type == "zip_slip"

    # Streamed Zip-Bomb (highly compressible 2 MB of zeros)
    bomb = _make_zip_bytes({"word/document.xml": b"0" * 2_000_000})
    bomb_res = inspector.inspect_bytes(bomb, "bomb.docx")
    assert not bomb_res.is_safe and bomb_res.detected_type == "zip_bomb"

    # Disk file helper + max_file_bytes guard
    f = tmp_path / "good.txt"
    f.write_text("مرحبا 2026", encoding="utf-8")
    assert inspector.inspect_file(f).is_safe
