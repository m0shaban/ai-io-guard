"""Zero-dependency Magic-Byte, OOXML Macro, Zip-Slip & Streaming Zip-Bomb File Inspector.

Inspects uploaded or ingested documents for AI/RAG pipelines without trusting
filename extensions or attacker-controlled ZIP Central Directory headers.
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from xml.parsers import expat


class _ForbiddenRelsXmlError(Exception):
    """Raised when an OOXML .rels part declares DOCTYPE/ENTITY or external target."""


@dataclass(frozen=True)
class FileInspectorConfig:
    """Thresholds and rules for ``FileInspector``."""

    max_file_bytes: int = 100 * 1024 * 1024  # 100 MB raw disk read cap
    max_decompressed_bytes: int = 120 * 1024 * 1024  # 120 MB streamed uncompressed cap
    max_compression_ratio: float = 100.0
    max_archive_entries: int = 5_000
    allow_macros: bool = False
    allow_generic_zip: bool = False
    allow_external_ooxml_refs: bool = False


@dataclass(frozen=True)
class FileInspectionResult:
    """Structured security verdict returned by ``FileInspector``."""

    is_safe: bool
    detected_mime: str
    detected_type: str
    extension_matches: bool
    risk_level: str  # "trusted" | "suspicious" | "blocked"
    reason: str | None = None
    metadata: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_MAGIC_SIGNATURES: tuple[tuple[bytes, str, str, frozenset[str]], ...] = (
    (b"%PDF-", "application/pdf", "pdf", frozenset({"pdf"})),
    (
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        "application/x-ole-storage",
        "ole_office",
        frozenset({"doc", "xls", "ppt"}),
    ),
    (b"PK\x03\x04", "application/zip", "zip_ooxml", frozenset({"docx", "xlsx", "pptx", "zip"})),
    (b"\xff\xd8\xff", "image/jpeg", "image_jpeg", frozenset({"jpg", "jpeg"})),
    (b"\x89PNG\r\n\x1a\n", "image/png", "image_png", frozenset({"png"})),
    (b"II*\x00", "image/tiff", "image_tiff", frozenset({"tif", "tiff"})),
    (b"MM\x00*", "image/tiff", "image_tiff", frozenset({"tif", "tiff"})),
    (b"GIF87a", "image/gif", "image_gif", frozenset({"gif"})),
    (b"GIF89a", "image/gif", "image_gif", frozenset({"gif"})),
    (b"BM", "image/bmp", "image_bmp", frozenset({"bmp"})),
)

_BLOCKED_SIGNATURES: tuple[tuple[bytes, str, str], ...] = (
    (b"MZ", "application/x-msdownload", "Windows PE/DLL executable blocked"),
    (b"\x7fELF", "application/x-executable", "Linux ELF binary blocked"),
    (b"\xcf\xfa\xed\xfe", "application/x-mach-binary", "Mach-O binary blocked"),
    (b"#!", "text/x-script", "Unix shebang script blocked"),
    (b"<?php", "application/x-httpd-php", "PHP script blocked"),
)


class FileInspector:
    """Zero-dependency Magic-Byte & Deep OOXML/Archive security inspector."""

    def __init__(self, config: FileInspectorConfig | None = None) -> None:
        self.config = config or FileInspectorConfig()

    @staticmethod
    def _is_plain_text(data: bytes) -> bool:
        if b"\x00" in data:
            return False
        try:
            data.decode("utf-8-sig")
            return True
        except UnicodeDecodeError:
            return False

    @staticmethod
    def _has_active_script(data: bytes) -> bool:
        lower = data.lower()
        return b"<script" in lower or b"javascript:" in lower or b"onerror=" in lower or b"onload=" in lower

    @staticmethod
    def _is_zip_slip_path(filename: str) -> bool:
        norm = filename.replace("\\", "/")
        if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
            return True
        return ".." in PurePosixPath(norm).parts

    def _inspect_zip_ooxml(self, data: bytes, ext: str) -> FileInspectionResult:
        try:
            zf = zipfile.ZipFile(io.BytesIO(data), "r")
        except zipfile.BadZipFile:
            return FileInspectionResult(
                is_safe=False,
                detected_mime="application/zip",
                detected_type="corrupt_zip",
                extension_matches=False,
                risk_level="blocked",
                reason="Corrupt or malformed ZIP/OOXML container.",
            )

        with zf:
            infos = zf.infolist()
            if len(infos) > self.config.max_archive_entries:
                return FileInspectionResult(
                    is_safe=False,
                    detected_mime="application/zip",
                    detected_type="zip_bomb",
                    extension_matches=False,
                    risk_level="blocked",
                    reason=f"Archive exceeds maximum entry count ({self.config.max_archive_entries}).",
                )

            total_streamed = 0
            names: set[str] = set()
            has_macros = False
            has_external_rel = False
            compressed_size = max(1, len(data))

            for info in infos:
                norm_name = info.filename.replace("\\", "/")
                if self._is_zip_slip_path(norm_name):
                    return FileInspectionResult(
                        is_safe=False,
                        detected_mime="application/zip",
                        detected_type="zip_slip",
                        extension_matches=False,
                        risk_level="blocked",
                        reason=f"Zip-Slip path traversal entry detected: {info.filename}",
                    )
                low_name = norm_name.lower()
                names.add(low_name)
                if (
                    "vbaproject.bin" in low_name
                    or low_name.startswith("xl/macrosheets/")
                    or "/macrosheets/" in low_name
                ):
                    has_macros = True

                # Fast reject if declared size already exceeds limit
                if info.file_size > self.config.max_decompressed_bytes:
                    return FileInspectionResult(
                        is_safe=False,
                        detected_mime="application/zip",
                        detected_type="zip_bomb",
                        extension_matches=False,
                        risk_level="blocked",
                        reason="Archive entry exceeds max decompressed size.",
                    )

                # Stream actual decompressed bytes (never trust spoofed ZIP headers!)
                collect_rels = low_name.endswith(".rels")
                rels_parser: expat.XMLParserType | None = None
                if collect_rels:
                    rels_parser = expat.ParserCreate()

                    def _on_start_element(_name: str, attrs: dict[str, str]) -> None:
                        nonlocal has_external_rel
                        for attr_k, attr_v in attrs.items():
                            if attr_k.lower() == "targetmode" and attr_v.strip().lower() == "external":
                                has_external_rel = True

                    def _forbid_doctype(*_args: Any) -> None:
                        raise _ForbiddenRelsXmlError("DOCTYPE/ENTITY declaration forbidden in OOXML .rels.")

                    rels_parser.StartElementHandler = _on_start_element
                    rels_parser.StartDoctypeDeclHandler = _forbid_doctype
                    rels_parser.EntityDeclHandler = _forbid_doctype

                try:
                    with zf.open(info, "r") as member:
                        while True:
                            chunk = member.read(65536)
                            if not chunk:
                                break
                            total_streamed += len(chunk)
                            if total_streamed > self.config.max_decompressed_bytes:
                                return FileInspectionResult(
                                    is_safe=False,
                                    detected_mime="application/zip",
                                    detected_type="zip_bomb",
                                    extension_matches=False,
                                    risk_level="blocked",
                                    reason=(
                                        f"Streamed decompressed size exceeded "
                                        f"limit ({self.config.max_decompressed_bytes} bytes)."
                                    ),
                                )
                            if (
                                total_streamed > 1_048_576
                                and (total_streamed / float(compressed_size)) > self.config.max_compression_ratio
                            ):
                                ratio = total_streamed / float(compressed_size)
                                return FileInspectionResult(
                                    is_safe=False,
                                    detected_mime="application/zip",
                                    detected_type="zip_bomb",
                                    extension_matches=False,
                                    risk_level="blocked",
                                    reason=f"Suspicious Zip-Bomb compression ratio ({ratio:.1f}:1).",
                                )
                            if rels_parser is not None:
                                rels_parser.Parse(chunk, False)
                    if rels_parser is not None:
                        rels_parser.Parse(b"", True)
                except _ForbiddenRelsXmlError as exc:
                    return FileInspectionResult(
                        is_safe=False,
                        detected_mime="application/zip",
                        detected_type="ooxml_xxe_blocked",
                        extension_matches=False,
                        risk_level="blocked",
                        reason=str(exc),
                    )
                except expat.ExpatError:
                    return FileInspectionResult(
                        is_safe=False,
                        detected_mime="application/zip",
                        detected_type="corrupt_ooxml_rels",
                        extension_matches=False,
                        risk_level="blocked",
                        reason=f"Malformed XML in OOXML relationship part: {info.filename}",
                    )
                except (zipfile.BadZipFile, RuntimeError):
                    return FileInspectionResult(
                        is_safe=False,
                        detected_mime="application/zip",
                        detected_type="corrupt_zip",
                        extension_matches=False,
                        risk_level="blocked",
                        reason=f"Encrypted or corrupt ZIP entry: {info.filename}",
                    )

            if has_macros and not self.config.allow_macros:
                return FileInspectionResult(
                    is_safe=False,
                    detected_mime="application/vnd.ms-office.vba",
                    detected_type="ooxml_macro_blocked",
                    extension_matches=False,
                    risk_level="blocked",
                    reason="Embedded VBA/XLM macros are blocked by policy.",
                )

            if has_external_rel and not self.config.allow_external_ooxml_refs:
                return FileInspectionResult(
                    is_safe=False,
                    detected_mime="application/zip",
                    detected_type="ooxml_external_ref_blocked",
                    extension_matches=False,
                    risk_level="blocked",
                    reason="OOXML External relationship (TargetMode='External') blocked by policy.",
                )

            if "word/document.xml" in names:
                matches = ext == "docx"
                return FileInspectionResult(
                    is_safe=matches,
                    detected_mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    detected_type="docx",
                    extension_matches=matches,
                    risk_level="trusted" if matches else "suspicious",
                    reason=None if matches else f"Extension '.{ext}' does not match detected OOXML type 'docx'.",
                    metadata={"entries": len(infos), "uncompressed_bytes": total_streamed},
                )
            if "xl/workbook.xml" in names:
                matches = ext == "xlsx"
                return FileInspectionResult(
                    is_safe=matches,
                    detected_mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    detected_type="xlsx",
                    extension_matches=matches,
                    risk_level="trusted" if matches else "suspicious",
                    reason=None if matches else f"Extension '.{ext}' does not match detected OOXML type 'xlsx'.",
                    metadata={"entries": len(infos), "uncompressed_bytes": total_streamed},
                )
            if "ppt/presentation.xml" in names:
                matches = ext == "pptx"
                return FileInspectionResult(
                    is_safe=matches,
                    detected_mime="application/vnd.openxmlformats-officedocument.presentationml.presentation",
                    detected_type="pptx",
                    extension_matches=matches,
                    risk_level="trusted" if matches else "suspicious",
                    reason=None if matches else f"Extension '.{ext}' does not match detected OOXML type 'pptx'.",
                    metadata={"entries": len(infos), "uncompressed_bytes": total_streamed},
                )

            if not self.config.allow_generic_zip:
                return FileInspectionResult(
                    is_safe=False,
                    detected_mime="application/zip",
                    detected_type="generic_zip",
                    extension_matches=(ext == "zip"),
                    risk_level="blocked",
                    reason="Generic ZIP archives are blocked unless allow_generic_zip=True.",
                )

            matches = ext == "zip"
            return FileInspectionResult(
                is_safe=matches,
                detected_mime="application/zip",
                detected_type="zip",
                extension_matches=matches,
                risk_level="trusted" if matches else "suspicious",
                reason=None if matches else f"Extension '.{ext}' does not match detected type 'zip'.",
                metadata={"entries": len(infos), "uncompressed_bytes": total_streamed},
            )

    def inspect_bytes(self, data: bytes, filename: str = "upload.bin") -> FileInspectionResult:
        """Inspect raw file bytes against magic headers, script payloads, and OOXML safety rules."""
        if not data:
            return FileInspectionResult(
                is_safe=False,
                detected_mime="application/x-empty",
                detected_type="empty",
                extension_matches=False,
                risk_level="blocked",
                reason="Empty zero-byte file.",
            )

        if len(data) > self.config.max_file_bytes:
            return FileInspectionResult(
                is_safe=False,
                detected_mime="application/octet-stream",
                detected_type="oversized_file",
                extension_matches=False,
                risk_level="blocked",
                reason=f"File size ({len(data)} bytes) exceeds max limit ({self.config.max_file_bytes} bytes).",
            )

        ext = os.path.splitext(filename)[1].lower().lstrip(".")
        header = data[:2048]
        header_lower = header.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
        is_declared_plain_text = ext in {"txt", "csv", "md", "json"} and self._is_plain_text(data)

        # 1. Blocked executable / active script signatures
        for sig, mime, msg in _BLOCKED_SIGNATURES:
            if sig == b"MZ":
                # Avoid false-positive on plain UTF-8 .txt/.md files starting with "MZ..."
                if header.startswith(b"MZ") and not is_declared_plain_text:
                    return FileInspectionResult(
                        is_safe=False,
                        detected_mime=mime,
                        detected_type="blocked_executable",
                        extension_matches=False,
                        risk_level="blocked",
                        reason=msg,
                    )
                continue
            if header.startswith(sig) or header_lower.startswith(sig.lower()):
                return FileInspectionResult(
                    is_safe=False,
                    detected_mime=mime,
                    detected_type="blocked_executable",
                    extension_matches=False,
                    risk_level="blocked",
                    reason=msg,
                )

        # 2. Match binary magic signatures (skip 2-byte "BM" false positive on plain-text files like "BM25...")
        for sig, mime, ftype, valid_exts in _MAGIC_SIGNATURES:
            if ftype == "image_bmp" and is_declared_plain_text:
                continue
            if header.startswith(sig):
                if ftype == "zip_ooxml":
                    return self._inspect_zip_ooxml(data, ext)
                if ftype == "ole_office" and not self.config.allow_macros:
                    return FileInspectionResult(
                        is_safe=False,
                        detected_mime=mime,
                        detected_type="ole_office_blocked",
                        extension_matches=(ext in valid_exts),
                        risk_level="blocked",
                        reason="Legacy OLE Office binary (.doc/.xls/.ppt) blocked unless allow_macros=True.",
                    )
                matches = ext in valid_exts
                return FileInspectionResult(
                    is_safe=matches,
                    detected_mime=mime,
                    detected_type=ftype,
                    extension_matches=matches,
                    risk_level="trusted" if matches else "suspicious",
                    reason=None if matches else f"Extension '.{ext}' does not match detected type '{ftype}'.",
                )

        # 3. Full-buffer active HTML/JS script check for non-binary payloads
        if self._has_active_script(data):
            return FileInspectionResult(
                is_safe=False,
                detected_mime="text/html",
                detected_type="blocked_script",
                extension_matches=False,
                risk_level="blocked",
                reason="Active HTML/JavaScript payload detected in file content.",
            )

        # 4. Structured plain text formats (txt, csv, md, json) — validate FULL buffer
        if ext in {"txt", "csv", "md", "json"} and self._is_plain_text(data):
            if ext == "json":
                try:
                    json.loads(data.decode("utf-8-sig"))
                except Exception:
                    return FileInspectionResult(
                        is_safe=False,
                        detected_mime="application/json",
                        detected_type="invalid_json",
                        extension_matches=False,
                        risk_level="blocked",
                        reason="Malformed JSON content.",
                    )
                return FileInspectionResult(
                    is_safe=True,
                    detected_mime="application/json",
                    detected_type="json",
                    extension_matches=True,
                    risk_level="trusted",
                )
            mime_map = {"txt": "text/plain", "csv": "text/csv", "md": "text/markdown"}
            return FileInspectionResult(
                is_safe=True,
                detected_mime=mime_map[ext],
                detected_type=ext,
                extension_matches=True,
                risk_level="trusted",
            )

        return FileInspectionResult(
            is_safe=False,
            detected_mime="application/octet-stream",
            detected_type="unknown",
            extension_matches=False,
            risk_level="blocked",
            reason=f"Unrecognized or unsupported binary file type for '.{ext}'.",
        )

    def inspect_file(self, path: str | Path) -> FileInspectionResult:
        """Verify file size cap, then read and inspect a file on disk."""
        file_path = Path(path)
        if not file_path.is_file():
            return FileInspectionResult(
                is_safe=False,
                detected_mime="application/x-missing",
                detected_type="missing",
                extension_matches=False,
                risk_level="blocked",
                reason=f"File not found: {file_path}",
            )
        size = file_path.stat().st_size
        if size > self.config.max_file_bytes:
            return FileInspectionResult(
                is_safe=False,
                detected_mime="application/octet-stream",
                detected_type="oversized_file",
                extension_matches=False,
                risk_level="blocked",
                reason=f"File size ({size} bytes) exceeds max limit ({self.config.max_file_bytes} bytes).",
            )
        return self.inspect_bytes(file_path.read_bytes(), filename=file_path.name)
