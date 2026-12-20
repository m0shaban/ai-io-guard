"""Zero-dependency Magic-Byte, OOXML Macro, Zip-Slip & Zip-Bomb File Inspector.

Inspects uploaded or ingested documents for AI/RAG pipelines without relying on
untrusted filename extensions alone.
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class FileInspectorConfig:
    """Thresholds and rules for ``FileInspector``."""

    max_decompressed_bytes: int = 120 * 1024 * 1024  # 120 MB
    max_compression_ratio: float = 100.0
    max_archive_entries: int = 5_000
    allow_macros: bool = False
    allow_generic_zip: bool = False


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
    def _is_plain_text(header: bytes) -> bool:
        if b"\x00" in header:
            return False
        try:
            header.decode("utf-8-sig")
            return True
        except UnicodeDecodeError:
            return False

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

            total_uncompressed = 0
            names: set[str] = set()
            has_macros = False

            for info in infos:
                norm_name = info.filename.replace("\\", "/")
                if (
                    norm_name.startswith("/")
                    or norm_name.startswith("../")
                    or "/../" in norm_name
                    or (len(norm_name) >= 2 and norm_name[1] == ":")
                ):
                    return FileInspectionResult(
                        is_safe=False,
                        detected_mime="application/zip",
                        detected_type="zip_slip",
                        extension_matches=False,
                        risk_level="blocked",
                        reason=f"Zip-Slip path traversal entry detected: {info.filename}",
                    )
                names.add(norm_name.lower())
                total_uncompressed += info.file_size
                if "vbaproject.bin" in norm_name.lower():
                    has_macros = True

            if total_uncompressed > self.config.max_decompressed_bytes:
                return FileInspectionResult(
                    is_safe=False,
                    detected_mime="application/zip",
                    detected_type="zip_bomb",
                    extension_matches=False,
                    risk_level="blocked",
                    reason=(
                        f"Decompressed archive size ({total_uncompressed} bytes) exceeds "
                        f"limit ({self.config.max_decompressed_bytes} bytes)."
                    ),
                )

            compressed_size = max(1, len(data))
            ratio = total_uncompressed / float(compressed_size)
            if ratio > self.config.max_compression_ratio and total_uncompressed > 1_048_576:
                return FileInspectionResult(
                    is_safe=False,
                    detected_mime="application/zip",
                    detected_type="zip_bomb",
                    extension_matches=False,
                    risk_level="blocked",
                    reason=f"Suspicious Zip-Bomb compression ratio ({ratio:.1f}:1).",
                )

            if has_macros and not self.config.allow_macros:
                return FileInspectionResult(
                    is_safe=False,
                    detected_mime="application/vnd.ms-office.vba",
                    detected_type="ooxml_macro_blocked",
                    extension_matches=False,
                    risk_level="blocked",
                    reason="Embedded VBA macros (vbaProject.bin) are blocked by policy.",
                )

            if "word/document.xml" in names:
                return FileInspectionResult(
                    is_safe=True,
                    detected_mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    detected_type="docx",
                    extension_matches=(ext == "docx"),
                    risk_level="trusted" if ext == "docx" else "suspicious",
                    metadata={"entries": len(infos), "uncompressed_bytes": total_uncompressed},
                )
            if "xl/workbook.xml" in names:
                return FileInspectionResult(
                    is_safe=True,
                    detected_mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    detected_type="xlsx",
                    extension_matches=(ext == "xlsx"),
                    risk_level="trusted" if ext == "xlsx" else "suspicious",
                    metadata={"entries": len(infos), "uncompressed_bytes": total_uncompressed},
                )
            if "ppt/presentation.xml" in names:
                return FileInspectionResult(
                    is_safe=True,
                    detected_mime="application/vnd.openxmlformats-officedocument.presentationml.presentation",
                    detected_type="pptx",
                    extension_matches=(ext == "pptx"),
                    risk_level="trusted" if ext == "pptx" else "suspicious",
                    metadata={"entries": len(infos), "uncompressed_bytes": total_uncompressed},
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

            return FileInspectionResult(
                is_safe=True,
                detected_mime="application/zip",
                detected_type="zip",
                extension_matches=(ext == "zip"),
                risk_level="trusted" if ext == "zip" else "suspicious",
                metadata={"entries": len(infos), "uncompressed_bytes": total_uncompressed},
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

        ext = os.path.splitext(filename)[1].lower().lstrip(".")
        header = data[:2048]
        header_lower = header.lstrip(b"\xef\xbb\xbf \t\r\n").lower()

        # 1. Blocked executable / active script signatures
        for sig, mime, msg in _BLOCKED_SIGNATURES:
            if header.startswith(sig) or header_lower.startswith(sig.lower()):
                return FileInspectionResult(
                    is_safe=False,
                    detected_mime=mime,
                    detected_type="blocked_executable",
                    extension_matches=False,
                    risk_level="blocked",
                    reason=msg,
                )

        if b"<script" in header_lower or b"javascript:" in header_lower or b"onerror=" in header_lower:
            return FileInspectionResult(
                is_safe=False,
                detected_mime="text/html",
                detected_type="blocked_script",
                extension_matches=False,
                risk_level="blocked",
                reason="Active HTML/JavaScript payload detected in file header.",
            )

        # 2. Match binary magic signatures
        for sig, mime, ftype, valid_exts in _MAGIC_SIGNATURES:
            if header.startswith(sig):
                if ftype == "zip_ooxml":
                    return self._inspect_zip_ooxml(data, ext)
                matches = ext in valid_exts
                return FileInspectionResult(
                    is_safe=matches,
                    detected_mime=mime,
                    detected_type=ftype,
                    extension_matches=matches,
                    risk_level="trusted" if matches else "suspicious",
                    reason=None if matches else f"Extension '.{ext}' does not match detected type '{ftype}'.",
                )

        # 3. Structured plain text formats (txt, csv, md, json)
        if ext in {"txt", "csv", "md", "json"} and self._is_plain_text(header):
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
        """Read and inspect a file on disk."""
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
        return self.inspect_bytes(file_path.read_bytes(), filename=file_path.name)
