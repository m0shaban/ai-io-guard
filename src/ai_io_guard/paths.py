"""Symlink-safe Path Containment, Unicode Filename Sanitization & NUL-Byte Defense."""

from __future__ import annotations

import os
import re
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

_SAFE_FILENAME_RE = re.compile(r"[^\w\u0600-\u06FF.\- ]+", re.UNICODE)


class PathGuardError(ValueError):
    """Raised when an untrusted filename or path escapes allowed containment boundaries."""


def sanitize_null_bytes(value: Any) -> Any:
    """Recursively strip raw NUL bytes (``\\x00``) and escaped ``\\u0000`` sequences.

    Prevents PostgreSQL ``ValueError: A string literal cannot contain NUL (0x00) characters``
    crashes when ingesting noisy OCR / PDF extraction outputs.
    """
    if isinstance(value, str):
        return value.replace("\x00", "").replace("\\u0000", "")
    if isinstance(value, dict):
        return {k: sanitize_null_bytes(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_null_bytes(v) for v in value]
    if isinstance(value, tuple):
        return tuple(sanitize_null_bytes(v) for v in value)
    return value


class PathGuard:
    """Symlink-safe file path jail and filename sanitizer for AI tool & upload boundaries."""

    def __init__(
        self,
        allowed_roots: Iterable[Path | str],
        *,
        allowed_extensions: Iterable[str] | None = None,
    ) -> None:
        roots = tuple(Path(os.path.realpath(str(r))) for r in allowed_roots)
        if not roots:
            raise PathGuardError("At least one allowed root directory is required.")
        self.allowed_roots: tuple[Path, ...] = roots
        self.allowed_extensions: frozenset[str] | None = (
            frozenset(e.lower() if e.startswith(".") else f".{e.lower()}" for e in allowed_extensions)
            if allowed_extensions is not None
            else None
        )

    @classmethod
    def sanitize_filename(
        cls,
        raw_filename: str | None,
        *,
        prefix_uuid: bool = False,
        max_stem_length: int = 100,
    ) -> str:
        """Strip path components, drive letters, NUL bytes, and unsafe chars while keeping Arabic/Unicode."""
        if not raw_filename:
            raise PathGuardError("Filename is empty.")

        cleaned = str(raw_filename).replace("\x00", "").replace("\\", "/")
        base = os.path.basename(cleaned).strip()
        if not base or base in {".", ".."} or os.path.splitdrive(base)[0]:
            raise PathGuardError(f"Unsafe filename: {raw_filename!r}")

        stem, ext = os.path.splitext(base)
        safe_stem = _SAFE_FILENAME_RE.sub("_", stem).strip(" ._") or "file"
        safe_ext = re.sub(r"[^a-zA-Z0-9.]", "", ext).lower()
        safe_stem = safe_stem[: max(1, max_stem_length)]
        if prefix_uuid:
            return f"{uuid.uuid4().hex[:12]}_{safe_stem}{safe_ext}"
        return f"{safe_stem}{safe_ext}"

    def resolve_contained(
        self,
        untrusted_path: str | Path,
        *,
        must_exist: bool = True,
    ) -> Path:
        """Resolve ``untrusted_path`` and guarantee the real path stays strictly inside ``allowed_roots``."""
        raw = str(untrusted_path or "").strip()
        if not raw or "\x00" in raw:
            raise PathGuardError("Invalid or NUL-containing path.")

        p_raw = Path(raw)
        candidates: list[Path] = []
        if p_raw.is_absolute():
            candidates.append(Path(os.path.realpath(str(p_raw))))
        else:
            norm_rel = os.path.normpath(raw)
            if norm_rel.startswith("..") or os.path.splitdrive(norm_rel)[0]:
                raise PathGuardError(f"Path traversal blocked: {raw!r}")
            for root in self.allowed_roots:
                candidates.append(Path(os.path.realpath(str(root / norm_rel))))

        for cand in candidates:
            for root in self.allowed_roots:
                if not cand.is_relative_to(root):
                    continue
                if self.allowed_extensions is not None and cand.suffix.lower() not in self.allowed_extensions:
                    raise PathGuardError(f"Extension '{cand.suffix.lower()}' is not allowed.")
                if not must_exist or cand.is_file():
                    return cand

        if must_exist:
            raise PathGuardError(f"File not found inside allowed roots: {raw!r}")
        raise PathGuardError(f"Path escapes allowed roots: {raw!r}")
