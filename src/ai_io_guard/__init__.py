"""ai-io-guard: Zero-dependency deterministic I/O security firewall for AI agents & RAG."""

from __future__ import annotations

from .files import FileInspectionResult, FileInspector, FileInspectorConfig
from .paths import PathGuard, PathGuardError, sanitize_null_bytes
from .regex import SafeRegexError, is_safe_regex, safe_findall, safe_search
from .sql import SQLGuard, SQLGuardConfig, SQLGuardError, SQLValidationResult, extract_sql_tables

__version__ = "0.1.1"

__all__ = [
    "__version__",
    "FileInspectionResult",
    "FileInspector",
    "FileInspectorConfig",
    "PathGuard",
    "PathGuardError",
    "SQLGuard",
    "SQLGuardConfig",
    "SQLGuardError",
    "SQLValidationResult",
    "SafeRegexError",
    "extract_sql_tables",
    "is_safe_regex",
    "safe_findall",
    "safe_search",
    "sanitize_null_bytes",
]
