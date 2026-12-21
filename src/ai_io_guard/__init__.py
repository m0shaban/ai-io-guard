"""ai-io-guard: Zero-dependency deterministic I/O security firewall for AI agents & RAG."""

from __future__ import annotations

from .files import FileInspectionResult, FileInspector, FileInspectorConfig
from .paths import PathGuard, PathGuardError, sanitize_null_bytes
from .pii import (
    ALL_ENTITIES,
    PIIConfig,
    PIIMatch,
    PIIRedactionResult,
    PIIRedactor,
    RedactionMode,
    redact_pii,
)
from .regex import SafeRegexError, is_safe_regex, safe_findall, safe_search
from .sql import SQLGuard, SQLGuardConfig, SQLGuardError, SQLValidationResult, extract_sql_tables

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "ALL_ENTITIES",
    "FileInspectionResult",
    "FileInspector",
    "FileInspectorConfig",
    "PIIConfig",
    "PIIMatch",
    "PIIRedactionResult",
    "PIIRedactor",
    "PathGuard",
    "PathGuardError",
    "RedactionMode",
    "SQLGuard",
    "SQLGuardConfig",
    "SQLGuardError",
    "SQLValidationResult",
    "SafeRegexError",
    "extract_sql_tables",
    "is_safe_regex",
    "redact_pii",
    "safe_findall",
    "safe_search",
    "sanitize_null_bytes",
]
