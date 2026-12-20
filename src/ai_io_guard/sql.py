"""Deterministic Read-Only SQL Guard for Text-to-SQL AI Agents.

Validates LLM-generated SQL queries before execution:
- Strips SQL comments and string literals using a lexical scanner so attacks cannot hide
  inside comments and benign words inside string literals do not cause false positives.
- Blocks stacked statements, DDL/DML mutations, side-channel/DoS functions, system schemas,
  and optional UNION/RECURSIVE abuse.
- Extracts referenced tables across FROM, JOIN, comma joins, subqueries, and CTEs.
- Enforces configurable table allowlists and prevents CTE/subquery shadowing of RBAC tables.
- Enforces or clamps a maximum ``LIMIT`` clause automatically.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

_FORBIDDEN_KEYWORDS_RE = re.compile(
    r"\b("
    r"INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|"
    r"EXEC|EXECUTE|CALL|MERGE|COPY|LOCK|VACUUM|INTO|SHUTDOWN|"
    r"PG_SLEEP\w*|SLEEP|WAITFOR|BENCHMARK|GENERATE_SERIES|"
    r"XPATH|CURRENT_SETTING|SET_CONFIG|"
    r"\w*_TO_XML\w*|PG_READ_\w*|PG_LS_\w*|PG_STAT_\w*|LO_\w+"
    r")\b",
    re.IGNORECASE,
)

_DEFAULT_FORBIDDEN_SCHEMAS: frozenset[str] = frozenset(
    {
        "pg_catalog",
        "information_schema",
        "mysql",
        "performance_schema",
        "sys",
        "sqlite_master",
        "sqlite_schema",
    }
)

_LIMIT_RE = re.compile(r"\bLIMIT\s+(\d+)\b", re.IGNORECASE)
_CTE_NAME_RE = re.compile(r"(?:\bWITH\b|,)\s*([A-Za-z_][\w$]*)\s+AS\s*\(", re.IGNORECASE)
_FROM_JOIN_RE = re.compile(
    r"\b(?:FROM|JOIN)\s+([`\"'\[\]A-Za-z0-9_.$]+(?:\s*,\s*[`\"'\[\]A-Za-z0-9_.$]+)*)",
    re.IGNORECASE,
)


class SQLGuardError(ValueError):
    """Raised when an LLM-generated SQL query violates security policy."""


@dataclass(frozen=True)
class SQLGuardConfig:
    """Policy configuration for ``SQLGuard``."""

    allowed_tables: frozenset[str] = field(default_factory=frozenset)
    protected_tables: frozenset[str] = field(default_factory=frozenset)
    forbidden_tables: frozenset[str] = field(default_factory=frozenset)
    forbidden_schemas: frozenset[str] = _DEFAULT_FORBIDDEN_SCHEMAS
    allow_union: bool = False
    allow_recursive_cte: bool = False
    max_limit: int = 1000
    enforce_limit: bool = True
    max_query_length: int = 10_000


@dataclass(frozen=True)
class SQLValidationResult:
    """Structured verdict from ``SQLGuard.validate``."""

    is_safe: bool
    sanitized_sql: str
    referenced_tables: list[str]
    cte_names: list[str]
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_comments_and_literals(sql: str) -> str:
    """Replace SQL comments with spaces and string literals with empty quotes ''."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        # Line comment: -- ...
        if ch == "-" and nxt == "-":
            out.append(" ")
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue

        # Block comment: /* ... */
        if ch == "/" and nxt == "*":
            out.append(" ")
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            i += 2
            continue

        # Single-quoted string literal (handles '' escapes)
        if ch == "'":
            out.append("''")
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue

        # Dollar-quoted PostgreSQL string: $$ ... $$
        if ch == "$" and nxt == "$":
            out.append("''")
            i += 2
            end = sql.find("$$", i)
            if end == -1:
                break
            i = end + 2
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _normalize_identifier(raw: str) -> str:
    """Normalize a raw table or schema.table token to lowercase without quotes."""
    parts = [p.strip().strip('"\'`[]').lower() for p in raw.strip().split(".")]
    parts = [p for p in parts if p]
    return ".".join(parts)


def extract_sql_tables(sql: str) -> tuple[set[str], set[str]]:
    """Extract ``(referenced_tables, cte_names)`` from a SQL query deterministically.

    Preserves explicit schema prefixes (e.g. ``public.orders``) so schema-qualified
    references cannot bypass allowlist or RBAC checks.
    """
    scrubbed = _strip_comments_and_literals(sql)
    ctes = {_normalize_identifier(m.group(1)) for m in _CTE_NAME_RE.finditer(scrubbed)}

    tables: set[str] = set()
    for match in _FROM_JOIN_RE.finditer(scrubbed):
        segment = match.group(1)
        for chunk in segment.split(","):
            token = chunk.strip().split()[0] if chunk.strip() else ""
            if not token or token.startswith("("):
                continue
            ident = _normalize_identifier(token)
            if ident and ident not in {"select", "lateral", "unnest", "values", "only"}:
                tables.add(ident)

    return tables, ctes


class SQLGuard:
    """Deterministic Read-Only SQL firewall for Text-to-SQL AI pipelines."""

    def __init__(
        self,
        *,
        allowed_tables: Iterable[str] | None = None,
        protected_tables: Iterable[str] | None = None,
        forbidden_tables: Iterable[str] | None = None,
        allow_union: bool = False,
        allow_recursive_cte: bool = False,
        max_limit: int = 1000,
        enforce_limit: bool = True,
        max_query_length: int = 10_000,
    ) -> None:
        self.config = SQLGuardConfig(
            allowed_tables=frozenset(_normalize_identifier(t) for t in (allowed_tables or ())),
            protected_tables=frozenset(_normalize_identifier(t) for t in (protected_tables or ())),
            forbidden_tables=frozenset(_normalize_identifier(t) for t in (forbidden_tables or ())),
            allow_union=allow_union,
            allow_recursive_cte=allow_recursive_cte,
            max_limit=max(1, int(max_limit)),
            enforce_limit=enforce_limit,
            max_query_length=max(64, int(max_query_length)),
        )

    def _apply_limit(self, sql: str) -> str:
        """Clamp existing LIMIT or append a safe LIMIT clause."""
        if not self.config.enforce_limit:
            return sql
        cleaned = sql.rstrip().rstrip(";").rstrip()
        matches = list(_LIMIT_RE.finditer(cleaned))
        if matches:
            last = matches[-1]
            cur_limit = int(last.group(1))
            if cur_limit > self.config.max_limit:
                return (
                    cleaned[: last.start(1)]
                    + str(self.config.max_limit)
                    + cleaned[last.end(1) :]
                )
            return cleaned
        return f"{cleaned} LIMIT {self.config.max_limit}"

    def validate(self, sql: str, *, raise_on_error: bool = False) -> SQLValidationResult:
        """Validate a SQL query and return a ``SQLValidationResult`` (or raise ``SQLGuardError``)."""
        raw = (sql or "").strip()

        def _reject(reason: str, tables: set[str] | None = None, ctes: set[str] | None = None) -> SQLValidationResult:
            if raise_on_error:
                raise SQLGuardError(reason)
            return SQLValidationResult(
                is_safe=False,
                sanitized_sql="",
                referenced_tables=sorted(tables or set()),
                cte_names=sorted(ctes or set()),
                reason=reason,
            )

        if not raw:
            return _reject("Empty SQL query.")
        if "\x00" in raw:
            return _reject("NUL byte detected in SQL query.")
        if len(raw) > self.config.max_query_length:
            return _reject(f"SQL query exceeds max length ({self.config.max_query_length} chars).")

        scrubbed = _strip_comments_and_literals(raw).strip()
        # Strip at most one trailing semicolon; any remaining semicolon indicates stacked queries
        without_trailing = scrubbed.rstrip(";").strip()
        if ";" in without_trailing:
            return _reject("Multiple / stacked SQL statements are forbidden.")

        # Must start with SELECT or WITH
        if not re.match(r"^(?:SELECT|WITH)\b", without_trailing, re.IGNORECASE):
            return _reject("Only read-only SELECT or WITH queries are permitted.")

        # Forbidden keywords / side-channel functions
        bad_kw = _FORBIDDEN_KEYWORDS_RE.search(without_trailing)
        if bad_kw is not None:
            return _reject(f"Forbidden SQL operation or function detected: {bad_kw.group(1).upper()}.")

        if not self.config.allow_union and re.search(r"\bUNION\b", without_trailing, re.IGNORECASE):
            return _reject("UNION queries are disabled by policy.")

        if not self.config.allow_recursive_cte and re.search(r"\bRECURSIVE\b", without_trailing, re.IGNORECASE):
            return _reject("RECURSIVE CTEs are disabled by policy.")

        tables, ctes = extract_sql_tables(raw)

        # Anti-shadowing check: CTEs may never shadow RBAC-protected table names
        shadowed = ctes & self.config.protected_tables
        if shadowed:
            return _reject(
                f"CTE name shadows protected RBAC table(s): {', '.join(sorted(shadowed))}.",
                tables,
                ctes,
            )

        # Check forbidden schemas & tables
        for tbl in tables:
            base_name = tbl.split(".")[-1]
            schema_name = tbl.split(".")[0] if "." in tbl else ""
            if schema_name in self.config.forbidden_schemas or base_name in self.config.forbidden_schemas:
                return _reject(f"Access to system schema/table '{tbl}' is forbidden.", tables, ctes)
            if tbl in self.config.forbidden_tables or base_name in self.config.forbidden_tables:
                return _reject(f"Access to forbidden table '{tbl}' is denied.", tables, ctes)

        # Allowlist enforcement (ignore CTE aliases)
        real_tables = {t for t in tables if t not in ctes}
        if self.config.allowed_tables:
            unauthorized = [
                t
                for t in sorted(real_tables)
                if t not in self.config.allowed_tables
                and ("." in t or t not in self.config.allowed_tables)
            ]
            if unauthorized:
                return _reject(
                    f"Table(s) not in allowlist: {', '.join(unauthorized)}.",
                    real_tables,
                    ctes,
                )

        sanitized = self._apply_limit(raw)
        return SQLValidationResult(
            is_safe=True,
            sanitized_sql=sanitized,
            referenced_tables=sorted(real_tables),
            cte_names=sorted(ctes),
            reason=None,
        )
