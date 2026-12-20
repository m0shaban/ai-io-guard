"""Deterministic Read-Only SQL Guard for Text-to-SQL AI Agents (Tokenizer-Hardened).

Validates LLM-generated SQL queries before execution:
- Uses a strict lexical tokenizer that rejects backslash-escaped strings (\\' / E'...'),
  MySQL conditional comments (/*! ... */), nested block comments, hash comments (#),
  and tagged dollar-quoted strings ($tag$...$tag$) to prevent parser desynchronization.
- Strips all SQL comments from ``sanitized_sql`` so trailing ``--`` can never comment out
  an appended ``LIMIT`` clause.
- Blocks stacked statements, DDL/DML mutations, locking clauses (FOR UPDATE/SHARE),
  side-channel/DoS functions, system schemas, and optional UNION/INTERSECT/EXCEPT/RECURSIVE.
- Extracts referenced tables via token-stream state machine across FROM, JOIN, aliased
  comma-joins, FROM ONLY, parenthesized tables, schema.table with spaces, subqueries,
  and CTEs (including column lists & [NOT] MATERIALIZED) while tracking CTE scope so
  self-named CTEs (``WITH secret AS (SELECT * FROM secret)``) NEVER bypass allowlists.
- Enforces outer depth-0 ``LIMIT <= max_limit`` (rejects ``LIMIT ALL`` / unbounded ``FETCH``).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

_FORBIDDEN_KEYWORDS: frozenset[str] = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "TRUNCATE",
        "ALTER",
        "CREATE",
        "GRANT",
        "REVOKE",
        "EXEC",
        "EXECUTE",
        "CALL",
        "MERGE",
        "COPY",
        "LOCK",
        "VACUUM",
        "INTO",
        "SHUTDOWN",
        "SLEEP",
        "WAITFOR",
        "BENCHMARK",
        "GENERATE_SERIES",
        "XPATH",
        "CURRENT_SETTING",
        "SET_CONFIG",
        "LOAD_EXTENSION",
        "LOAD_FILE",
        "DBLINK",
        "DBLINK_EXEC",
        "DBLINK_CONNECT",
        "TABLE",
    }
)

_FORBIDDEN_FUNC_PREFIXES: tuple[str, ...] = (
    "PG_SLEEP",
    "PG_READ_",
    "PG_LS_",
    "PG_STAT_",
    "PG_TERMINATE_",
    "PG_CANCEL_",
    "PG_RELOAD_",
    "LO_",
    "DBLINK",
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

_CLAUSE_TERMINATORS: frozenset[str] = frozenset(
    {
        "WHERE",
        "GROUP",
        "ORDER",
        "HAVING",
        "LIMIT",
        "OFFSET",
        "FETCH",
        "UNION",
        "INTERSECT",
        "EXCEPT",
        "FOR",
        "WINDOW",
        "SET",
        "VALUES",
        "ON",
        "USING",
        "INNER",
        "LEFT",
        "RIGHT",
        "FULL",
        "CROSS",
        "NATURAL",
        "JOIN",
        "SELECT",
    }
)

_TABLE_MODIFIERS: frozenset[str] = frozenset({"ONLY", "LATERAL"})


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


@dataclass(frozen=True)
class _Token:
    kind: str  # "WORD" | "QIDENT" | "STRING" | "NUMBER" | "PUNCT"
    value: str
    upper: str
    start: int
    end: int
    depth: int


def _normalize_identifier(raw: str) -> str:
    parts = [p.strip().strip('"\'`[]').lower() for p in raw.strip().split(".")]
    parts = [p for p in parts if p]
    return ".".join(parts)


def _tokenize_and_strip_comments(sql: str) -> tuple[list[_Token], str]:
    """Tokenize SQL strictly and produce a comment-free SQL string.

    Raises ``SQLGuardError`` on parser-desynchronizing constructs:
    - Backslash escapes inside single-quoted literals or ``E'...'`` escape strings
    - MySQL conditional comments (``/*!``), nested ``/*``, or ``#`` comments
    - Tagged/untagged PostgreSQL dollar-quoted strings (``$tag$...$tag$``)
    - Unterminated strings, quoted identifiers, or block comments
    """
    tokens: list[_Token] = []
    clean_parts: list[str] = []
    i = 0
    n = len(sql)
    depth = 0

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        # Whitespace
        if ch.isspace():
            clean_parts.append(" " if ch != "\n" else "\n")
            i += 1
            continue

        # Hash comment (#) — dialect ambiguity with MySQL comments
        if ch == "#":
            raise SQLGuardError("Hash (#) comments/operators are forbidden in guarded SQL.")

        # Line comment: -- ...
        if ch == "-" and nxt == "-":
            clean_parts.append(" ")
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue

        # Block comment: /* ... */ (reject MySQL /*! conditional & nested /*)
        if ch == "/" and nxt == "*":
            if i + 2 < n and sql[i + 2] == "!":
                raise SQLGuardError("MySQL conditional comments (/*! ... */) are forbidden.")
            i += 2
            closed = False
            while i + 1 < n:
                if sql[i] == "/" and sql[i + 1] == "*":
                    raise SQLGuardError("Nested block comments are forbidden.")
                if sql[i] == "*" and sql[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                i += 1
            if not closed:
                raise SQLGuardError("Unterminated block comment.")
            clean_parts.append(" ")
            continue

        # Dollar-quoted strings ($...$) — reject to prevent dialect bypass
        if ch == "$":
            if re.match(r"\$[A-Za-z_0-9]*\$", sql[i:]):
                raise SQLGuardError("Dollar-quoted strings ($...$) are forbidden in guarded SQL.")
            # Allow positional parameters like $1
            m_param = re.match(r"\$\d+", sql[i:])
            if m_param:
                val = m_param.group(0)
                start = len("".join(clean_parts))
                clean_parts.append(val)
                tokens.append(_Token("NUMBER", val, val, start, start + len(val), depth))
                i += len(val)
                continue
            raise SQLGuardError("Unexpected '$' token in SQL.")

        # PostgreSQL escape string prefix E'...' or e'...'
        if ch in ("E", "e") and nxt == "'" and (i == 0 or not (sql[i - 1].isalnum() or sql[i - 1] == "_")):
            raise SQLGuardError("Escape string literals (E'...') are forbidden.")

        # Single-quoted string literal (reject backslash escape sequences)
        if ch == "'":
            j = i + 1
            closed = False
            while j < n:
                if sql[j] == "\\":
                    raise SQLGuardError("Backslash escapes inside SQL string literals are forbidden.")
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                raise SQLGuardError("Unterminated string literal.")
            raw_lit = sql[i:j]
            start = len("".join(clean_parts))
            clean_parts.append(raw_lit)
            tokens.append(_Token("STRING", raw_lit, raw_lit, start, start + len(raw_lit), depth))
            i = j
            continue

        # Quoted identifiers: "...", `...`, [...]
        if ch in ('"', "`", "["):
            close_ch = "]" if ch == "[" else ch
            j = i + 1
            closed = False
            while j < n:
                if sql[j] == close_ch:
                    if close_ch != "]" and j + 1 < n and sql[j + 1] == close_ch:
                        j += 2
                        continue
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                raise SQLGuardError("Unterminated quoted identifier.")
            raw_id = sql[i:j]
            start = len("".join(clean_parts))
            clean_parts.append(raw_id)
            unquoted = raw_id[1:-1].replace(close_ch * 2, close_ch)
            tokens.append(_Token("QIDENT", unquoted, unquoted.upper(), start, start + len(raw_id), depth))
            i = j
            continue

        # Numbers
        if ch.isdigit():
            j = i
            while j < n and (sql[j].isdigit() or sql[j] == "."):
                j += 1
            val = sql[i:j]
            start = len("".join(clean_parts))
            clean_parts.append(val)
            tokens.append(_Token("NUMBER", val, val, start, start + len(val), depth))
            i = j
            continue

        # Words / identifiers / keywords
        if ch.isalpha() or ch == "_":
            j = i
            while j < n and (sql[j].isalnum() or sql[j] in ("_", "$")):
                j += 1
            val = sql[i:j]
            start = len("".join(clean_parts))
            clean_parts.append(val)
            tokens.append(_Token("WORD", val, val.upper(), start, start + len(val), depth))
            i = j
            continue

        # Punctuation & parentheses
        if ch == "(":
            start = len("".join(clean_parts))
            clean_parts.append(ch)
            tokens.append(_Token("PUNCT", ch, ch, start, start + 1, depth))
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth -= 1
            if depth < 0:
                raise SQLGuardError("Unbalanced closing parenthesis in SQL.")
            start = len("".join(clean_parts))
            clean_parts.append(ch)
            tokens.append(_Token("PUNCT", ch, ch, start, start + 1, depth))
            i += 1
            continue

        start = len("".join(clean_parts))
        clean_parts.append(ch)
        tokens.append(_Token("PUNCT", ch, ch, start, start + 1, depth))
        i += 1

    if depth != 0:
        raise SQLGuardError("Unbalanced parentheses in SQL.")

    raw_clean = "".join(clean_parts)
    lstrip_len = len(raw_clean) - len(raw_clean.lstrip())
    clean_sql = raw_clean.strip()
    if lstrip_len > 0:
        tokens = [
            _Token(t.kind, t.value, t.upper, t.start - lstrip_len, t.end - lstrip_len, t.depth)
            for t in tokens
        ]
    return tokens, clean_sql


def _parse_qualified_ident(tokens: list[_Token], idx: int) -> tuple[str | None, int]:
    """Read an identifier or ``schema . table`` starting at ``idx``."""
    if idx >= len(tokens) or tokens[idx].kind not in ("WORD", "QIDENT"):
        return None, idx
    parts = [tokens[idx].value.lower()]
    j = idx + 1
    while j + 1 < len(tokens) and tokens[j].value == "." and tokens[j + 1].kind in ("WORD", "QIDENT"):
        parts.append(tokens[j + 1].value.lower())
        j += 2
    return ".".join(parts), j


def _extract_tables_and_ctes_from_tokens(tokens: list[_Token]) -> tuple[set[str], set[str]]:
    """Extract all referenced real tables (respecting CTE definition scope) and CTE names.

    Crucially, if a CTE is named ``x`` and its own body selects ``FROM x``, ``x`` is recorded
    as a REAL table reference because inside ``WITH x AS (SELECT * FROM x)`` the inner ``x``
    refers to the underlying database table, NOT the CTE itself!
    """
    ctes: set[str] = set()
    # Each entry: (body_start, body_end, scope_end, cte_name)
    cte_body_spans: list[tuple[int, int, int, str]] = []

    i = 0
    n = len(tokens)
    # 1. Parse WITH CTE definitions (handles column lists, quoted names, [NOT] MATERIALIZED, subquery scope)
    while i < n:
        tok = tokens[i]
        if tok.kind == "WORD" and tok.upper == "WITH":
            with_depth = tok.depth
            scope_end = n
            if with_depth > 0:
                m = i + 1
                while m < n and tokens[m].depth >= with_depth:
                    m += 1
                scope_end = m

            j = i + 1
            if j < n and tokens[j].kind == "WORD" and tokens[j].upper == "RECURSIVE":
                j += 1
            while j < n:
                if tokens[j].kind not in ("WORD", "QIDENT"):
                    break
                cte_name = tokens[j].value.lower()
                k = j + 1
                # Optional column list: WITH cte (col1, col2) AS (...)
                if k < n and tokens[k].value == "(":
                    start_d = tokens[k].depth
                    k += 1
                    while k < n and not (tokens[k].value == ")" and tokens[k].depth == start_d):
                        k += 1
                    k += 1
                if k >= n or not (tokens[k].kind == "WORD" and tokens[k].upper == "AS"):
                    break
                k += 1
                # Optional PostgreSQL 12+ [NOT] MATERIALIZED
                if k < n and tokens[k].kind == "WORD" and tokens[k].upper == "NOT":
                    k += 1
                if k < n and tokens[k].kind == "WORD" and tokens[k].upper == "MATERIALIZED":
                    k += 1
                if k >= n or tokens[k].value != "(":
                    break
                body_start = k
                body_depth = tokens[k].depth
                k += 1
                while k < n and not (tokens[k].value == ")" and tokens[k].depth == body_depth):
                    k += 1
                body_end = k
                ctes.add(cte_name)
                cte_body_spans.append((body_start, body_end, scope_end, cte_name))
                k += 1
                if k < n and tokens[k].value == ",":
                    j = k + 1
                    continue
                break
        i += 1

    # Helper: which CTE names are actually in scope at token position `pos`
    def _visible_ctes_at(pos: int) -> set[str]:
        visible: set[str] = set()
        for _start, end, scope_end, name in cte_body_spans:
            if end < pos < scope_end:
                visible.add(name)
        return visible

    # 2. Parse FROM / JOIN clauses (handles ONLY, LATERAL, aliased comma-joins, parenthesized tables)
    real_tables: set[str] = set()
    i = 0
    while i < n:
        tok = tokens[i]
        if tok.kind == "WORD" and tok.upper in ("FROM", "JOIN"):
            clause_depth = tok.depth
            j = i + 1
            expect_table = True
            while j < n:
                t = tokens[j]
                if t.depth < clause_depth:
                    break
                if t.depth == clause_depth:
                    if t.value == ";":
                        break
                    if t.kind == "WORD" and t.upper in _CLAUSE_TERMINATORS:
                        break
                    if t.value == ",":
                        expect_table = True
                        j += 1
                        continue
                    if expect_table:
                        if t.kind == "WORD" and t.upper in _TABLE_MODIFIERS:
                            j += 1
                            continue
                        if t.value == "(":
                            # Only treat as subquery when the IMMEDIATE next token is SELECT or WITH
                            if (
                                j + 1 < n
                                and tokens[j + 1].kind == "WORD"
                                and tokens[j + 1].upper in ("SELECT", "WITH")
                            ):
                                # Skip past subquery opener; outer loop will inspect tokens inside it
                                expect_table = False
                                j += 1
                                continue
                            # Parenthesized table/comma-join/join expression: scan all tables until matching ')'
                            close_p = j + 1
                            while close_p < n and not (
                                tokens[close_p].value == ")" and tokens[close_p].depth == clause_depth
                            ):
                                close_p += 1
                            p = j + 1
                            inner_expect = True
                            while p < close_p:
                                pt = tokens[p]
                                if pt.value == "(":
                                    is_subquery = (
                                        p + 1 < close_p
                                        and tokens[p + 1].kind == "WORD"
                                        and tokens[p + 1].upper in ("SELECT", "WITH")
                                    )
                                    # Skip subqueries (visited by outer loop) AND non-table expr parens (e.g. ON coalesce(a, b))
                                    if is_subquery or not inner_expect:
                                        sub_d = pt.depth
                                        p += 1
                                        while p < close_p and not (
                                            tokens[p].value == ")" and tokens[p].depth == sub_d
                                        ):
                                            p += 1
                                        inner_expect = False
                                    p += 1
                                    continue
                                if pt.value == "," or (pt.kind == "WORD" and pt.upper == "JOIN"):
                                    inner_expect = True
                                    p += 1
                                    continue
                                if pt.kind == "WORD" and pt.upper in ("ON", "USING", "AS"):
                                    inner_expect = False
                                    p += 1
                                    continue
                                if inner_expect:
                                    if pt.kind == "WORD" and pt.upper in _TABLE_MODIFIERS:
                                        p += 1
                                        continue
                                    ident, next_p = _parse_qualified_ident(tokens, p)
                                    if ident:
                                        if next_p < close_p and tokens[next_p].value == "(":
                                            inner_expect = False
                                            p = next_p
                                            continue
                                        visible = _visible_ctes_at(p)
                                        if "." in ident or ident not in visible:
                                            real_tables.add(ident)
                                        inner_expect = False
                                        p = next_p
                                        continue
                                p += 1
                            expect_table = False
                            j = close_p + 1
                            continue
                        ident, next_j = _parse_qualified_ident(tokens, j)
                        if ident:
                            # Skip table-valued function calls like unnest(...)
                            if next_j < n and tokens[next_j].value == "(":
                                expect_table = False
                                j = next_j
                                continue
                            visible = _visible_ctes_at(j)
                            if "." in ident or ident not in visible:
                                real_tables.add(ident)
                            expect_table = False
                            j = next_j
                            continue
                j += 1
        i += 1

    return real_tables, ctes


def extract_sql_tables(sql: str) -> tuple[set[str], set[str]]:
    """Extract ``(referenced_real_tables, cte_names)`` deterministically from a SQL query."""
    tokens, _ = _tokenize_and_strip_comments(sql)
    return _extract_tables_and_ctes_from_tokens(tokens)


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

    def _apply_outer_limit(self, tokens: list[_Token], clean_sql: str) -> str:
        """Enforce or clamp ``LIMIT`` strictly at parenthesis depth 0 on comment-free SQL."""
        base_sql = clean_sql.rstrip().rstrip(";").rstrip()
        if not self.config.enforce_limit:
            return base_sql

        # Inspect top-level (depth == 0) LIMIT or FETCH clauses
        depth0_limits: list[int] = [
            idx for idx, t in enumerate(tokens) if t.depth == 0 and t.kind == "WORD" and t.upper == "LIMIT"
        ]
        depth0_fetch: list[int] = [
            idx for idx, t in enumerate(tokens) if t.depth == 0 and t.kind == "WORD" and t.upper == "FETCH"
        ]

        if depth0_fetch:
            raise SQLGuardError("FETCH FIRST/NEXT clauses are not supported; use an integer LIMIT.")

        if depth0_limits:
            lim_idx = depth0_limits[-1]
            if lim_idx + 1 >= len(tokens):
                raise SQLGuardError("Incomplete LIMIT clause.")
            val_tok = tokens[lim_idx + 1]
            if val_tok.kind != "NUMBER" or not val_tok.value.isdigit():
                raise SQLGuardError("Non-integer LIMIT (such as LIMIT ALL or expression) is forbidden.")
            # Handle MySQL/SQLite `LIMIT offset, count` syntax by clamping `count` and forbidding trailing exprs
            if lim_idx + 2 < len(tokens) and tokens[lim_idx + 2].value == ",":
                if lim_idx + 3 >= len(tokens):
                    raise SQLGuardError("Incomplete LIMIT offset, count clause.")
                if lim_idx + 4 < len(tokens):
                    raise SQLGuardError("Trailing expression after LIMIT offset, count is forbidden.")
                count_tok = tokens[lim_idx + 3]
                if count_tok.kind != "NUMBER" or not count_tok.value.isdigit():
                    raise SQLGuardError("Non-integer LIMIT count is forbidden.")
                if int(count_tok.value) > self.config.max_limit:
                    return (
                        base_sql[: count_tok.start]
                        + str(self.config.max_limit)
                        + base_sql[count_tok.end :]
                    )
                return base_sql
            # Standard `LIMIT count [OFFSET integer]`: reject expressions like `LIMIT 1 + 99999` or `LIMIT 1e6`
            rest = tokens[lim_idx + 2 :]
            if rest:
                valid_offset = (
                    len(rest) == 2
                    and rest[0].kind == "WORD"
                    and rest[0].upper == "OFFSET"
                    and rest[1].kind == "NUMBER"
                    and rest[1].value.isdigit()
                )
                if not valid_offset:
                    raise SQLGuardError("Trailing expression or scientific notation in LIMIT clause is forbidden.")
            cur_val = int(val_tok.value)
            if cur_val > self.config.max_limit:
                return (
                    base_sql[: val_tok.start]
                    + str(self.config.max_limit)
                    + base_sql[val_tok.end :]
                )
            return base_sql

        return f"{base_sql}\nLIMIT {self.config.max_limit}"

    def validate(self, sql: str, *, raise_on_error: bool = False) -> SQLValidationResult:
        """Validate a SQL query and return a ``SQLValidationResult`` (or raise ``SQLGuardError``)."""
        raw = (sql or "").strip()

        def _reject(
            reason: str,
            tables: set[str] | None = None,
            ctes: set[str] | None = None,
        ) -> SQLValidationResult:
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

        try:
            tokens, clean_sql = _tokenize_and_strip_comments(raw)
        except SQLGuardError as exc:
            return _reject(str(exc))

        if not tokens:
            return _reject("SQL query contains no executable tokens.")

        # Strip at most one trailing semicolon; any other semicolon is a stacked statement
        while tokens and tokens[-1].value == ";":
            tokens = tokens[:-1]
        if any(t.value == ";" for t in tokens):
            return _reject("Multiple / stacked SQL statements are forbidden.")

        # Must begin with SELECT or WITH
        if tokens[0].kind != "WORD" or tokens[0].upper not in ("SELECT", "WITH"):
            return _reject("Only read-only SELECT or WITH queries are permitted.")

        # Inspect every WORD token (ignoring string literals and comments)
        for idx, tok in enumerate(tokens):
            if tok.kind != "WORD":
                continue
            up = tok.upper
            if up in _FORBIDDEN_KEYWORDS or up.startswith(_FORBIDDEN_FUNC_PREFIXES) or up.endswith("_TO_XML"):
                return _reject(f"Forbidden SQL operation or function detected: {up}.")
            if not self.config.allow_union and up in ("UNION", "INTERSECT", "EXCEPT"):
                return _reject(f"Set operation {up} is disabled by policy.")
            if not self.config.allow_recursive_cte and up == "RECURSIVE":
                return _reject("RECURSIVE CTEs are disabled by policy.")
            # Block row-locking read clauses (FOR UPDATE / FOR SHARE / FOR NO KEY UPDATE / FOR KEY SHARE)
            if up == "FOR" and idx + 1 < len(tokens):
                nxt_up = tokens[idx + 1].upper
                if nxt_up in ("UPDATE", "SHARE", "NO", "KEY"):
                    return _reject("Row-locking FOR UPDATE/SHARE clauses are forbidden in read-only mode.")

        real_tables, ctes = _extract_tables_and_ctes_from_tokens(tokens)

        # Anti-shadowing check: CTEs may never shadow protected, forbidden, or system catalog tables
        shadowed = ctes & (
            self.config.protected_tables | self.config.forbidden_tables | self.config.forbidden_schemas
        )
        if shadowed:
            return _reject(
                f"CTE name shadows protected RBAC table(s): {', '.join(sorted(shadowed))}.",
                real_tables,
                ctes,
            )

        # Check forbidden schemas & tables
        for tbl in real_tables:
            base_name = tbl.split(".")[-1]
            schema_name = tbl.split(".")[0] if "." in tbl else ""
            if schema_name in self.config.forbidden_schemas or base_name in self.config.forbidden_schemas:
                return _reject(f"Access to system schema/table '{tbl}' is forbidden.", real_tables, ctes)
            if tbl in self.config.forbidden_tables or base_name in self.config.forbidden_tables:
                return _reject(f"Access to forbidden table '{tbl}' is denied.", real_tables, ctes)

        # Strict allowlist enforcement
        if self.config.allowed_tables:
            unauthorized = [t for t in sorted(real_tables) if t not in self.config.allowed_tables]
            if unauthorized:
                return _reject(
                    f"Table(s) not in allowlist: {', '.join(unauthorized)}.",
                    real_tables,
                    ctes,
                )

        try:
            sanitized = self._apply_outer_limit(tokens, clean_sql)
        except SQLGuardError as exc:
            return _reject(str(exc), real_tables, ctes)

        return SQLValidationResult(
            is_safe=True,
            sanitized_sql=sanitized,
            referenced_tables=sorted(real_tables),
            cte_names=sorted(ctes),
            reason=None,
        )
