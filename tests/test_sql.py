"""Tests for deterministic Read-Only SQLGuard including adversarial Goldfish bypass regressions."""

from __future__ import annotations

import pytest

from ai_io_guard.sql import SQLGuard, SQLGuardError


def test_allows_safe_select_and_clamps_or_appends_limit() -> None:
    guard = SQLGuard(allowed_tables={"orders", "customers"}, max_limit=100)

    # Benign keyword inside string literal must not false-positive
    res = guard.validate("SELECT id, note FROM orders WHERE note = 'please delete draft'")
    assert res.is_safe
    assert res.referenced_tables == ["orders"]
    assert res.sanitized_sql.endswith("LIMIT 100")

    res_clamp = guard.validate("SELECT id FROM orders LIMIT 5000")
    assert res_clamp.is_safe
    assert res_clamp.sanitized_sql.endswith("LIMIT 100")

    # String literal 'LIMIT 1' or subquery LIMIT must NOT fool outer LIMIT enforcement
    res_str_lim = guard.validate("SELECT id FROM orders WHERE note = 'LIMIT 1'")
    assert res_str_lim.is_safe
    assert res_str_lim.sanitized_sql.endswith("\nLIMIT 100")

    res_sub_lim = guard.validate("SELECT id FROM orders WHERE customer_id IN (SELECT id FROM customers LIMIT 5)")
    assert res_sub_lim.is_safe
    assert res_sub_lim.sanitized_sql.endswith("\nLIMIT 100")

    # Trailing line comment must be stripped so appended LIMIT is never commented out
    res_comment = guard.validate("SELECT id FROM orders -- trailing note")
    assert res_comment.is_safe
    assert "--" not in res_comment.sanitized_sql
    assert res_comment.sanitized_sql.endswith("\nLIMIT 100")

    # Round-2 Blocker B2: leading comments must NOT corrupt LIMIT slice offsets
    res_lead_line = guard.validate("-- leading note\nSELECT id FROM orders LIMIT 5000")
    assert res_lead_line.is_safe
    assert res_lead_line.sanitized_sql == "SELECT id FROM orders LIMIT 100"

    res_lead_block = guard.validate("/* a */ /* b */ SELECT id FROM orders LIMIT 5000")
    assert res_lead_block.is_safe
    assert res_lead_block.sanitized_sql == "SELECT id FROM orders LIMIT 100"

    # Round-2 Blocker B2: MySQL `LIMIT offset, count` must clamp `count`, not ignore it
    res_mysql_lim = guard.validate("SELECT id FROM orders LIMIT 0, 999999")
    assert res_mysql_lim.is_safe
    assert res_mysql_lim.sanitized_sql == "SELECT id FROM orders LIMIT 0, 100"

    # Standard LIMIT count OFFSET offset remains valid
    res_offset = guard.validate("SELECT id FROM orders LIMIT 250 OFFSET 10")
    assert res_offset.is_safe
    assert res_offset.sanitized_sql == "SELECT id FROM orders LIMIT 100 OFFSET 10"

    # Round-3 Major M1: commas inside ON/USING function calls inside parenthesized joins must NOT false-positive
    res_paren_on = guard.validate(
        "SELECT o.id FROM (orders o JOIN customers c ON coalesce(o.customer_id, 1) = c.id AND o.id IN (1, 2))"
    )
    assert res_paren_on.is_safe
    assert res_paren_on.referenced_tables == ["customers", "orders"]


def test_blocks_adversarial_bypasses_from_goldfish_audit() -> None:
    guard = SQLGuard(allowed_tables={"orders"}, protected_tables={"orders"})

    attacks = [
        # Classic mutations & stacked queries
        "DELETE FROM orders WHERE id = 1",
        "SELECT * FROM orders; DROP TABLE orders;",
        "SELECT * FROM orders WHERE pg_sleep(10) IS NULL",
        "SELECT * FROM pg_catalog.pg_tables",
        "SELECT * FROM orders UNION SELECT * FROM users",
        "SELECT * FROM orders INTERSECT SELECT * FROM orders",
        "SELECT * FROM orders EXCEPT SELECT * FROM orders",
        "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t) SELECT * FROM t",
        # Blocker 1: backslash escape, E'...', MySQL conditional comments, nested /*, dollar quotes, #
        r"SELECT E'a\'' ; DROP TABLE users; -- '",
        r"SELECT 'a\' ; DROP TABLE orders; -- '",
        "SELECT /*!50000 DROP TABLE orders */ * FROM orders",
        "SELECT /* /* nested */ */ * FROM orders",
        "SELECT $tag$hello$tag$ FROM orders",
        "SELECT * FROM orders # comment",
        # Blocker 2: aliased comma-join, FROM ONLY, parenthesized table, self-named CTE, column-list CTE, MATERIALIZED
        "SELECT * FROM orders a, secret_tbl b",
        "SELECT * FROM ONLY secret_tbl",
        "SELECT * FROM (secret_tbl)",
        "WITH secret_tbl AS (SELECT * FROM secret_tbl) SELECT * FROM secret_tbl",
        "WITH orders(id) AS (SELECT 1) SELECT * FROM orders",
        'WITH "orders" AS (SELECT 1) SELECT * FROM orders',
        "WITH orders AS MATERIALIZED (SELECT 1) SELECT * FROM orders",
        # Blocker 3 & Major 4: LIMIT ALL, FETCH FIRST, FOR UPDATE, side-channel functions
        "SELECT * FROM orders LIMIT ALL",
        "SELECT * FROM orders FETCH FIRST 50000 ROWS ONLY",
        "SELECT * FROM orders FOR UPDATE",
        "SELECT pg_terminate_backend(123) FROM orders",
        "SELECT load_extension('evil') FROM orders",
        # Round-2 Blocker B1: subquery-scoped CTE must NEVER leak to outer real table
        "SELECT (WITH secret_users AS (SELECT 1) SELECT * FROM secret_users) AS x, * FROM secret_users",
        "SELECT (WITH sqlite_master AS (SELECT 1) SELECT * FROM sqlite_master), * FROM sqlite_master",
        "SELECT * FROM (WITH secret_users AS (SELECT 1) SELECT * FROM secret_users) sub JOIN secret_users ON 1=1",
        # Round-2 Major M1: parenthesized comma-join / nested parenthesized tables
        "SELECT * FROM (orders, secret_tbl)",
        "SELECT * FROM ((orders o, secret_tbl s))",
        # Round-3 Blockers: LIMIT expression/scientific-notation & subquery-first parenthesized comma-join
        "SELECT id FROM orders LIMIT 1 + 99999",
        "SELECT id FROM orders LIMIT 0, 1 + 99999",
        "SELECT id FROM orders LIMIT 1e6",
        "SELECT * FROM ((SELECT 1) a, secret_tbl)",
        "SELECT * FROM (orders, ((SELECT 1) a, secret_tbl))",
        "WITH a AS (WITH secret_tbl AS (SELECT 1) SELECT * FROM secret_tbl) SELECT * FROM secret_tbl",
    ]
    for query in attacks:
        verdict = guard.validate(query)
        assert not verdict.is_safe, f"Expected block for: {query}"

    # Explicit forbidden_tables CTE anti-shadowing check
    forbid_guard = SQLGuard(allowed_tables={"orders"}, forbidden_tables={"audit_logs"})
    assert not forbid_guard.validate("WITH audit_logs AS (SELECT 1) SELECT * FROM audit_logs").is_safe

    with pytest.raises(SQLGuardError):
        guard.validate("DROP TABLE orders", raise_on_error=True)
