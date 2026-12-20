"""Tests for deterministic Read-Only SQLGuard."""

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


def test_blocks_mutations_stacked_queries_and_side_channels() -> None:
    guard = SQLGuard(allowed_tables={"orders"})

    attacks = [
        "DELETE FROM orders WHERE id = 1",
        "SELECT * FROM orders; DROP TABLE orders;",
        "SELECT * FROM orders WHERE pg_sleep(10) IS NULL",
        "SELECT * FROM pg_catalog.pg_tables",
        "SELECT * FROM orders UNION SELECT * FROM users",
        "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t) SELECT * FROM t",
        "SELECT * FROM orders /* comment */ ; INSERT INTO orders VALUES (1)",
        "SELECT * FROM secret_table",
    ]
    for query in attacks:
        verdict = guard.validate(query)
        assert not verdict.is_safe, f"Expected block for: {query}"


def test_blocks_cte_shadowing_protected_table_and_raises_option() -> None:
    guard = SQLGuard(allowed_tables={"orders"}, protected_tables={"orders"})
    verdict = guard.validate("WITH orders AS (SELECT 1 AS id) SELECT * FROM orders")
    assert not verdict.is_safe
    assert verdict.reason is not None and "shadows" in verdict.reason.lower()

    with pytest.raises(SQLGuardError):
        guard.validate("DROP TABLE orders", raise_on_error=True)
