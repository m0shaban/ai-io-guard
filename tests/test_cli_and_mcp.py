"""Tests for ai-io-guard CLI and JSON-RPC 2.0 MCP stdio server."""

from __future__ import annotations

import io
import json
from pathlib import Path

from ai_io_guard.cli import main
from ai_io_guard.mcp_server import handle_jsonrpc_message, serve_stdio


def test_cli_sql_and_regex() -> None:
    assert main(["sql", "SELECT id FROM orders", "--allow", "orders"]) == 0
    assert main(["sql", "DROP TABLE orders", "--allow", "orders"]) == 2
    assert main(["regex", r"\b\d{4}\b"]) == 0
    assert main(["regex", r"(a+)+$"]) == 2
    assert main(["pii", "Email test@example.com and EG 29805150101234"]) == 0


def test_mcp_server_roundtrip(tmp_path: Path) -> None:
    sample = tmp_path / "doc.pdf"
    sample.write_bytes(b"%PDF-1.7\ncontent")

    init = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init is not None and init["result"]["serverInfo"]["name"] == "ai-io-guard"

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "validate_sql_query", "arguments": {"sql": "SELECT id FROM invoices", "allowed_tables": ["invoices"]}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "inspect_file_security", "arguments": {"file_path": str(sample)}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "check_contained_path", "arguments": {"allowed_roots": [str(tmp_path)], "untrusted_path": "../escape.pdf"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "sanitize_null_bytes", "arguments": {"payload": {"v": "hi\x00!"}}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "redact_pii", "arguments": {"text": "Mail sec@example.com ID 29805150101234", "mode": "indexed"}}},
    ]
    stdin = io.StringIO("\ufeff" + "\n".join(json.dumps(r) for r in requests) + "\n")
    stdout = io.StringIO()
    serve_stdio(stdin=stdin, stdout=stdout)

    responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(responses) == 6
    assert len(responses[0]["result"]["tools"]) == 6
    assert json.loads(responses[1]["result"]["content"][0]["text"])["is_safe"] is True
    assert json.loads(responses[2]["result"]["content"][0]["text"])["detected_type"] == "pdf"
    assert json.loads(responses[3]["result"]["content"][0]["text"])["is_safe"] is False
    assert json.loads(responses[4]["result"]["content"][0]["text"])["cleaned"] == {"v": "hi!"}
    pii_payload = json.loads(responses[5]["result"]["content"][0]["text"])
    assert pii_payload["has_pii"] is True
    assert "[EMAIL_1]" in pii_payload["redacted_text"]
    assert "[EGYPT_NATIONAL_ID_1]" in pii_payload["redacted_text"]
