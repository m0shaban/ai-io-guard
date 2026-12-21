"""Zero-dependency Model Context Protocol (MCP) stdio server for ai-io-guard.

Exposes deterministic AI I/O security guards (SQL validation, Magic-Byte/OOXML/Zip-Bomb
file inspection, symlink-safe path containment, ReDoS-safe regex matching, and NUL-byte
sanitization) over JSON-RPC 2.0 stdio.
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .files import FileInspector, FileInspectorConfig
from .paths import PathGuard, PathGuardError, sanitize_null_bytes
from .pii import RedactionMode, redact_pii
from .regex import is_safe_regex, safe_findall
from .sql import SQLGuard

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "validate_sql_query",
        "description": (
            "Validate an LLM-generated SQL query for read-only safety, table allowlists, "
            "RBAC anti-shadowing, system schema blocks, and LIMIT enforcement."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string"},
                "allowed_tables": {"type": "array", "items": {"type": "string"}, "default": []},
                "protected_tables": {"type": "array", "items": {"type": "string"}, "default": []},
                "max_limit": {"type": "integer", "default": 1000},
                "allow_union": {"type": "boolean", "default": False},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "inspect_file_security",
        "description": (
            "Inspect a file on disk using binary magic headers, OOXML VBA macro detection, "
            "Zip-Slip traversal detection, and Zip-Bomb ratio checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "allow_macros": {"type": "boolean", "default": False},
                "allow_generic_zip": {"type": "boolean", "default": False},
            },
            "required": ["file_path"],
        },
    },
    {
        "name": "check_contained_path",
        "description": (
            "Verify that an untrusted path resolves strictly inside allowed root directories "
            "after symlink resolution, or sanitize an untrusted filename."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "allowed_roots": {"type": "array", "items": {"type": "string"}},
                "untrusted_path": {"type": "string"},
                "must_exist": {"type": "boolean", "default": False},
                "allowed_extensions": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["allowed_roots", "untrusted_path"],
        },
    },
    {
        "name": "safe_regex_search",
        "description": "Validate a regex pattern against ReDoS backtracking and find bounded matches.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "text": {"type": "string"},
                "max_matches": {"type": "integer", "default": 50},
            },
            "required": ["pattern", "text"],
        },
    },
    {
        "name": "sanitize_null_bytes",
        "description": "Strip raw NUL (\\x00) and escaped \\u0000 bytes from text or JSON before DB writes.",
        "inputSchema": {
            "type": "object",
            "properties": {"payload": {}},
            "required": ["payload"],
        },
    },
    {
        "name": "redact_pii",
        "description": (
            "Deterministically redact secrets, API keys, Luhn-valid credit cards, ISO 13616 IBANs, "
            "US SSNs, emails, phones, and MENA PDPL national IDs (Egypt, Saudi, UAE) offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "mode": {"type": "string", "enum": ["label", "indexed", "mask"], "default": "label"},
                "include_ipv4": {"type": "boolean", "default": False},
            },
            "required": ["text"],
        },
    },
]


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "validate_sql_query":
        guard = SQLGuard(
            allowed_tables=arguments.get("allowed_tables") or [],
            protected_tables=arguments.get("protected_tables") or [],
            max_limit=int(arguments.get("max_limit", 1000)),
            allow_union=bool(arguments.get("allow_union", False)),
        )
        return guard.validate(str(arguments["sql"])).to_dict()

    if name == "inspect_file_security":
        cfg = FileInspectorConfig(
            allow_macros=bool(arguments.get("allow_macros", False)),
            allow_generic_zip=bool(arguments.get("allow_generic_zip", False)),
        )
        return FileInspector(cfg).inspect_file(str(arguments["file_path"])).to_dict()

    if name == "check_contained_path":
        pg = PathGuard(
            arguments["allowed_roots"],
            allowed_extensions=arguments.get("allowed_extensions"),
        )
        try:
            resolved = pg.resolve_contained(
                str(arguments["untrusted_path"]),
                must_exist=bool(arguments.get("must_exist", False)),
            )
            return {"is_safe": True, "resolved_path": str(resolved)}
        except PathGuardError as exc:
            return {"is_safe": False, "reason": str(exc)}

    if name == "safe_regex_search":
        pattern = str(arguments["pattern"])
        text = str(arguments["text"])
        ok, reason = is_safe_regex(pattern)
        if not ok:
            return {"is_safe": False, "reason": reason, "matches": []}
        matches = safe_findall(pattern, text, max_matches=int(arguments.get("max_matches", 50)))
        return {"is_safe": True, "reason": None, "matches": matches}

    if name == "sanitize_null_bytes":
        return {"cleaned": sanitize_null_bytes(arguments["payload"])}

    if name == "redact_pii":
        raw_mode = str(arguments.get("mode", "label"))
        mode: RedactionMode = (
            raw_mode if raw_mode in ("label", "indexed", "mask") else "label"  # type: ignore[assignment]
        )
        return redact_pii(
            str(arguments["text"]),
            mode=mode,
            include_ipv4=bool(arguments.get("include_ipv4", False)),
        ).to_dict()

    raise ValueError(f"Unknown tool: {name!r}")


def handle_jsonrpc_message(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    msg_id = message.get("id")
    params = message.get("params") or {}

    if msg_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ai-io-guard", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        try:
            payload = _call_tool(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method!r}"},
    }


def serve_stdio(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
    for raw_line in stdin:
        line = raw_line.lstrip("\ufeff").strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            stdout.flush()
            continue
        if not isinstance(request, dict):
            continue
        response = handle_jsonrpc_message(request)
        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            stdout.flush()


def main() -> None:
    serve_stdio()


if __name__ == "__main__":
    main()
