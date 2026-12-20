# ai-io-guard

[![CI](https://github.com/m0shaban/ai-io-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/m0shaban/ai-io-guard/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![MCP Ready](https://img.shields.io/badge/MCP-stdio%20JSON--RPC%202.0-purple.svg)](#mcp-server)
[![m0shaban/ai-io-guard MCP server](https://glama.ai/mcp/servers/m0shaban/ai-io-guard/badges/score.svg)](https://glama.ai/mcp/servers/m0shaban/ai-io-guard)

**Zero-dependency deterministic I/O security firewall** for AI agents, Text-to-SQL pipelines, and enterprise RAG ingestion — with built-in CLI and **Model Context Protocol (MCP)** stdio server.

## What It Defends Against

LLM prompts are not security boundaries. `ai-io-guard` enforces four deterministic defenses in pure Python stdlib at the I/O boundary:

1. **Text-to-SQL Read-Only Guard (`SQLGuard`)**
   - Strips `--`, `/* */` comments and `'...'` / `$$...$$` string literals before scanning so injections cannot hide in comments and benign words in strings do not trigger false positives.
   - Blocks stacked queries (`;`), DDL/DML (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `COPY`, `EXEC`), side-channel/DoS calls (`PG_SLEEP`, `PG_READ_FILE`, `GENERATE_SERIES`), system schemas (`pg_catalog`, `information_schema`), `UNION`, and `RECURSIVE` CTEs.
   - Enforces table allowlists, prevents CTE shadowing of RBAC-protected tables, and clamps/appends `LIMIT`.
2. **Magic-Byte & Deep OOXML/Archive File Inspector (`FileInspector`)**
   - Verifies true binary magic headers (`%PDF-`, `PK\x03\x04`, PNG/JPEG/TIFF/GIF/BMP, OLE, JSON/CSV/TXT) and catches spoofed extensions.
   - Blocks executables (`MZ` PE/DLL, ELF, Mach-O), scripts (`#!`, `<?php`, `<script`, `onerror=`), VBA macros (`vbaProject.bin`), Zip-Slip (`../`), and Zip Bombs (decompressed size & compression ratio limits).
3. **Symlink-Safe Path Jail & NUL-Byte Defense (`PathGuard`, `sanitize_null_bytes`)**
   - Resolves symlinks (`realpath`) and guarantees paths stay strictly inside allowed root directories.
   - Sanitizes untrusted Arabic/Unicode filenames and strips `\x00` / `\u0000` NUL bytes that crash PostgreSQL on noisy OCR outputs.
4. **ReDoS-Hardened Regex (`is_safe_regex`, `safe_search`, `safe_findall`)**
   - Rejects catastrophic backtracking patterns (`(a+)+`, `(a|aa)+`) and bounds pattern/input length.

## Installation

```bash
pip install ai-io-guard
```

Or from source:

```bash
git clone https://github.com/m0shaban/ai-io-guard.git
cd ai-io-guard
pip install -e ".[dev]"
```

## Quick Start

```python
from ai_io_guard import FileInspector, PathGuard, SQLGuard, is_safe_regex, sanitize_null_bytes

# 1. Guard Text-to-SQL queries
sql_guard = SQLGuard(allowed_tables={"orders", "customers"}, protected_tables={"orders"}, max_limit=200)
verdict = sql_guard.validate("SELECT id, total FROM orders WHERE status = 'delete_requested'")
assert verdict.is_safe
print(verdict.sanitized_sql)  # ... LIMIT 200

# 2. Inspect uploaded files by magic bytes + OOXML/Zip-Bomb rules
file_verdict = FileInspector().inspect_bytes(b"MZ\x90\x00fake", filename="invoice.pdf")
assert not file_verdict.is_safe  # blocked_executable

# 3. Contain untrusted paths & strip OCR NUL bytes
pg = PathGuard(["/srv/uploads"], allowed_extensions={".pdf", ".docx"})
safe_name = pg.sanitize_filename("../../تقرير 2026.pdf")
clean_row = sanitize_null_bytes({"text": "OCR\x00output"})

# 4. Block catastrophic ReDoS patterns
ok, reason = is_safe_regex(r"(a+)+$")
assert not ok
```

## MCP Server

Exposes 5 tools over zero-dependency JSON-RPC 2.0 `stdio` (`validate_sql_query`, `inspect_file_security`, `check_contained_path`, `safe_regex_search`, `sanitize_null_bytes`):

```json
{
  "mcpServers": {
    "ai-io-guard": {
      "command": "ai-io-guard-mcp"
    }
  }
}
```

## Enterprise & Commercial Support

Built by **Mohamed Shaban** at [Nisronix](https://nisronix.com).  
Need air-gapped AI governance, RBAC/RLS architecture, or enterprise security hardening? Contact `m.shaban@nisronix.com`.
