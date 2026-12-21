# ai-io-guard

[![CI](https://github.com/m0shaban/ai-io-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/m0shaban/ai-io-guard/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/ai-io-guard.svg)](https://pypi.org/project/ai-io-guard/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![m0shaban/ai-io-guard MCP server](https://glama.ai/mcp/servers/m0shaban/ai-io-guard/badges/score.svg)](https://glama.ai/mcp/servers/m0shaban/ai-io-guard)

Zero-dependency deterministic I/O security firewall for AI agents, Text-to-SQL pipelines, and RAG ingestion. Ships as a Python library, CLI, and MCP stdio server using only Python stdlib.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/io-firewall-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/io-firewall-light.svg">
  <img alt="ai-io-guard deterministic I/O boundary diagram" src="./assets/io-firewall-light.svg" width="100%">
</picture>

## Five defenses at the I/O boundary

System prompts do not enforce access control. `ai-io-guard` checks untrusted inputs deterministically before they reach your database, document store, filesystem, regex engine, or LLM prompt.

1. **`SQLGuard` (Read-Only Text-to-SQL)**
   - Runs a stateful SQL tokenizer covering single/double quotes, backslash escapes, `E'...'`, PostgreSQL `$tag$` dollar quotes, `#`, `--`, nested `/* ... */`, and MySQL `/*!*/` conditional comments.
   - Blocks stacked queries, DDL/DML (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `COPY`, `EXEC`), side-channel/DoS calls (`PG_SLEEP`, `PG_READ_FILE`, `GENERATE_SERIES`), row-locking (`FOR UPDATE`/`FOR SHARE`), system schemas, `UNION`/`INTERSECT`/`EXCEPT`, and `RECURSIVE` CTEs.
   - Tracks CTE scope inside subqueries so an inner CTE cannot mask an outer real table, rejects CTE shadowing of protected/forbidden tables, handles parenthesized comma-joins, and strictly clamps depth-0 `LIMIT`, `LIMIT offset, count`, and `LIMIT count OFFSET offset` while rejecting expression or scientific-notation limits (`1 + 99999`, `1e6`).
2. **`FileInspector` (Magic bytes, OOXML, Zip-Bomb, XXE)**
   - Verifies true binary signatures (`%PDF-`, `PK\x03\x04`, PNG/JPEG/TIFF/GIF/BMP, OLE, JSON/CSV/TXT) and flags extension mismatches.
   - Streams archive decompression to catch spoofed Zip-Bomb headers, rejects `../` Zip-Slip entries, blocks VBA/XLM macros (`vbaProject.bin`, `xl/macrosheets/`), executables (`MZ`, ELF, Mach-O), and full-buffer scripts (`#!`, `<?php`, `<script`, `onerror=`).
   - Parses OOXML `.rels` parts with a streaming stdlib `xml.parsers.expat` parser (handling UTF-8, UTF-16, arbitrary whitespace across chunks, and XML character references) to block `TargetMode="External"` and `DOCTYPE`/`ENTITY` (XXE) declarations.
3. **`PIIRedactor` (Global + MENA PDPL Secrets & PII, Offline)**
   - Redacts API keys (`sk-`, `ghp_`, `AKIA`, `pypi-`, `npm_`), JWTs, Bearer tokens, ISO/IEC 7812 + Luhn payment cards, ISO 13616 mod-97 IBANs, US SSNs, emails, and phones.
   - Validates MENA PDPL national IDs deterministically: Egyptian 14-digit ID (century/date/governorate rules), Saudi 10-digit National ID / Iqama (Luhn), and UAE 15-digit Emirates ID (`784-...` Luhn), including Arabic-Indic digits (`٠-٩`), so business numbers like invoice IDs do not trigger false positives.
   - Supports `label`, `indexed` (for reversible vaulting), and `mask` redaction modes.
4. **`PathGuard` and `sanitize_null_bytes`**
   - Resolves symlinks via `realpath` and enforces containment inside allowed root directories.
   - Sanitizes untrusted Arabic/Unicode filenames and strips `\x00` / `\u0000` NUL bytes that break PostgreSQL inserts from noisy OCR text.
5. **ReDoS-safe regex (`is_safe_regex`, `safe_search`, `safe_findall`)**
   - Rejects nested-quantifier backtracking patterns (`(a+)+`, `(a|aa)+`) and caps pattern and input length.

## Installation

```bash
pip install ai-io-guard
```

From source:

```bash
git clone https://github.com/m0shaban/ai-io-guard.git
cd ai-io-guard
pip install -e ".[dev]"
```

## Quick start

```python
from ai_io_guard import FileInspector, PathGuard, SQLGuard, is_safe_regex, redact_pii, sanitize_null_bytes

# 1. Guard Text-to-SQL queries
sql_guard = SQLGuard(allowed_tables={"orders", "customers"}, protected_tables={"orders"}, max_limit=200)
verdict = sql_guard.validate("SELECT id, total FROM orders WHERE status = 'delete_requested'")
assert verdict.is_safe
print(verdict.sanitized_sql)  # ... LIMIT 200

# 2. Inspect uploaded files by magic bytes + OOXML/Zip-Bomb/XXE rules
file_verdict = FileInspector().inspect_bytes(b"MZ\x90\x00fake", filename="invoice.pdf")
assert not file_verdict.is_safe  # blocked_executable

# 3. Redact secrets and Global + MENA PDPL PII offline
pii_res = redact_pii("Send IBAN SA0380000000608010167519 and EG ID 29805150101234", mode="indexed")
print(pii_res.redacted_text)  # Send IBAN [IBAN_1] and EG ID [EGYPT_NATIONAL_ID_1]

# 4. Contain untrusted paths and strip OCR NUL bytes
pg = PathGuard(["/srv/uploads"], allowed_extensions={".pdf", ".docx"})
safe_name = pg.sanitize_filename("../../تقرير 2026.pdf")
clean_row = sanitize_null_bytes({"text": "OCR\x00output"})

# 5. Block catastrophic ReDoS patterns
ok, reason = is_safe_regex(r"(a+)+$")
assert not ok
```

## Measured benchmark (`benchmarks/run_benchmark.py`)

Reproducible local run on Python 3.14 (52 adversarial + benign cases, zero external dependencies):

| Guard Module | Cases | Precision | Recall | F1 | Median Latency | P95 Latency |
|---|---:|---:|---:|---:|---:|---:|
| `SQLGuard` | 20 | 1.00 | 1.00 | 1.00 | `41.5 µs` | `98.7 µs` |
| `FileInspector` | 8 | 1.00 | 1.00 | 1.00 | `190.9 µs` | `266.3 µs` |
| `PIIRedactor` (Global + MENA PDPL) | 17 | 1.00 | 1.00 | 1.00 | `33.3 µs` | `83.4 µs` |
| `RegexGuard` | 7 | 1.00 | 1.00 | 1.00 | `9.5 µs` | `85.1 µs` |

## Agent Skill & MCP server

- **Agent Skill:** Copy `skills/ai-io-guard/SKILL.md` into your Claude Code, Codex, Gemini CLI, DeepSeek Harness, Cursor, or Antigravity skills folder.
- **MCP Server:** Exposes 6 tools over zero-dependency JSON-RPC 2.0 `stdio`: `validate_sql_query`, `inspect_file_security`, `redact_pii`, `check_contained_path`, `safe_regex_search`, and `sanitize_null_bytes`.

```json
{
  "mcpServers": {
    "ai-io-guard": {
      "command": "uvx",
      "args": ["--from", "ai-io-guard", "ai-io-guard-mcp"]
    }
  }
}
```

## Author and support

Built by **Mohamed Shaban** at [Nisronix](https://nisronix.com). For air-gapped AI governance, RBAC/RLS architecture, or security hardening, reach out at `m.shaban@nisronix.com`.
