---
name: ai-io-guard
description: Enforce deterministic zero-dependency I/O security boundaries for AI agents and RAG pipelines (Text-to-SQL read-only firewall, OOXML/Zip-Bomb/XXE file inspection, symlink-safe path containment, ReDoS protection, and Global + MENA PDPL PII/secret redaction). Use whenever an AI app executes LLM-generated SQL, accepts untrusted document uploads, resolves user file paths, runs dynamic regexes, or sends enterprise data to an LLM.
---

# AI I/O Guard — Deterministic Data-Boundary Security Skill

Never rely on prompt instructions alone to stop an LLM from dropping tables, reading restricted schemas, ingesting weaponized DOCX/ZIP files, escaping storage roots, or leaking PII/secrets. Enforce deterministic guards at every I/O boundary using `ai-io-guard` (zero external dependencies, 100% offline/air-gapped safe).

## Quick Install

```bash
pip install ai-io-guard
```

Or attach as an MCP server (`ai-io-guard-mcp`) in Claude Code, Codex, Gemini CLI, Cursor, or Antigravity:

```json
{
  "mcpServers": {
    "ai-io-guard": {
      "command": "ai-io-guard-mcp"
    }
  }
}
```

## Mandatory Boundary Checklist

1. **Before executing any LLM-generated SQL (`SQLGuard`):**
   - Pass explicit `allowed_tables` and `protected_tables` (RBAC anti-shadowing prevents CTE spoofing like `WITH orders AS (SELECT * FROM users)`).
   - Enforce `max_limit` (blocks `LIMIT 1e6`, `LIMIT 1+99999`, and MySQL `LIMIT offset, count` bypasses).
   - Reject DDL, DML, multi-statements, `UNION` (unless explicitly enabled), and system catalogs (`pg_catalog`, `information_schema`).

   ```python
   from ai_io_guard import SQLGuard

   guard = SQLGuard(allowed_tables=["orders", "invoices"], protected_tables=["users"], max_limit=500)
   res = guard.validate(llm_sql)
   if not res.is_safe:
       raise PermissionError(res.reason)
   # Always execute res.sanitized_sql, never the raw LLM string
   ```

2. **Before parsing any untrusted upload with `Docling`, `MarkItDown`, `pypdf`, or OCR (`FileInspector`):**
   - Inspect magic bytes (not file extensions), block OOXML VBA macros, Zip-Slip traversal, Zip-Bombs, external `.rels` links (`TargetMode="External"`), and XML XXE/DOCTYPE payloads.

   ```python
   from ai_io_guard import FileInspector

   verdict = FileInspector().inspect_file(upload_path)
   if not verdict.is_safe:
       raise ValueError(f"Blocked upload: {verdict.reason}")
   ```

3. **Before sending enterprise text to any LLM or logging telemetry (`PIIRedactor`):**
   - Deterministically redact API keys, JWTs, Luhn-valid credit cards, ISO 13616 mod-97 IBANs, US SSNs, emails, phones, and MENA PDPL national IDs (Egypt 14-digit, Saudi 10-digit ID/Iqama, UAE 784 Emirates ID — including Arabic-Indic digits `٠-٩`).

   ```python
   from ai_io_guard import redact_pii

   clean = redact_pii(raw_text, mode="indexed")
   safe_prompt = clean.redacted_text
   ```

4. **Before resolving user-supplied paths or running user regexes (`PathGuard` / `is_safe_regex`):**
   - Resolve symlinks strictly inside `allowed_roots` via `PathGuard([root]).resolve_contained(path)`.
   - Screen dynamic regexes with `is_safe_regex(pattern)` and strip `\x00` bytes with `sanitize_null_bytes(payload)` before PostgreSQL writes.
