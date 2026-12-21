"""CLI entrypoint for ``ai-io-guard``."""

from __future__ import annotations

import argparse
import json
import sys

from .files import FileInspector
from .paths import PathGuard, PathGuardError
from .pii import redact_pii
from .regex import is_safe_regex
from .sql import SQLGuard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ai-io-guard",
        description="Deterministic I/O security firewall for AI agents (SQL, files, paths, regex).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sql = sub.add_parser("sql", help="Validate a read-only SQL query")
    p_sql.add_argument("query", help="SQL query string")
    p_sql.add_argument("--allow", nargs="*", default=[], help="Allowed table names")
    p_sql.add_argument("--max-limit", type=int, default=1000)

    p_file = sub.add_parser("file", help="Inspect a file via magic bytes and OOXML/Zip security checks")
    p_file.add_argument("path", help="File path to inspect")

    p_path = sub.add_parser("path", help="Verify a path stays strictly inside an allowed root")
    p_path.add_argument("root", help="Allowed root directory")
    p_path.add_argument("target", help="Untrusted target path")
    p_path.add_argument("--allow-missing", action="store_true")

    p_re = sub.add_parser("regex", help="Check a regex pattern for ReDoS safety")
    p_re.add_argument("pattern", help="Regex pattern string")

    p_pii = sub.add_parser("pii", help="Deterministically redact global + MENA PDPL PII and secrets")
    p_pii.add_argument("text", help="Input text to scan and redact")
    p_pii.add_argument("--mode", choices=["label", "indexed", "mask"], default="label")
    p_pii.add_argument("--include-ipv4", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "sql":
        guard = SQLGuard(allowed_tables=args.allow, max_limit=args.max_limit)
        res = guard.validate(args.query)
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
        return 0 if res.is_safe else 2

    if args.command == "file":
        verdict = FileInspector().inspect_file(args.path)
        print(json.dumps(verdict.to_dict(), ensure_ascii=False, indent=2))
        return 0 if verdict.is_safe else 2

    if args.command == "path":
        pg = PathGuard([args.root])
        try:
            resolved = pg.resolve_contained(args.target, must_exist=not args.allow_missing)
            print(json.dumps({"is_safe": True, "resolved_path": str(resolved)}, ensure_ascii=False, indent=2))
            return 0
        except PathGuardError as exc:
            print(json.dumps({"is_safe": False, "reason": str(exc)}, ensure_ascii=False, indent=2))
            return 2

    if args.command == "regex":
        ok, reason = is_safe_regex(args.pattern)
        print(json.dumps({"is_safe": ok, "reason": reason}, ensure_ascii=False, indent=2))
        return 0 if ok else 2

    if args.command == "pii":
        pii_res = redact_pii(args.text, mode=args.mode, include_ipv4=args.include_ipv4)
        print(json.dumps(pii_res.to_dict(), ensure_ascii=False, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
