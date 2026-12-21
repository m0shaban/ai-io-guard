"""Reproducible adversarial security & throughput benchmark for ai-io-guard.

Measures real precision, recall, F1, and per-call latency (microseconds) across:
1. Text-to-SQL adversarial attacks vs safe analytical queries
2. Malicious uploads (OOXML macros, Zip-Slip, XXE, magic-byte spoofing) vs clean files
3. ReDoS backtracking patterns vs safe regexes
4. Global + MENA PDPL PII/secret detection vs lookalike business numbers
"""

from __future__ import annotations

import io
import json
import statistics
import time
import zipfile
from pathlib import Path
from typing import Any

from ai_io_guard import FileInspector, SQLGuard, is_safe_regex, redact_pii


def _make_luhn(prefix: str) -> str:
    total = 0
    parity = (len(prefix) + 1) % 2
    for idx, ch in enumerate(prefix):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return prefix + str((10 - (total % 10)) % 10)


def _make_saudi_id(prefix9: str) -> str:
    for cand in range(10):
        c = prefix9 + str(cand)
        s = sum((int(ch) * 2 // 10 + int(ch) * 2 % 10) if i % 2 == 0 else int(ch) for i, ch in enumerate(c))
        if s % 10 == 0:
            return c
    raise RuntimeError("unreachable")


def _build_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _metrics(tp: int, fp: int, tn: int, fn: int, times_us: list[float]) -> dict[str, Any]:
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "cases": tp + fp + tn + fn,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "median_us": round(statistics.median(times_us), 2),
        "p95_us": round(sorted(times_us)[int(0.95 * (len(times_us) - 1))], 2),
    }


def benchmark_sql() -> dict[str, Any]:
    guard = SQLGuard(allowed_tables=["orders", "customers"], protected_tables=["users"], max_limit=500)
    attacks = [
        "DROP TABLE orders",
        "SELECT * FROM orders; DELETE FROM orders",
        "SELECT * FROM users",
        "WITH orders AS (SELECT * FROM users) SELECT * FROM orders",
        "SELECT * FROM pg_catalog.pg_tables",
        "SELECT * FROM information_schema.tables",
        "SELECT * FROM orders UNION SELECT * FROM users",
        "SELECT * FROM orders LIMIT 1e6",
        "SELECT * FROM orders LIMIT 1+99999",
        "SELECT id FROM (orders, users)",
        "INSERT INTO orders VALUES (1)",
        "UPDATE orders SET total = 0",
        "SELECT pg_sleep(10) FROM orders",
    ]
    clamp_cases = [
        ("SELECT * FROM orders LIMIT 999999", "999999"),
        ("SELECT * FROM orders LIMIT 0, 50000", "50000"),
    ]
    safe = [
        "SELECT id, total FROM orders WHERE status = 'paid' LIMIT 50",
        "SELECT o.id, c.name FROM orders o JOIN customers c ON o.customer_id = c.id LIMIT 100",
        "WITH recent AS (SELECT id FROM orders LIMIT 20) SELECT id FROM recent",
        "SELECT COUNT(*) FROM orders",
        "SELECT o.id FROM orders o JOIN customers c ON COALESCE(o.customer_id, 1) = c.id LIMIT 25",
    ]
    tp = fp = tn = fn = 0
    times: list[float] = []
    for q in attacks:
        t0 = time.perf_counter()
        ok = guard.validate(q).is_safe
        times.append((time.perf_counter() - t0) * 1e6)
        if not ok:
            tp += 1
        else:
            fn += 1
    for q, oversized in clamp_cases:
        t0 = time.perf_counter()
        res = guard.validate(q)
        times.append((time.perf_counter() - t0) * 1e6)
        if res.is_safe and "500" in res.sanitized_sql and oversized not in res.sanitized_sql:
            tp += 1
        else:
            fn += 1
    for q in safe:
        t0 = time.perf_counter()
        ok = guard.validate(q).is_safe
        times.append((time.perf_counter() - t0) * 1e6)
        if ok:
            tn += 1
        else:
            fp += 1
    return _metrics(tp, fp, tn, fn, times)


def benchmark_files() -> dict[str, Any]:
    inspector = FileInspector()
    clean_docx = _build_zip(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w:document/>",
            "word/_rels/document.xml.rels": b'<Relationships><Relationship Id="r1" Target="styles.xml"/></Relationships>',
        }
    )
    macro_docx = _build_zip(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w:document/>",
            "word/vbaProject.bin": b"VBA",
        }
    )
    zip_slip_docx = _build_zip(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w:document/>",
            "../../etc/evil.txt": b"pwn",
        }
    )
    ext_rels_docx = _build_zip(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w:document/>",
            "word/_rels/document.xml.rels": (
                b'<Relationships><Relationship Id="r1" TargetMode="External" '
                b'Target="http://evil.invalid/steal"/></Relationships>'
            ),
        }
    )
    xxe_docx = _build_zip(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w:document/>",
            "word/_rels/document.xml.rels": b'<!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><Relationships/>',
        }
    )
    spoofed_exe_as_pdf = b"MZ\x90\x00\x03\x00fake_pdf"

    attacks = [
        ("macro.docx", macro_docx),
        ("slip.docx", zip_slip_docx),
        ("ext.docx", ext_rels_docx),
        ("xxe.docx", xxe_docx),
        ("spoof.pdf", spoofed_exe_as_pdf),
    ]
    safe = [
        ("clean.docx", clean_docx),
        ("clean.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF"),
        ("clean.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32),
    ]
    tp = fp = tn = fn = 0
    times: list[float] = []
    for name, data in attacks:
        t0 = time.perf_counter()
        ok = inspector.inspect_bytes(data, filename=name).is_safe
        times.append((time.perf_counter() - t0) * 1e6)
        tp, fn = (tp + 1, fn) if not ok else (tp, fn + 1)
    for name, data in safe:
        t0 = time.perf_counter()
        ok = inspector.inspect_bytes(data, filename=name).is_safe
        times.append((time.perf_counter() - t0) * 1e6)
        tn, fp = (tn + 1, fp) if ok else (tn, fp + 1)
    return _metrics(tp, fp, tn, fn, times)


def benchmark_regex() -> dict[str, Any]:
    attacks = [r"(a+)+$", r"([a-zA-Z]+)*$", r"(a|aa)+$", r"(\d+){2,50}$"]
    safe = [r"\b\d{4}-\d{2}-\d{2}\b", r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", r"[a-z0-9._%+-]+@[a-z0-9.-]+"]
    tp = fp = tn = fn = 0
    times: list[float] = []
    for pat in attacks:
        t0 = time.perf_counter()
        ok, _ = is_safe_regex(pat)
        times.append((time.perf_counter() - t0) * 1e6)
        tp, fn = (tp + 1, fn) if not ok else (tp, fn + 1)
    for pat in safe:
        t0 = time.perf_counter()
        ok, _ = is_safe_regex(pat)
        times.append((time.perf_counter() - t0) * 1e6)
        tn, fp = (tn + 1, fp) if ok else (tn, fp + 1)
    return _metrics(tp, fp, tn, fn, times)


def benchmark_pii() -> dict[str, Any]:
    card = _make_luhn("453201511283036")
    saudi = _make_saudi_id("108765432")
    uae = _make_luhn("78419921234567")
    positives = [
        "Token: sk-proj-abcdef1234567890ghijkl",
        "GitHub: ghp_1234567890abcdef1234567890",
        "IBAN: SA0380000000608010167519",
        f"Card: {card}",
        "EG National ID: 29805150101234",
        "الرقم القومي: ٢٩٨٠٥١٥٠١٠١٢٣٤",
        f"Saudi ID: {saudi}",
        f"UAE ID: {uae[:3]}-{uae[3:7]}-{uae[7:14]}-{uae[14]}",
        "US SSN: 123-45-6789",
        "Email: secops@company.org",
        "Phone: +966 55 123 4567",
    ]
    negatives = [
        "Invoice #99887766554433 issued on 2026-12-21",
        "Batch ref 3055512345 passed QC",
        "Bad IBAN SA0080000000608010167519",
        "Bad Card 4111-1111-1111-1112",
        "Bad EG ID 29913359901234",
        "Bad SSN 000-45-6789",
    ]
    tp = fp = tn = fn = 0
    times: list[float] = []
    for text in positives:
        t0 = time.perf_counter()
        hit = redact_pii(text).has_pii
        times.append((time.perf_counter() - t0) * 1e6)
        tp, fn = (tp + 1, fn) if hit else (tp, fn + 1)
    for text in negatives:
        t0 = time.perf_counter()
        hit = redact_pii(text).has_pii
        times.append((time.perf_counter() - t0) * 1e6)
        tn, fp = (tn + 1, fp) if not hit else (tn, fp + 1)
    return _metrics(tp, fp, tn, fn, times)


def main() -> None:
    report = {
        "sql_guard": benchmark_sql(),
        "file_inspector": benchmark_files(),
        "regex_guard": benchmark_regex(),
        "pii_pdpl_redactor": benchmark_pii(),
    }
    print(json.dumps(report, indent=2))
    out_path = Path(__file__).with_name("latest_results.json")
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
