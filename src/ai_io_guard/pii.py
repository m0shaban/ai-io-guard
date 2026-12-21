"""Deterministic, zero-dependency PII, secret, and MENA PDPL redactor.

Validates structured identifiers mathematically (Luhn, ISO 13616 IBAN mod-97,
Egyptian National ID century/date/governorate rules, Saudi ID/Iqama Luhn,
UAE Emirates ID Luhn) so business numbers like order IDs or timestamps do not
trigger false positives. Also normalizes Arabic-Indic digits (٠-٩) when matching.
"""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass, field
from typing import Any, Literal

RedactionMode = Literal["label", "indexed", "mask"]

_ARABIC_INDIC_TO_ASCII = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")

# Valid Egyptian governorate codes per Civil Status Organization (CAPMAS)
_EGYPT_GOV_CODES = frozenset(
    {
        "01", "02", "03", "04",
        "11", "12", "13", "14", "15", "16", "17", "18", "19",
        "21", "22", "23", "24", "25", "26", "27", "28", "29",
        "31", "32", "33", "34", "35", "88",
    }
)

# Priority determines winner when two patterns overlap on the same character span.
_ENTITY_PRIORITY: dict[str, int] = {
    "API_KEY": 100,
    "JWT": 95,
    "IBAN": 90,
    "UAE_EMIRATES_ID": 88,
    "CREDIT_CARD": 85,
    "EGYPT_NATIONAL_ID": 78,
    "SAUDI_ID": 76,
    "US_SSN": 74,
    "EMAIL": 70,
    "PHONE": 60,
    "IPV4": 50,
}

ALL_ENTITIES: frozenset[str] = frozenset(_ENTITY_PRIORITY.keys())


def _normalize_digits(text: str) -> str:
    return text.translate(_ARABIC_INDIC_TO_ASCII)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 2:
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _saudi_id_valid(digits: str) -> bool:
    """Validate 10-digit Saudi National ID (starts with 1) or Iqama (starts with 2)."""
    if len(digits) != 10 or not digits.isdigit() or digits[0] not in ("1", "2"):
        return False
    total = 0
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == 0:
            doubled = d * 2
            total += doubled // 10 + doubled % 10
        else:
            total += d
    return total % 10 == 0


def _egypt_national_id_valid(digits: str) -> bool:
    """Validate 14-digit Egyptian National ID (C YY MM DD GG SSS G Ck)."""
    if len(digits) != 14 or not digits.isdigit():
        return False
    century = digits[0]
    if century not in ("2", "3"):
        return False
    year = (1900 if century == "2" else 2000) + int(digits[1:3])
    month = int(digits[3:5])
    day = int(digits[5:7])
    gov = digits[7:9]
    if gov not in _EGYPT_GOV_CODES:
        return False
    try:
        datetime.date(year, month, day)
    except ValueError:
        return False
    return True


def _uae_emirates_id_valid(digits: str) -> bool:
    """Validate 15-digit UAE Emirates ID: 784 + birth year (1900-2099) + 7 digits + Luhn check."""
    if len(digits) != 15 or not digits.isdigit() or not digits.startswith("784"):
        return False
    year = int(digits[3:7])
    if not (1900 <= year <= 2099):
        return False
    return _luhn_valid(digits)


def _iban_valid(raw: str) -> bool:
    """Validate IBAN using ISO 13616 mod-97 checksum."""
    cleaned = re.sub(r"[\s-]+", "", raw).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not (cleaned[:2].isalpha() and cleaned[2:4].isdigit() and cleaned[4:].isalnum()):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        else:
            numeric_parts.append(str(ord(ch) - 55))
    numeric_str = "".join(numeric_parts)
    # Streaming mod 97 avoids huge integer conversions on malformed strings.
    rem = 0
    for ch in numeric_str:
        rem = (rem * 10 + int(ch)) % 97
    return rem == 1


def _credit_card_valid(digits: str) -> bool:
    """Validate payment card IIN prefix (ISO/IEC 7812 major issuers) + Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    # Major payment networks: 3 (Amex/Diners/JCB), 4 (Visa), 5 (Mastercard/Maestro), 6 (Discover/UnionPay), 2221-2720 (Mastercard 2-series)
    if digits[0] in ("3", "4", "5", "6"):
        return _luhn_valid(digits)
    if digits.startswith("2") and 2221 <= int(digits[:4]) <= 2720:
        return _luhn_valid(digits)
    return False


def _us_ssn_valid(digits: str) -> bool:
    if len(digits) != 9 or not digits.isdigit():
        return False
    area = int(digits[:3])
    group = int(digits[3:5])
    serial = int(digits[5:])
    return not (area in (0, 666) or area >= 900 or group == 0 or serial == 0)


def _ipv4_valid(text: str) -> bool:
    parts = text.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or (len(p) > 1 and p.startswith("0")):
            return False
        if not (0 <= int(p) <= 255):
            return False
    return True


# Linear-time, ReDoS-safe compiled patterns (no nested ambiguous quantifiers).
_RE_API_KEY = re.compile(
    r"(?<![A-Za-z0-9_])("
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|pypi-[A-Za-z0-9_-]{30,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r")(?![A-Za-z0-9_])"
)
_RE_BEARER = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{20,})\b")
_RE_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")
_RE_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?(?![A-Za-z0-9])")
_RE_CREDIT_CARD = re.compile(r"(?<!\d)(?:\d[\s-]?){13,19}(?!\d)")
_RE_UAE_ID = re.compile(r"(?<!\d)784[\s-]?\d{4}[\s-]?\d{7}[\s-]?\d(?!\d)")
_RE_EGYPT_ID = re.compile(r"(?<!\d)[23]\d{13}(?!\d)")
_RE_SAUDI_ID = re.compile(r"(?<!\d)[12]\d{9}(?!\d)")
_RE_US_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_RE_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,15}(?![A-Za-z0-9._%+-])")
_RE_PHONE = re.compile(
    r"(?<!\d)("
    r"\+(?:20|966|971|974|965|973|968|962|1|44)[\s-]?\d{1,3}(?:[\s-]?\d{2,4}){2,3}"
    r"|00(?:20|966|971)[\s-]?\d{8,10}"
    r"|01[0125]\d{8}"
    r"|05[0-9]\d{7}"
    r")(?!\d)"
)
_RE_IPV4 = re.compile(r"(?<!\d)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?!\d)")


@dataclass(frozen=True)
class PIIConfig:
    """Configuration for deterministic PII & secret redaction."""

    enabled_entities: frozenset[str] = ALL_ENTITIES
    mode: RedactionMode = "label"
    include_ipv4: bool = False
    normalize_arabic_digits: bool = True
    max_input_length: int = 500_000


@dataclass(frozen=True)
class PIIMatch:
    """A single verified PII or secret finding (never echoes raw secret by default in summaries)."""

    entity_type: str
    start: int
    end: int
    replacement: str
    masked_preview: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "start": self.start,
            "end": self.end,
            "replacement": self.replacement,
            "masked_preview": self.masked_preview,
        }


@dataclass(frozen=True)
class PIIRedactionResult:
    """Structured result of deterministic PII/PDPL redaction."""

    redacted_text: str
    has_pii: bool
    redaction_count: int
    entity_counts: dict[str, int] = field(default_factory=dict)
    matches: list[PIIMatch] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "redacted_text": self.redacted_text,
            "has_pii": self.has_pii,
            "redaction_count": self.redaction_count,
            "entity_counts": dict(self.entity_counts),
            "matches": [m.to_dict() for m in self.matches],
        }


def _mask_value(raw: str) -> str:
    stripped = raw.strip()
    if len(stripped) <= 4:
        return "*" * len(stripped)
    if len(stripped) <= 8:
        return stripped[:1] + "*" * (len(stripped) - 2) + stripped[-1:]
    return stripped[:2] + "*" * min(8, len(stripped) - 4) + stripped[-2:]


class PIIRedactor:
    """Deterministic global + MENA PDPL PII & secret redactor."""

    def __init__(self, config: PIIConfig | None = None) -> None:
        self.config = config or PIIConfig()

    def _active_entities(self) -> set[str]:
        active = set(self.config.enabled_entities) & set(ALL_ENTITIES)
        if not self.config.include_ipv4:
            active.discard("IPV4")
        return active

    def redact(self, text: str) -> PIIRedactionResult:
        if not isinstance(text, str):
            raise TypeError("Input text must be a string.")
        if len(text) > self.config.max_input_length:
            raise ValueError(
                f"Input length ({len(text)}) exceeds max_input_length ({self.config.max_input_length})."
            )
        if not text:
            return PIIRedactionResult(redacted_text="", has_pii=False, redaction_count=0)

        scan_text = _normalize_digits(text) if self.config.normalize_arabic_digits else text
        active = self._active_entities()
        candidates: list[tuple[int, int, str]] = []

        if "API_KEY" in active:
            for m in _RE_API_KEY.finditer(scan_text):
                candidates.append((m.start(), m.end(), "API_KEY"))
            for m in _RE_BEARER.finditer(scan_text):
                candidates.append((m.start(1), m.end(1), "API_KEY"))

        if "JWT" in active:
            for m in _RE_JWT.finditer(scan_text):
                candidates.append((m.start(), m.end(), "JWT"))

        if "IBAN" in active:
            for m in _RE_IBAN.finditer(scan_text):
                raw = m.group(0).strip()
                if _iban_valid(raw):
                    candidates.append((m.start(), m.start() + len(raw), "IBAN"))

        if "CREDIT_CARD" in active:
            for m in _RE_CREDIT_CARD.finditer(scan_text):
                raw = m.group(0).strip(" -")
                digits = re.sub(r"\D", "", raw)
                if _credit_card_valid(digits):
                    start = m.start() + (len(m.group(0)) - len(m.group(0).lstrip(" -")))
                    candidates.append((start, start + len(raw), "CREDIT_CARD"))

        if "UAE_EMIRATES_ID" in active:
            for m in _RE_UAE_ID.finditer(scan_text):
                digits = re.sub(r"\D", "", m.group(0))
                if _uae_emirates_id_valid(digits):
                    candidates.append((m.start(), m.end(), "UAE_EMIRATES_ID"))

        if "EGYPT_NATIONAL_ID" in active:
            for m in _RE_EGYPT_ID.finditer(scan_text):
                if _egypt_national_id_valid(m.group(0)):
                    candidates.append((m.start(), m.end(), "EGYPT_NATIONAL_ID"))

        if "SAUDI_ID" in active:
            for m in _RE_SAUDI_ID.finditer(scan_text):
                if _saudi_id_valid(m.group(0)):
                    candidates.append((m.start(), m.end(), "SAUDI_ID"))

        if "US_SSN" in active:
            for m in _RE_US_SSN.finditer(scan_text):
                digits = m.group(0).replace("-", "")
                if _us_ssn_valid(digits):
                    candidates.append((m.start(), m.end(), "US_SSN"))

        if "EMAIL" in active:
            for m in _RE_EMAIL.finditer(scan_text):
                candidates.append((m.start(), m.end(), "EMAIL"))

        if "PHONE" in active:
            for m in _RE_PHONE.finditer(scan_text):
                digits = re.sub(r"\D", "", m.group(0))
                if 10 <= len(digits) <= 15:
                    candidates.append((m.start(), m.end(), "PHONE"))

        if "IPV4" in active:
            for m in _RE_IPV4.finditer(scan_text):
                if _ipv4_valid(m.group(0)):
                    candidates.append((m.start(), m.end(), "IPV4"))

        # Resolve overlaps deterministically: higher priority first, then longer span, then earlier start.
        candidates.sort(key=lambda item: (-_ENTITY_PRIORITY[item[2]], -(item[1] - item[0]), item[0]))
        selected: list[tuple[int, int, str]] = []
        for start, end, etype in candidates:
            if any(not (end <= s or start >= e) for s, e, _ in selected):
                continue
            selected.append((start, end, etype))
        selected.sort(key=lambda item: item[0])

        if not selected:
            return PIIRedactionResult(redacted_text=text, has_pii=False, redaction_count=0)

        out_parts: list[str] = []
        matches: list[PIIMatch] = []
        counts: dict[str, int] = {}
        cursor = 0

        for start, end, etype in selected:
            out_parts.append(text[cursor:start])
            raw_slice = text[start:end]
            counts[etype] = counts.get(etype, 0) + 1
            if self.config.mode == "label":
                repl = f"[REDACTED_{etype}]"
            elif self.config.mode == "indexed":
                repl = f"[{etype}_{counts[etype]}]"
            else:
                repl = _mask_value(raw_slice)
            out_parts.append(repl)
            matches.append(
                PIIMatch(
                    entity_type=etype,
                    start=start,
                    end=end,
                    replacement=repl,
                    masked_preview=_mask_value(raw_slice),
                )
            )
            cursor = end

        out_parts.append(text[cursor:])
        return PIIRedactionResult(
            redacted_text="".join(out_parts),
            has_pii=True,
            redaction_count=len(matches),
            entity_counts=counts,
            matches=matches,
        )


def redact_pii(
    text: str,
    *,
    mode: RedactionMode = "label",
    include_ipv4: bool = False,
    enabled_entities: frozenset[str] | None = None,
) -> PIIRedactionResult:
    """Convenience function to redact PII, secrets, and MENA PDPL identifiers."""
    cfg = PIIConfig(
        enabled_entities=enabled_entities if enabled_entities is not None else ALL_ENTITIES,
        mode=mode,
        include_ipv4=include_ipv4,
    )
    return PIIRedactor(cfg).redact(text)
