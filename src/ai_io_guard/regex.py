"""ReDoS-hardened regular expression validation and bounded execution."""

from __future__ import annotations

import re

# Rejects classic catastrophic backtracking constructs like (a+)+, (\w*)*, (a|aa)+, (.*x){2,}
_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d*,)")
_OVERLAPPING_ALT_QUANT_RE = re.compile(r"\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d*,)")


class SafeRegexError(ValueError):
    """Raised when a regex pattern fails ReDoS safety checks."""


def is_safe_regex(pattern: str, *, max_pattern_len: int = 256) -> tuple[bool, str | None]:
    """Check whether ``pattern`` is bounded, syntactically valid, and free of obvious ReDoS shapes."""
    if not pattern:
        return False, "Empty regex pattern."
    if len(pattern) > max_pattern_len:
        return False, f"Pattern exceeds max length ({max_pattern_len} chars)."
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return False, "Nested quantifier detected (catastrophic backtracking / ReDoS risk)."
    if _OVERLAPPING_ALT_QUANT_RE.search(pattern):
        return False, "Quantified alternation group detected (ReDoS risk)."
    try:
        re.compile(pattern)
    except re.error as exc:
        return False, f"Invalid regex syntax: {exc}"
    return True, None


def safe_search(
    pattern: str,
    text: str,
    *,
    flags: int = re.IGNORECASE,
    max_pattern_len: int = 256,
    max_text_len: int = 8192,
    raise_on_unsafe: bool = False,
) -> re.Match[str] | None:
    """Execute a ReDoS-hardened ``re.search`` over bounded input text."""
    ok, reason = is_safe_regex(pattern, max_pattern_len=max_pattern_len)
    if not ok:
        if raise_on_unsafe:
            raise SafeRegexError(reason or "Unsafe regex pattern.")
        return None
    if not text:
        return None
    return re.search(pattern, text[:max_text_len], flags=flags)


def safe_findall(
    pattern: str,
    text: str,
    *,
    flags: int = re.IGNORECASE,
    max_pattern_len: int = 256,
    max_text_len: int = 8192,
    max_matches: int = 500,
    raise_on_unsafe: bool = False,
) -> list[str]:
    """Execute a ReDoS-hardened ``re.findall`` returning bounded string matches."""
    ok, reason = is_safe_regex(pattern, max_pattern_len=max_pattern_len)
    if not ok:
        if raise_on_unsafe:
            raise SafeRegexError(reason or "Unsafe regex pattern.")
        return []
    if not text:
        return []
    results: list[str] = []
    for match in re.finditer(pattern, text[:max_text_len], flags=flags):
        results.append(match.group(0))
        if len(results) >= max_matches:
            break
    return results
