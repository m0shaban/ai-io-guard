"""Tests for deterministic global + MENA PDPL PII and secret redaction."""

from __future__ import annotations

import pytest

from ai_io_guard.pii import PIIConfig, PIIRedactor, redact_pii


def _make_luhn(prefix: str) -> str:
    """Compute a valid Luhn check digit for synthetic test fixtures."""
    total = 0
    parity = (len(prefix) + 1) % 2
    for idx, ch in enumerate(prefix):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    check = (10 - (total % 10)) % 10
    return prefix + str(check)


def _make_saudi_id(prefix9: str) -> str:
    """Compute valid 10th digit for Saudi ID/Iqama test fixture."""
    for cand in range(10):
        candidate = prefix9 + str(cand)
        total = 0
        for idx, ch in enumerate(candidate):
            d = int(ch)
            if idx % 2 == 0:
                doubled = d * 2
                total += doubled // 10 + doubled % 10
            else:
                total += d
        if total % 10 == 0:
            return candidate
    raise AssertionError("No valid check digit")


def test_global_secrets_email_iban_card_and_ssn() -> None:
    card = _make_luhn("411111111111111")
    text = (
        "Contact eng@example.com, token sk-proj-1234567890abcdefghijklmnop, "
        f"card {card[:4]}-{card[4:8]}-{card[8:12]}-{card[12:]}, "
        "IBAN SA0380000000608010167519, SSN 123-45-6789."
    )
    res = redact_pii(text)
    assert res.has_pii is True
    assert res.entity_counts["EMAIL"] == 1
    assert res.entity_counts["API_KEY"] == 1
    assert res.entity_counts["CREDIT_CARD"] == 1
    assert res.entity_counts["IBAN"] == 1
    assert res.entity_counts["US_SSN"] == 1
    assert "eng@example.com" not in res.redacted_text
    assert "sk-proj-" not in res.redacted_text
    assert card[:4] not in res.redacted_text
    assert "SA0380000000608010167519" not in res.redacted_text
    assert "123-45-6789" not in res.redacted_text


def test_mena_pdpl_national_ids_and_phones_including_arabic_digits() -> None:
    saudi_id = _make_saudi_id("104567891")
    uae_id = _make_luhn("78419901234567")
    egypt_id = "29805150101234"  # 1998-05-15 Cairo (01)
    egypt_id_ar = "٢٩٨٠٥١٥٠١٠١٢٣٤"

    text = (
        f"EG: {egypt_id} / {egypt_id_ar} | KSA: {saudi_id} | "
        f"UAE: {uae_id[:3]}-{uae_id[3:7]}-{uae_id[7:14]}-{uae_id[14]} | "
        "Phones: 01012345678 and +966 55 123 4567"
    )
    res = redact_pii(text)
    assert res.entity_counts["EGYPT_NATIONAL_ID"] == 2
    assert res.entity_counts["SAUDI_ID"] == 1
    assert res.entity_counts["UAE_EMIRATES_ID"] == 1
    assert res.entity_counts["PHONE"] == 2
    assert egypt_id not in res.redacted_text
    assert egypt_id_ar not in res.redacted_text
    assert saudi_id not in res.redacted_text
    assert uae_id[7:14] not in res.redacted_text


def test_zero_false_positives_on_non_pii_business_numbers() -> None:
    # Invalid checksums / invalid governorate / invalid SSN area code must NOT be redacted.
    text = (
        "Invoice #99887766554433, invalid EG ID 29913359901234, "
        "invalid IBAN SA0080000000608010167519, invalid card 4111-1111-1111-1112, "
        "invalid SSN 000-45-6789, Order ref 3055512345."
    )
    res = redact_pii(text)
    assert res.has_pii is False
    assert res.redaction_count == 0
    assert res.redacted_text == text


def test_modes_indexed_and_mask_and_ipv4() -> None:
    text = "Emails: a@example.com and b@example.com from 10.0.1.25"
    idx_res = redact_pii(text, mode="indexed", include_ipv4=True)
    assert "[EMAIL_1]" in idx_res.redacted_text
    assert "[EMAIL_2]" in idx_res.redacted_text
    assert "[IPV4_1]" in idx_res.redacted_text

    mask_res = PIIRedactor(PIIConfig(mode="mask")).redact("Mail a@example.com")
    assert "a@example.com" not in mask_res.redacted_text
    assert "*" in mask_res.redacted_text


def test_input_length_guard() -> None:
    redactor = PIIRedactor(PIIConfig(max_input_length=10))
    with pytest.raises(ValueError):
        redactor.redact("a" * 11)
