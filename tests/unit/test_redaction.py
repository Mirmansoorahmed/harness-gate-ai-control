"""Unit tests for the PII/secret redaction scrubber."""

from __future__ import annotations

from harness_gate.redaction import redact, redact_mapping


def test_redacts_email_and_phone() -> None:
    result = redact("reach alice@example.com or +1 (415) 555-0132 today")
    assert "alice@example.com" not in result.text
    assert "555-0132" not in result.text
    assert "email" in result.categories
    assert "phone" in result.categories


def test_redacts_api_keys_and_tokens() -> None:
    result = redact("OPENAI=sk-abcd1234efgh5678ijkl and gh token ghp_ABCDEFGHIJ0123456789KLMN")
    assert "sk-abcd1234efgh5678ijkl" not in result.text
    assert "ghp_ABCDEFGHIJ0123456789KLMN" not in result.text


def test_redacts_iban() -> None:
    result = redact("transfer to DE89370400440532013000 now")
    assert "DE89370400440532013000" not in result.text
    assert "iban" in result.categories


def test_redacts_private_key_block() -> None:
    pem = "-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBg\n-----END PRIVATE KEY-----"
    result = redact(f"leaked key: {pem}")
    assert "MIIBVAIBADANBg" not in result.text
    assert "private_key" in result.categories


def test_high_entropy_token_is_masked() -> None:
    secret = "Zm9vYmFyMTIzNDU2Nzg5MFFXRVJUWVVJT1A"
    result = redact(f"x-amz-security-token {secret}")
    assert secret not in result.text
    assert "high_entropy" in result.categories


def test_low_entropy_text_is_untouched() -> None:
    text = "the quick brown fox jumps over the lazy dog"
    result = redact(text)
    assert not result.changed
    assert result.text == text


def test_redact_mapping_recurses() -> None:
    data: dict[str, object] = {
        "note": "email me at bob@example.org",
        "nested": {"keys": ["sk-aaaaaaaaaaaaaaaaaaaa"]},
    }
    redacted, categories = redact_mapping(data)
    assert "bob@example.org" not in str(redacted)
    assert "sk-aaaaaaaaaaaaaaaaaaaa" not in str(redacted)
    assert "email" in categories
