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


def test_snake_case_key_is_not_high_entropy() -> None:
    # A long lowercase snake_case config key has no mixed character classes and
    # no known secret prefix, so it must not be masked as high_entropy.
    result = redact("retry_backoff_seconds: 2")
    assert result.changed is False
    assert "retry_backoff_seconds" in result.text


def test_hyphenated_word_is_not_high_entropy() -> None:
    result = redact("this change is backwards-compatible with v1")
    assert result.changed is False
    assert "backwards-compatible" in result.text


def test_sk_live_key_still_redacted() -> None:
    # sk-live-... keys carry an internal hyphen; the API-key pattern must still
    # catch them.
    secret = "sk-live-abcd1234efgh5678ijkl"
    result = redact(f"OPENAI={secret}")
    assert secret not in result.text
    assert "api_key" in result.categories


def test_ghp_token_still_redacted() -> None:
    result = redact("token ghp_ABCDEFGHIJ0123456789KLMN here")
    assert "ghp_ABCDEFGHIJ0123456789KLMN" not in result.text
    assert "api_key" in result.categories


def test_german_iban_still_redacted() -> None:
    result = redact("IBAN DE89370400440532013000 please")
    assert "DE89370400440532013000" not in result.text
    assert "iban" in result.categories


def test_email_still_redacted() -> None:
    result = redact("contact dave@example.com for access")
    assert "dave@example.com" not in result.text
    assert "email" in result.categories


def test_pem_private_key_still_redacted() -> None:
    pem = "-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBgQETESTKEY\n-----END PRIVATE KEY-----"
    result = redact(f"leaked: {pem}")
    assert "MIIBVAIBADANBgQETESTKEY" not in result.text
    assert "private_key" in result.categories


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


def test_redact_mapping_scrubs_email_api_key_and_private_key_block() -> None:
    # Mirrors what gets written to lessons.md / the audit log: an email, an API
    # key and a private-key block nested across mapping/list values must all be
    # masked before persistence.
    pem = "-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBgQETESTKEY\n-----END PRIVATE KEY-----"
    data: dict[str, object] = {
        "detail": {
            "contact": "ping carol@example.net",
            "secrets": ["sk-bbbbbbbbbbbbbbbbbbbb", pem],
        }
    }
    redacted, categories = redact_mapping(data)
    serialized = str(redacted)
    assert "carol@example.net" not in serialized
    assert "sk-bbbbbbbbbbbbbbbbbbbb" not in serialized
    assert "MIIBVAIBADANBgQETESTKEY" not in serialized
    assert "email" in categories
    assert "api_key" in categories
    assert "private_key" in categories
