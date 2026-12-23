"""PII and secret redaction (GDPR Art. 5(1)(c) data minimization).

Every string that will be written to shared memory (``lessons.md``) or to the
audit log passes through :func:`redact` first. The scrubber combines explicit
regular expressions for well-known formats (emails, phone numbers, IBANs, API
keys, tokens, private-key blocks) with an entropy heuristic that catches
high-entropy secrets that no single pattern anticipates.

Redaction is intentionally conservative: it would rather mask a borderline
token than leak one. Each replacement records a category so the caller can
report *what kinds* of sensitive data were present without echoing the values.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

__all__ = ["RedactionResult", "redact", "redact_mapping"]

_PLACEHOLDER = "[REDACTED:{category}]"

# Private-key PEM blocks (match first, before narrower patterns).
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# IBAN: 2 country letters, 2 check digits, up to 30 alphanumerics.
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
# E.164-ish phone numbers with optional separators.
_PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d\s().-]{7,}\d(?!\w)")
# Common provider API key / token shapes.
_API_KEY_RE = re.compile(
    r"\b("
    r"sk-[A-Za-z0-9-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r")\b"
)
# key = value / key: value assignments naming a secret.
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|authorization|bearer)\b"
    r"\s*[:=]\s*(?P<quote>['\"]?)(?P<value>[^\s'\"]{6,})(?P=quote)"
)
# Bare high-entropy candidate tokens, screened by Shannon entropy below.
_TOKEN_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/_=-]{20,}\b")

_ENTROPY_THRESHOLD = 3.6

# Known secret/key prefixes that mark a candidate as secret regardless of its
# character-class mix (e.g. an all-lowercase JWT body).
_SECRET_PREFIX_RE = re.compile(
    r"^(?:sk-|gh[pousr]_|AKIA|AIza|xox[baprs]-|eyJ)"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
)
# Base64 / url-safe special characters that, mixed with alphanumerics, signal
# an encoded secret rather than a plain identifier.
_SECRET_SPECIALS = frozenset("+/=")


def _looks_like_secret_token(token: str) -> bool:
    """Return whether ``token`` resembles a secret rather than a plain word.

    A bare high-entropy token is only treated as a secret when it either
    carries a known secret/key prefix (``sk-``, ``ghp_``, ``AKIA``, a JWT
    ``eyJ...`` header, a PEM private-key fragment, ...) or exhibits a mixed
    character set. "Mixed" means it combines lowercase, uppercase and digits,
    or it combines base64/url-safe specials (``+``, ``/``, ``=``) with
    alphanumerics. Ordinary lowercase ``snake_case`` keys and ``hyphenated``
    English words therefore never qualify.

    Args:
        token: The candidate token already matched by ``_TOKEN_CANDIDATE_RE``.

    Returns:
        ``True`` when the token should be eligible for high-entropy masking.
    """
    if _SECRET_PREFIX_RE.match(token):
        return True
    has_lower = any(ch.islower() for ch in token)
    has_upper = any(ch.isupper() for ch in token)
    has_digit = any(ch.isdigit() for ch in token)
    has_alnum = any(ch.isalnum() for ch in token)
    if has_lower and has_upper and has_digit:
        return True
    if has_alnum and any(ch in _SECRET_SPECIALS for ch in token):
        return True
    return False


@dataclass
class RedactionResult:
    """The outcome of redacting a string.

    Attributes:
        text: The redacted text, safe to persist or log.
        categories: Sorted, de-duplicated categories that were masked.
    """

    text: str
    categories: list[str]

    @property
    def changed(self) -> bool:
        """Whether any redaction was applied."""
        return bool(self.categories)


def _shannon_entropy(value: str) -> float:
    """Return the Shannon entropy (bits per character) of ``value``."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact(text: str) -> RedactionResult:
    """Redact PII and secrets from ``text``.

    The patterns are applied from most specific to least specific so that, for
    example, a private-key block is masked as one unit before its base64 body
    could be caught by the generic token heuristic.

    Args:
        text: Untrusted text that may contain sensitive data.

    Returns:
        A :class:`RedactionResult` with the scrubbed text and the categories
        that were masked.
    """
    categories: set[str] = set()

    def _sub(pattern: re.Pattern[str], category: str, source: str) -> str:
        def repl(_match: re.Match[str]) -> str:
            categories.add(category)
            return _PLACEHOLDER.format(category=category)

        return pattern.sub(repl, source)

    result = text
    result = _sub(_PRIVATE_KEY_RE, "private_key", result)
    result = _sub(_EMAIL_RE, "email", result)
    result = _sub(_API_KEY_RE, "api_key", result)
    result = _sub(_IBAN_RE, "iban", result)

    def _assign_repl(match: re.Match[str]) -> str:
        categories.add("secret")
        prefix = match.group(0)[: match.start("value") - match.start(0)]
        return prefix + _PLACEHOLDER.format(category="secret")

    result = _SECRET_ASSIGN_RE.sub(_assign_repl, result)
    result = _PHONE_RE.sub(lambda m: _mask_phone(m, categories), result)

    def _entropy_repl(match: re.Match[str]) -> str:
        token = match.group(0)
        if (
            _shannon_entropy(token) >= _ENTROPY_THRESHOLD
            and _looks_like_secret_token(token)
        ):
            categories.add("high_entropy")
            return _PLACEHOLDER.format(category="high_entropy")
        return token

    result = _TOKEN_CANDIDATE_RE.sub(_entropy_repl, result)
    return RedactionResult(text=result, categories=sorted(categories))


def _mask_phone(match: re.Match[str], categories: set[str]) -> str:
    """Mask a phone-number candidate, ignoring short digit runs."""
    digits = re.sub(r"\D", "", match.group(0))
    if len(digits) < 9:
        return match.group(0)
    categories.add("phone")
    return _PLACEHOLDER.format(category="phone")


def redact_mapping(data: dict[str, object]) -> tuple[dict[str, object], list[str]]:
    """Recursively redact all string values in a mapping.

    Args:
        data: A JSON-like mapping (values may be nested dicts, lists or
            scalars).

    Returns:
        A tuple of the redacted mapping and the sorted categories masked.
    """
    categories: set[str] = set()

    def _walk(value: object) -> object:
        if isinstance(value, str):
            res = redact(value)
            categories.update(res.categories)
            return res.text
        if isinstance(value, dict):
            return {k: _walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [_walk(item) for item in value]
        return value

    redacted = _walk(data)
    assert isinstance(redacted, dict)
    return redacted, sorted(categories)
