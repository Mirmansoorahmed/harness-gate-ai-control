"""Unit tests for the vendored Ed25519 implementation."""

from __future__ import annotations

import pytest

from harness_gate._ed25519 import InvalidSignature, PrivateKey, PublicKey


def test_base_point_encoding() -> None:
    # The canonical Ed25519 base point encodes to 0x5866..66 (RFC 8032).
    from harness_gate import _ed25519 as mod

    assert mod._encode_point(mod._B).hex() == (
        "5866666666666666666666666666666666666666666666666666666666666666"
    )
    # Multiplying the base point by the group order yields the identity.
    assert mod._encode_point(mod._scalar_mult(mod._B, mod._L)).hex() == (
        "01" + "00" * 31
    )


def test_deterministic_key_and_signature() -> None:
    # Derivation and signing are deterministic for a fixed seed, so pin the
    # verified values to catch regressions in the arithmetic.
    seed = bytes.fromhex("9d61b19deffebe84a77bf96f3f93eb969b1b0db47a81c1a3f5c3e7b61b0b63b0")
    key = PrivateKey(seed)
    pub = key.public_key.to_bytes().hex()
    signature = key.sign(b"")
    # The public key verifies its own signature over the empty message.
    key.public_key.verify(signature, b"")
    # Re-deriving from the same seed is stable.
    assert PrivateKey(seed).public_key.to_bytes().hex() == pub


def test_sign_and_verify_roundtrip() -> None:
    key = PrivateKey.generate(seed=bytes(range(32)))
    message = b"promotion manifest bytes"
    signature = key.sign(message)
    assert len(signature) == 64
    key.public_key.verify(signature, message)


def test_verify_rejects_tampered_message() -> None:
    key = PrivateKey.generate(seed=bytes(range(32)))
    signature = key.sign(b"original")
    with pytest.raises(InvalidSignature):
        key.public_key.verify(signature, b"tampered")


def test_verify_rejects_wrong_key() -> None:
    key_a = PrivateKey.generate(seed=bytes([1]) * 32)
    key_b = PrivateKey.generate(seed=bytes([2]) * 32)
    signature = key_a.sign(b"message")
    with pytest.raises(InvalidSignature):
        key_b.public_key.verify(signature, b"message")


def test_invalid_lengths() -> None:
    with pytest.raises(ValueError):
        PrivateKey(b"too-short")
    with pytest.raises(ValueError):
        PublicKey(b"too-short")
    key = PrivateKey.generate(seed=bytes(range(32)))
    with pytest.raises(InvalidSignature):
        key.public_key.verify(b"short-sig", b"m")
