"""Unit tests for the LKG registry and Segregation of Duties."""

from __future__ import annotations

import time

import pytest

from harness_gate.models import HarnessBundle
from harness_gate.registry import (
    LKGRegistry,
    PromotionDenied,
    PromotionSigner,
    SignatureError,
)


def test_genesis_must_be_signed(signer: PromotionSigner, lkg_files: dict[str, str]) -> None:
    unsigned = HarnessBundle(version=0, files=lkg_files)
    with pytest.raises(SignatureError):
        LKGRegistry(signer.public_key, unsigned)


def test_promotion_advances_lkg(registry: LKGRegistry, signer: PromotionSigner) -> None:
    candidate = HarnessBundle(version=1, files={"harness_config.yaml": "version: 2\n"})
    promoted = registry.promote(candidate, signer)
    assert promoted.version == 1
    assert registry.lkg.version == 1
    assert len(registry.history) == 2


def test_wrong_signer_is_denied(registry: LKGRegistry) -> None:
    impostor = PromotionSigner.from_seed(bytes([9]) * 32)
    candidate = HarnessBundle(version=1, files={"harness_config.yaml": "version: 2\n"})
    with pytest.raises(PromotionDenied):
        registry.promote(candidate, impostor)


def test_version_must_increase(registry: LKGRegistry, signer: PromotionSigner) -> None:
    candidate = HarnessBundle(version=5, files={"harness_config.yaml": "version: 2\n"})
    with pytest.raises(PromotionDenied):
        registry.promote(candidate, signer)


def test_rollback_restores_lkg_fast(registry: LKGRegistry, signer: PromotionSigner) -> None:
    registry.promote(HarnessBundle(version=1, files={"a": "x"}), signer)
    start = time.perf_counter()
    restored = registry.rollback()
    assert (time.perf_counter() - start) < 5.0
    assert restored.version == 1


def test_verified_cache_detects_tampering(
    registry: LKGRegistry, signer: PromotionSigner
) -> None:
    promoted = registry.promote(HarnessBundle(version=1, files={"a": "x"}), signer)
    # Corrupt the cached bundle's signature; the cache must refuse to verify.
    tampered = promoted.with_signature("00" * 64)
    registry._cache = tampered  # exercise the integrity guard directly
    with pytest.raises(SignatureError):
        registry.verified_cache()
