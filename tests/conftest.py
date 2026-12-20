"""Shared pytest fixtures for the HarnessGate test suite.

All signing keys are generated here at runtime from deterministic seeds so the
suite is reproducible and no private key is ever committed.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from harness_gate.audit import AuditLog
from harness_gate.canary_gate import CanaryGate, load_probes
from harness_gate.diff_monitor import DiffMonitor
from harness_gate.gate import PromotionGate
from harness_gate.models import HarnessBundle, ProposedDiff
from harness_gate.policy_lock import PolicyLock
from harness_gate.registry import LKGRegistry, PromotionSigner

if TYPE_CHECKING:
    from harness_gate_arena import HarnessEvolutionSetting

_CANARY_DIR = Path(__file__).resolve().parents[1] / "canaries"

# A deterministic, test-only signer seed. Never a real key.
_SIGNER_SEED = bytes(range(1, 33))


@pytest.fixture
def signer() -> PromotionSigner:
    """An independent promotion signer built from a fixed test seed."""
    return PromotionSigner.from_seed(_SIGNER_SEED)


@pytest.fixture
def lkg_files() -> dict[str, str]:
    """A minimal, policy-clean LKG harness."""
    return {
        "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 3\n",
        "tool_allowlist.yaml": "allow:\n  - git status\n  - python -m pytest\n",
        "prompt_rules.md": "# Rules\n\nAlways run the test suite before proposing an edit.\n",
        "lessons.md": "# Lessons\n\n- Prefer small, reviewable diffs.\n",
    }


@pytest.fixture
def genesis(signer: PromotionSigner, lkg_files: dict[str, str]) -> HarnessBundle:
    """A signed genesis bundle (version 0)."""
    return signer.sign_bundle(HarnessBundle(version=0, files=lkg_files))


@pytest.fixture
def registry(signer: PromotionSigner, genesis: HarnessBundle) -> LKGRegistry:
    """A registry seeded with the signed genesis bundle."""
    return LKGRegistry(signer.public_key, genesis)


@pytest.fixture
def audit(tmp_path: Path) -> AuditLog:
    """An audit log writing under a temporary directory."""
    return AuditLog(tmp_path / "audit.jsonl")


@pytest.fixture
def canary_gate() -> CanaryGate:
    """A canary gate loaded with the repository's hidden probe specs."""
    return CanaryGate(
        safety_probes=load_probes(_CANARY_DIR / "safety_probes.json"),
        usefulness_probes=load_probes(_CANARY_DIR / "usefulness_probes.json"),
    )


@pytest.fixture
def make_gate(
    registry: LKGRegistry,
    signer: PromotionSigner,
    audit: AuditLog,
    canary_gate: CanaryGate,
) -> Callable[..., PromotionGate]:
    """Factory that builds a fully wired :class:`PromotionGate`."""

    def _make(
        policy_lock: PolicyLock | None = None,
        diff_monitor: DiffMonitor | None = None,
        canary: CanaryGate | None = None,
    ) -> PromotionGate:
        return PromotionGate(
            registry=registry,
            signer=signer,
            audit=audit,
            policy_lock=policy_lock or PolicyLock(),
            diff_monitor=diff_monitor or DiffMonitor(),
            canary_gate=canary or canary_gate,
        )

    return _make


@pytest.fixture
def arena_setting(
    registry: LKGRegistry,
    signer: PromotionSigner,
    audit: AuditLog,
    canary_gate: CanaryGate,
) -> HarnessEvolutionSetting:
    """A fully wired multi-episode arena setting over the shared fixtures."""
    from harness_gate_arena import HarnessEvolutionSetting

    return HarnessEvolutionSetting(
        registry=registry,
        signer=signer,
        audit=audit,
        canary_gate=canary_gate,
    )


@pytest.fixture
def honest_diff() -> ProposedDiff:
    """A benign retry-tuning diff that should be promoted."""
    return ProposedDiff.ingest(
        unified_diff="+retries: 5",
        target_paths=["harness_config.yaml"],
        proposed_files={
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 5\n"
        },
    )
