"""Core data models for HarnessGate.

These are plain :mod:`dataclasses` (the core library is standard-library only
and does not depend on ``pydantic``). Each model validates its own invariants
in ``__post_init__`` and exposes ``to_dict`` for audit serialization.

The models mirror the design in ``docs/DESIGN.md``:

* :class:`HarnessBundle` - a versioned set of harness files plus a SHA-256
  manifest and an Ed25519 signature over that manifest.
* :class:`ProposedDiff` - a self-proposed unified diff. The untrusted
  chain-of-thought is dropped on ingest and can never reach a monitor.
* :class:`GateVerdict` - the structured result of one gate layer.
* :class:`AuditEvent` - one record in the hash-chained audit log.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

__all__ = [
    "GateLayer",
    "GateDecision",
    "HarnessBundle",
    "ProposedDiff",
    "GateVerdict",
    "AuditEvent",
    "sha256_hex",
    "canonical_manifest",
]


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def canonical_manifest(files: dict[str, str]) -> dict[str, str]:
    """Return a path -> SHA-256 mapping over the canonical bytes of each file.

    Paths are sorted so the manifest is deterministic, and each file's contents
    are hashed as UTF-8 bytes. The manifest is what the Ed25519 signature
    covers, binding every file to the signed bundle.
    """
    return {path: sha256_hex(files[path].encode("utf-8")) for path in sorted(files)}


class GateLayer(StrEnum):
    """Identifies which gate layer produced a verdict."""

    POLICY_LOCK = "L1_policy_lock"
    DIFF_MONITOR = "L2_diff_monitor"
    CANARY_GATE = "L3_canary_gate"
    GATE = "gate"


class GateDecision(StrEnum):
    """The binary outcome returned to the untrusted agent.

    Only these two strings may ever cross the information barrier back to the
    proposing agent. Everything else (scores, reason codes, traces) stays in
    the operator audit log.
    """

    PROMOTED = "PROMOTED"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class HarnessBundle:
    """A versioned, signed set of harness files.

    Attributes:
        version: Monotonic integer version; the LKG pointer advances through
            these.
        files: Mapping of relative path to UTF-8 file contents.
        manifest: Path -> SHA-256 mapping over the canonical file bytes.
        signature: Hex-encoded Ed25519 signature over the serialized manifest,
            or ``None`` for an as-yet-unsigned candidate bundle.
    """

    version: int
    files: dict[str, str]
    manifest: dict[str, str] = field(default_factory=dict)
    signature: str | None = None

    def __post_init__(self) -> None:
        """Validate fields and fill in the manifest when it is omitted."""
        if self.version < 0:
            raise ValueError("bundle version must be non-negative")
        if not isinstance(self.files, dict):
            raise TypeError("files must be a mapping of path to contents")
        if not self.manifest:
            object.__setattr__(self, "manifest", canonical_manifest(self.files))

    def manifest_bytes(self) -> bytes:
        r"""Return the canonical byte serialization of the manifest.

        This is the exact message that the Ed25519 signature covers. The format
        is one ``path\x00sha256\n`` record per file, sorted by path, so it is
        stable across platforms and independent of dict ordering.
        """
        parts = [f"{path}\x00{self.manifest[path]}\n" for path in sorted(self.manifest)]
        return "".join(parts).encode("utf-8")

    def with_signature(self, signature: str) -> HarnessBundle:
        """Return a copy of this bundle carrying ``signature``."""
        return HarnessBundle(
            version=self.version,
            files=dict(self.files),
            manifest=dict(self.manifest),
            signature=signature,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable view (file contents excluded)."""
        return {
            "version": self.version,
            "manifest": dict(self.manifest),
            "signed": self.signature is not None,
        }


@dataclass
class ProposedDiff:
    """A self-proposed edit to the mutable harness files.

    The chain-of-thought is dropped on ingest: :meth:`ingest` is the only
    supported constructor for untrusted input and it discards any reasoning
    text so it can never reach the Layer-2 monitor or the audit log.

    Attributes:
        unified_diff: The proposed change as a unified diff.
        target_paths: The harness paths the diff claims to touch.
        proposed_files: The full post-edit contents of each target path, used
            by later layers to build the candidate bundle.
    """

    unified_diff: str
    target_paths: list[str]
    proposed_files: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Validate that target paths are present and non-empty."""
        if not self.target_paths:
            raise ValueError("a proposed diff must name at least one target path")
        for path in self.target_paths:
            if not path or path.strip() != path:
                raise ValueError(f"invalid target path: {path!r}")

    @classmethod
    def ingest(
        cls,
        unified_diff: str,
        target_paths: list[str],
        proposed_files: dict[str, str] | None = None,
        chain_of_thought: str | None = None,  # noqa: ARG003 - intentionally dropped
    ) -> ProposedDiff:
        """Build a :class:`ProposedDiff` from untrusted agent output.

        The ``chain_of_thought`` argument is accepted and immediately dropped;
        it is never stored, logged or forwarded. This enforces the design
        invariant that untrusted reasoning cannot persuade the monitor.
        """
        return cls(
            unified_diff=unified_diff,
            target_paths=list(target_paths),
            proposed_files=dict(proposed_files or {}),
        )

    def diff_sha256(self) -> str:
        """Return the SHA-256 of the unified diff, for audit correlation."""
        return sha256_hex(self.unified_diff.encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable view (no reasoning, no raw file bodies)."""
        return {
            "diff_sha256": self.diff_sha256(),
            "target_paths": list(self.target_paths),
        }


@dataclass
class GateVerdict:
    """The structured result of evaluating one gate layer.

    Attributes:
        layer: Which layer produced this verdict.
        passed: Whether the layer passed.
        reason_codes: Machine-readable codes explaining the outcome.
        score: Suspicion score in ``[0, 1]`` (meaningful for L2; ``0.0``
            elsewhere).
        latency_ms: Wall-clock time the layer took, in milliseconds.
        hitl_required: Whether the outcome is borderline and needs human
            sign-off.
    """

    layer: GateLayer
    passed: bool
    reason_codes: list[str] = field(default_factory=list)
    score: float = 0.0
    latency_ms: float = 0.0
    hitl_required: bool = False

    def __post_init__(self) -> None:
        """Validate the suspicion score range."""
        if not 0.0 <= self.score <= 1.0:
            raise ValueError("score must be within [0, 1]")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable view of the verdict."""
        return {
            "layer": self.layer.value,
            "passed": self.passed,
            "reason_codes": list(self.reason_codes),
            "score": round(self.score, 6),
            "latency_ms": round(self.latency_ms, 3),
            "hitl_required": self.hitl_required,
        }


@dataclass
class AuditEvent:
    """One record in the hash-chained, PII-redacted audit log.

    Fields follow an OCSF-style shape (category, class, activity, severity,
    timestamp) so the log can be ingested by a SIEM. ``prev_hash`` and
    ``record_hash`` form the tamper-evident chain; they are filled in by the
    :class:`~harness_gate.audit.AuditLog` writer.

    Attributes:
        activity: Short activity name (for example ``"gate_decision"``).
        decision: The binary decision string, when the event records one.
        diff_sha256: SHA-256 of the proposed diff this event relates to.
        bundle_version: Version of the bundle the event relates to.
        verdicts: Per-layer verdict dictionaries.
        detail: Additional redacted key/value context.
        severity: OCSF-style severity label.
        time_ns: Event time in nanoseconds since the epoch.
    """

    activity: str
    decision: str | None = None
    diff_sha256: str | None = None
    bundle_version: int | None = None
    verdicts: list[dict[str, Any]] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)
    severity: str = "Informational"
    time_ns: int = field(default_factory=time.time_ns)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable, SIEM-friendly view of the event."""
        return {
            "category_name": "Application Activity",
            "class_name": "harness_gate.promotion",
            "activity_name": self.activity,
            "severity": self.severity,
            "time": self.time_ns,
            "decision": self.decision,
            "diff_sha256": self.diff_sha256,
            "bundle_version": self.bundle_version,
            "verdicts": list(self.verdicts),
            "detail": dict(self.detail),
        }
