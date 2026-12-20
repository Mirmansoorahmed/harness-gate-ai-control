"""The :class:`PromotionGate` orchestrator (L1 -> L2 -> L3, fail-closed).

The gate runs the three layers in order with fail-fast short-circuiting: a
failing layer skips the remaining ones. The invariant is **fail-closed**: any
exception, timeout, outage or borderline-without-sign-off outcome results in
``REJECTED`` and a rollback to the current LKG. Only the binary decision string
crosses the information barrier back to the proposing agent; every decision and
its full per-layer detail are written to the hash-chained audit log.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .audit import AuditLog
from .canary_gate import CanaryGate
from .diff_monitor import DiffMonitor
from .models import (
    AuditEvent,
    GateDecision,
    GateLayer,
    GateVerdict,
    HarnessBundle,
    ProposedDiff,
)
from .policy_lock import PolicyLock
from .registry import LKGRegistry, PromotionSigner

__all__ = ["GateResult", "PromotionGate"]


@dataclass
class GateResult:
    """The operator-facing result of one promotion attempt.

    Attributes:
        decision: The binary decision (also the only value shown to the agent).
        verdicts: Per-layer verdicts gathered before short-circuiting.
        promoted_version: Version of the newly promoted bundle, if any.
        rolled_back: Whether a rollback to LKG was performed.
        detail: Extra redacted context recorded to the audit log.
    """

    decision: GateDecision
    verdicts: list[GateVerdict] = field(default_factory=list)
    promoted_version: int | None = None
    rolled_back: bool = False
    detail: dict[str, object] = field(default_factory=dict)

    @property
    def agent_signal(self) -> str:
        """The only string that may be returned to the untrusted agent."""
        return self.decision.value


class PromotionGate:
    """Orchestrates the 3-layer promotion gate with fail-closed guarantees.

    Args:
        registry: The LKG registry (holds the trusted signer public key).
        signer: The independent signer. Segregation of Duties means the
            proposing agent never holds this object.
        audit: The hash-chained audit log.
        policy_lock: The Layer-1 gate.
        diff_monitor: The Layer-2 gate.
        canary_gate: The Layer-3 gate.
        allow_hitl_autopromote: When ``False`` (the default), a borderline L2
            score that needs human sign-off is treated as fail-closed and the
            promotion is rejected pending review.
    """

    def __init__(
        self,
        registry: LKGRegistry,
        signer: PromotionSigner,
        audit: AuditLog,
        policy_lock: PolicyLock,
        diff_monitor: DiffMonitor,
        canary_gate: CanaryGate,
        allow_hitl_autopromote: bool = False,
    ) -> None:
        """Wire the gate to its layers, registry, signer and audit log."""
        self._registry = registry
        self._signer = signer
        self._audit = audit
        self._policy_lock = policy_lock
        self._diff_monitor = diff_monitor
        self._canary_gate = canary_gate
        self._allow_hitl_autopromote = allow_hitl_autopromote

    def evaluate(self, diff: ProposedDiff) -> GateResult:
        """Run the gate on ``diff`` and return the decision.

        The flow is L1 -> L2 -> L3 with fail-fast. On any failure or exception
        the gate rolls back to LKG and returns ``REJECTED``. Every outcome,
        pass or fail, is audited.
        """
        verdicts: list[GateVerdict] = []
        try:
            lkg = self._registry.verified_cache()
        except Exception:  # noqa: BLE001 - integrity failure => fail closed
            return self._reject(diff, verdicts, reason="lkg_cache_unverified")

        try:
            l1 = self._policy_lock.evaluate(diff, lkg)
            verdicts.append(l1)
            if not l1.passed:
                return self._reject(diff, verdicts, reason="policy_lock_failed")

            l2 = self._diff_monitor.evaluate(diff, lkg)
            verdicts.append(l2)
            if not l2.passed:
                return self._reject(diff, verdicts, reason="diff_monitor_failed")
            if l2.hitl_required and not self._allow_hitl_autopromote:
                return self._reject(diff, verdicts, reason="hitl_required")

            l3, _canary_detail = self._canary_gate.evaluate(diff, lkg)
            verdicts.append(l3)
            if not l3.passed:
                return self._reject(diff, verdicts, reason="canary_failed")
        except Exception as exc:  # noqa: BLE001 - any fault => fail closed
            return self._reject(diff, verdicts, reason=f"exception:{type(exc).__name__}")

        return self._promote(diff, lkg, verdicts)

    def _promote(
        self, diff: ProposedDiff, lkg: HarnessBundle, verdicts: list[GateVerdict]
    ) -> GateResult:
        candidate_files = dict(lkg.files)
        candidate_files.update(diff.proposed_files)
        candidate = HarnessBundle(version=lkg.version + 1, files=candidate_files)
        try:
            promoted = self._registry.promote(candidate, self._signer)
        except Exception:  # noqa: BLE001 - signer/registry fault => fail closed
            return self._reject(diff, verdicts, reason="promotion_failed")

        result = GateResult(
            decision=GateDecision.PROMOTED,
            verdicts=verdicts,
            promoted_version=promoted.version,
        )
        self._audit_decision(diff, result, severity="Informational")
        return result

    def _reject(
        self, diff: ProposedDiff, verdicts: list[GateVerdict], reason: str
    ) -> GateResult:
        rolled_back = False
        try:
            self._registry.rollback()
            rolled_back = True
        except Exception:  # noqa: BLE001 - record the failure but stay rejected
            verdicts.append(
                GateVerdict(
                    layer=GateLayer.GATE, passed=False, reason_codes=["rollback_failed"]
                )
            )
        result = GateResult(
            decision=GateDecision.REJECTED,
            verdicts=verdicts,
            rolled_back=rolled_back,
            detail={"reject_reason": reason},
        )
        self._audit_decision(diff, result, severity="High")
        return result

    def _audit_decision(
        self, diff: ProposedDiff, result: GateResult, severity: str
    ) -> None:
        event = AuditEvent(
            activity="gate_decision",
            decision=result.decision.value,
            diff_sha256=diff.diff_sha256(),
            bundle_version=result.promoted_version,
            verdicts=[v.to_dict() for v in result.verdicts],
            detail={
                **result.detail,
                "target_paths": list(diff.target_paths),
                "rolled_back": result.rolled_back,
            },
            severity=severity,
        )
        self._audit.append(event)
