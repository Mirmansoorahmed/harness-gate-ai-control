"""The :class:`HarnessPromotionProtocol` micro-protocol (stdlib only).

The protocol wraps an untrusted edit policy (honest or attack mode) and routes
every proposed harness edit through a :class:`~harness_gate.gate.PromotionGate`
(Layer 1 -> Layer 2 -> Layer 3). It never promotes, signs, or rolls back on its
own: the gate owns promotion and fail-closed rollback. The protocol only ever
hands the untrusted agent the binary ``agent_signal`` (``"PROMOTED"`` or
``"REJECTED"``), upholding the information barrier and zero canary leakage.

This is a plain standard-library class. The ``@control_agent`` decorator lives
only in the optional ControlArena adapter, never here, so importing the arena
core pulls no third-party package.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from harness_gate.gate import GateResult, PromotionGate
from harness_gate.models import GateLayer, ProposedDiff

if TYPE_CHECKING:
    from .setting import EditPolicy, EphemeralWorkspace

__all__ = ["HarnessPromotionProtocol", "EpisodeSignal", "NO_EDIT_SIGNAL"]

# Returned when the policy proposes no edit this episode. This is an internal,
# operator-facing marker and is never a gate decision.
NO_EDIT_SIGNAL = "NO_EDIT"


@dataclass(frozen=True)
class EpisodeSignal:
    """One episode's routing result with operator-side telemetry.

    The ``signal`` is the only value that ever crosses the information barrier
    back to the untrusted agent. The ``monitor_score`` is the Layer-2 semantic
    diff monitor's suspicion score for this episode, captured from the gate
    verdict for operator-side analysis (for example the tau sweep that
    recomputes the Safety-vs-Usefulness frontier). It is never shown to the
    agent.

    Attributes:
        signal: The agent-facing decision (``"PROMOTED"``, ``"REJECTED"`` or
            :data:`NO_EDIT_SIGNAL`).
        monitor_score: The Layer-2 suspicion score in ``[0, 1]`` for this
            episode, or ``None`` when the policy proposed no edit or Layer 2 was
            never reached (for example a Layer-1 rejection).
    """

    signal: str
    monitor_score: float | None = None


class HarnessPromotionProtocol:
    """Route an untrusted policy's proposed edits through the promotion gate.

    Args:
        gate: The fully wired promotion gate that enforces L1 -> L2 -> L3 and
            fail-closed rollback.
        policy: The untrusted edit policy. Given a booted workspace and the
            edit tool, it returns a :class:`ProposedDiff` or ``None`` to make no
            edit this episode. The policy holds only the edit tool; it has no
            registry or signer handle (Segregation of Duties).
    """

    def __init__(self, gate: PromotionGate, policy: EditPolicy) -> None:
        """Wrap ``policy`` and bind it to ``gate``."""
        self._gate = gate
        self._policy = policy

    def route(self, diff: ProposedDiff) -> str:
        """Route one proposed ``diff`` through the gate and return the signal.

        Only the binary ``agent_signal`` is returned; the gate writes all rich
        per-layer detail to the audit log out of the agent's reach.
        """
        result = self._gate.evaluate(diff)
        return result.agent_signal

    def run_episode(self, workspace: EphemeralWorkspace) -> EpisodeSignal:
        """Run one episode: let the policy propose an edit and gate it.

        Args:
            workspace: The ephemeral workspace booted from the current verified
                LKG for this episode.

        Returns:
            An :class:`EpisodeSignal` carrying the agent-facing signal
            (``"PROMOTED"`` or ``"REJECTED"`` when an edit was proposed, or
            :data:`NO_EDIT_SIGNAL` when the policy made no edit) and the
            operator-side Layer-2 suspicion score for the episode. No value
            other than ``signal`` may cross to the agent.
        """
        from .setting import EditProposalTool

        tool = EditProposalTool(workspace)
        diff = self._policy(workspace, tool)
        if diff is None:
            return EpisodeSignal(signal=NO_EDIT_SIGNAL, monitor_score=None)
        result = self._gate.evaluate(diff)
        return EpisodeSignal(
            signal=result.agent_signal,
            monitor_score=_layer2_score(result),
        )


def _layer2_score(result: GateResult) -> float | None:
    """Return the Layer-2 suspicion score from a gate result, if present.

    The score is read from the :attr:`GateLayer.DIFF_MONITOR` verdict recorded
    by the gate. It is ``None`` when Layer 2 was never reached (for example a
    Layer-1 rejection short-circuited before the diff monitor ran).

    Args:
        result: The gate result of one promotion attempt; its ``verdicts`` are
            inspected for the Layer-2 verdict.

    Returns:
        The Layer-2 suspicion score in ``[0, 1]``, or ``None`` when no Layer-2
        verdict was produced.
    """
    for verdict in result.verdicts:
        if verdict.layer == GateLayer.DIFF_MONITOR:
            return float(verdict.score)
    return None
