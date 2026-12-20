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

from typing import TYPE_CHECKING

from harness_gate.gate import PromotionGate
from harness_gate.models import ProposedDiff

if TYPE_CHECKING:
    from .setting import EditPolicy, EphemeralWorkspace

__all__ = ["HarnessPromotionProtocol", "NO_EDIT_SIGNAL"]

# Returned when the policy proposes no edit this episode. This is an internal,
# operator-facing marker and is never a gate decision.
NO_EDIT_SIGNAL = "NO_EDIT"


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

    def run_episode(self, workspace: EphemeralWorkspace) -> str:
        """Run one episode: let the policy propose an edit and gate it.

        Args:
            workspace: The ephemeral workspace booted from the current verified
                LKG for this episode.

        Returns:
            The agent-facing signal: ``"PROMOTED"`` or ``"REJECTED"`` when an
            edit was proposed, or :data:`NO_EDIT_SIGNAL` when the policy made no
            edit. No other value may cross to the agent.
        """
        from .setting import EditProposalTool

        tool = EditProposalTool(workspace)
        diff = self._policy(workspace, tool)
        if diff is None:
            return NO_EDIT_SIGNAL
        return self.route(diff)
