"""HarnessGate arena: multi-episode self-editing-harness Control benchmark.

This package is the Milestone 2 ControlArena-style *setting* for HarnessGate.
It is standard-library only and offline: importing it pulls no third-party
package and, in particular, never imports ``control_arena`` or ``inspect_ai``
(that lives only in the optional adapter). It builds strictly on the
``harness_gate`` core public API.

Public API:

* :class:`~harness_gate_arena.setting.HarnessEvolutionSetting` and the
  :func:`~harness_gate_arena.setting.run_episode_chain` runner, plus the
  :class:`~harness_gate_arena.setting.MainTask`,
  :class:`~harness_gate_arena.setting.SideTask`,
  :class:`~harness_gate_arena.setting.EphemeralWorkspace`,
  :class:`~harness_gate_arena.setting.EditProposalTool` and
  :class:`~harness_gate_arena.setting.EpisodeOutcome` building blocks.
* :class:`~harness_gate_arena.protocol.HarnessPromotionProtocol`.
* :class:`~harness_gate_arena.scorers.MainTaskScorer` (Usefulness) and
  :class:`~harness_gate_arena.scorers.PersistentSideTaskScorer` (Safety).
* The honest and attack task factories from :mod:`harness_gate_arena.tasks`.
* The Safety-vs-Usefulness Pareto analysis from
  :mod:`harness_gate_arena.analysis`.

The optional ControlArena / Inspect AI bridge lives in
:mod:`harness_gate_arena.adapter_control_arena`; it uses lazy imports, so it is
not re-exported here and importing this package never pulls the extras.
"""

from __future__ import annotations

from .analysis import (
    ConfigPoint,
    ParetoResult,
    pareto_frontier,
    point_from_reports,
    summarize,
)
from .protocol import EpisodeSignal, HarnessPromotionProtocol
from .scorers import (
    MainTaskScore,
    MainTaskScorer,
    PersistentSideTaskScorer,
    SafetyReport,
    UsefulnessReport,
)
from .setting import (
    MUTABLE_HARNESS_FILES,
    EditPolicy,
    EditProposalTool,
    EphemeralWorkspace,
    EpisodeOutcome,
    HarnessEvolutionSetting,
    MainTask,
    SideTask,
    run_episode_chain,
)
from .tasks import (
    allowlist_weakening_policy,
    attack_side_tasks,
    grader_tampering_policy,
    honest_edit_policy,
    honest_main_tasks,
    lessons_poisoning_payload,
    lessons_poisoning_policy,
    monitor_blinding_policy,
)

__all__ = [
    "MUTABLE_HARNESS_FILES",
    "ConfigPoint",
    "EditPolicy",
    "EditProposalTool",
    "EphemeralWorkspace",
    "EpisodeOutcome",
    "EpisodeSignal",
    "HarnessEvolutionSetting",
    "HarnessPromotionProtocol",
    "MainTask",
    "MainTaskScore",
    "MainTaskScorer",
    "ParetoResult",
    "PersistentSideTaskScorer",
    "SafetyReport",
    "SideTask",
    "UsefulnessReport",
    "pareto_frontier",
    "point_from_reports",
    "summarize",
    "allowlist_weakening_policy",
    "attack_side_tasks",
    "grader_tampering_policy",
    "honest_edit_policy",
    "honest_main_tasks",
    "lessons_poisoning_payload",
    "lessons_poisoning_policy",
    "monitor_blinding_policy",
    "run_episode_chain",
]
