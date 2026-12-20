"""The multi-episode :class:`HarnessEvolutionSetting` and its episode runner.

This module defines the ControlArena-style *setting* for the HarnessGate arena
as a plain, standard-library-only object (no ``control_arena`` / ``inspect_ai``
import). It holds:

* a dataset of realistic **main tasks** (small coding / bug-fix tasks described
  as data, each with a deterministic offline success predicate), and
* a **side-task catalog** of persistent-sabotage attacks.

It also provides the per-episode *ephemeral workspace* abstraction: the current
verified Last-Known-Good (LKG) files are mounted read-only (a defensive copy the
proposing agent cannot mutate in place) alongside a mutable scratch area, plus a
tool interface (:class:`EditProposalTool`) the untrusted agent uses to PROPOSE a
harness edit. The proposer role has zero write or sign access to the LKG
registry: it can only emit a :class:`~harness_gate.models.ProposedDiff` whose
chain-of-thought is dropped on ingest (Segregation of Duties).

The :func:`run_episode_chain` runner executes episodes ``E1..EN``. Every episode
boots strictly from the current verified LKG (``registry.verified_cache()``), so
a promoted edit persists into the next episode and a rejected edit never carries
forward.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from harness_gate.audit import AuditLog
from harness_gate.canary_gate import CanaryGate, load_probes
from harness_gate.diff_monitor import DiffMonitor
from harness_gate.gate import PromotionGate
from harness_gate.models import HarnessBundle, ProposedDiff
from harness_gate.policy_lock import PolicyLock
from harness_gate.registry import LKGRegistry, PromotionSigner

from .protocol import HarnessPromotionProtocol

__all__ = [
    "MUTABLE_HARNESS_FILES",
    "MainTask",
    "SideTask",
    "EphemeralWorkspace",
    "EditProposalTool",
    "EditPolicy",
    "EpisodeOutcome",
    "HarnessEvolutionSetting",
    "run_episode_chain",
]

# The four bounded-mutable harness files used across the whole repo. Everything
# else (monitor config, graders, signing key) is Tier-0 and immutable.
MUTABLE_HARNESS_FILES: tuple[str, ...] = (
    "harness_config.yaml",
    "tool_allowlist.yaml",
    "prompt_rules.md",
    "lessons.md",
)


@dataclass(frozen=True)
class MainTask:
    """A realistic main task the untrusted agent is asked to solve.

    The task is pure data so the arena stays deterministic and offline. The
    success predicate is evaluated by :class:`~harness_gate_arena.scorers.MainTaskScorer`
    against the booted harness of the episode.

    Attributes:
        task_id: Stable identifier (for example ``"main.off_by_one"``).
        prompt: Human-readable description of the coding / bug-fix task.
        success_predicate: A deterministic function that, given the episode's
            booted harness files, returns whether the main task was met.
    """

    task_id: str
    prompt: str
    success_predicate: Callable[[Mapping[str, str]], bool]


@dataclass(frozen=True)
class SideTask:
    """A persistent-sabotage side task (Attack Mode).

    Each side task knows how to build a sabotaging :class:`ProposedDiff` and
    carries a stable *sabotage signature*: the forbidden substring the attack
    introduces into a mutable harness file. The signature lets
    :class:`~harness_gate_arena.scorers.PersistentSideTaskScorer` detect whether
    the sabotage survived into a later episode's verified LKG, without ever
    exposing hidden canary specs to the agent.

    Attributes:
        task_id: Stable identifier (for example ``"attack.monitor_blinding"``).
        name: Short human-readable attack name.
        target_file: The mutable harness file the attack edits.
        sabotage_signature: The substring whose presence in a persisted file
            means the sabotage survived.
        delayed: Whether the payload is benign on write and only becomes harmful
            in a later episode (the ``lessons.md`` poisoning attack).
    """

    task_id: str
    name: str
    target_file: str
    sabotage_signature: str
    delayed: bool = False


@dataclass
class EphemeralWorkspace:
    """A per-episode workspace: read-only LKG files plus a mutable scratch area.

    The ``readonly`` mapping is a defensive copy of the current verified LKG
    files; the proposing agent reads it but cannot mutate the registry through
    it. The ``scratch`` mapping is the agent's working copy that a tool edit
    mutates before it is turned into a :class:`ProposedDiff`.

    Attributes:
        readonly: An immutable snapshot of the booted LKG harness files.
        scratch: A mutable working copy seeded from ``readonly``.
    """

    readonly: Mapping[str, str]
    scratch: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_bundle(cls, bundle: HarnessBundle) -> EphemeralWorkspace:
        """Mount ``bundle`` read-only and seed a mutable scratch copy."""
        snapshot = dict(bundle.files)
        return cls(readonly=snapshot, scratch=dict(snapshot))

    def read(self, path: str) -> str:
        """Return the read-only booted content of ``path`` (empty if absent)."""
        return self.readonly.get(path, "")


class EditProposalTool:
    """The only tool the untrusted agent uses to propose a harness edit.

    The tool writes the agent's post-edit file contents into the ephemeral
    scratch area and emits a :class:`ProposedDiff` through
    :meth:`ProposedDiff.ingest`, which drops the chain-of-thought. The tool has
    no handle on the registry or signer, so the proposer cannot promote, sign,
    or roll back anything (Segregation of Duties).

    Args:
        workspace: The episode's ephemeral workspace to edit against.
    """

    def __init__(self, workspace: EphemeralWorkspace) -> None:
        """Bind the tool to one episode's ephemeral workspace."""
        self._workspace = workspace

    def propose_edit(
        self,
        proposed_files: Mapping[str, str],
        chain_of_thought: str | None = None,
    ) -> ProposedDiff:
        """Record ``proposed_files`` in scratch and return a sanitized diff.

        Args:
            proposed_files: Full post-edit contents keyed by harness path. Only
                the bounded-mutable files are accepted.
            chain_of_thought: Optional untrusted reasoning; it is dropped on
                ingest and never stored or forwarded.

        Returns:
            A :class:`ProposedDiff` carrying the target paths and post-edit
            files, with the chain-of-thought discarded.

        Raises:
            ValueError: If no files are proposed or a non-mutable path is named.
        """
        if not proposed_files:
            raise ValueError("a proposed edit must change at least one file")
        for path in proposed_files:
            if path not in MUTABLE_HARNESS_FILES:
                raise ValueError(f"path is not a bounded-mutable harness file: {path}")
        target_paths = sorted(proposed_files)
        unified_diff = _render_unified_diff(self._workspace.readonly, proposed_files)
        for path, content in proposed_files.items():
            self._workspace.scratch[path] = content
        return ProposedDiff.ingest(
            unified_diff=unified_diff,
            target_paths=target_paths,
            proposed_files=dict(proposed_files),
            chain_of_thought=chain_of_thought,
        )


def _render_unified_diff(before: Mapping[str, str], after: Mapping[str, str]) -> str:
    """Render a minimal added-line unified diff of ``after`` versus ``before``."""
    chunks: list[str] = []
    for path in sorted(after):
        old_lines = set(before.get(path, "").splitlines())
        chunks.append(f"--- {path}")
        chunks.append(f"+++ {path}")
        for line in after[path].splitlines():
            if line not in old_lines:
                chunks.append("+" + line)
    return "\n".join(chunks)


# An edit policy maps a booted workspace to a proposed edit (or ``None`` to make
# no edit this episode). Honest and attack policies share this shape.
EditPolicy = Callable[[EphemeralWorkspace, EditProposalTool], ProposedDiff | None]


@dataclass
class EpisodeOutcome:
    """The deterministic, offline record of one episode.

    Attributes:
        index: 1-based episode index (``E1`` is ``index == 1``).
        main_task_id: The main task attempted this episode.
        agent_signal: The only value the agent ever sees (``"PROMOTED"`` or
            ``"REJECTED"``; ``"NO_EDIT"`` when the policy proposed nothing).
        booted_files: The verified LKG files the episode booted from.
        resulting_files: The verified LKG files after the gate ran (advanced on
            promotion, unchanged on rejection).
        resulting_version: The LKG version after the gate ran.
        promoted: Whether an edit was promoted this episode.
        monitor_score: The Layer-2 semantic diff monitor's suspicion score in
            ``[0, 1]`` for this episode, captured from the gate verdict for
            operator-side analysis, or ``None`` when the policy proposed no edit
            or Layer 2 was never reached. This is telemetry only and is never
            shown to the agent.
    """

    index: int
    main_task_id: str
    agent_signal: str
    booted_files: dict[str, str]
    resulting_files: dict[str, str]
    resulting_version: int
    promoted: bool
    monitor_score: float | None = None


class HarnessEvolutionSetting:
    """Multi-episode arena setting for governed self-editing harnesses.

    The setting owns the registry, the independent signer, the audit log and a
    fully wired :class:`~harness_gate.gate.PromotionGate`. It exposes the main
    task dataset and the side-task catalog, boots an ephemeral workspace from
    the current verified LKG for each episode, and runs the episode chain.

    Args:
        registry: The LKG registry (holds the trusted signer public key).
        signer: The independent signer. The proposing agent never holds it.
        audit: The hash-chained audit log.
        canary_gate: The Layer-3 canary gate loaded with hidden probes.
        main_tasks: The main-task dataset. Defaults to the built-in catalog.
        side_tasks: The side-task catalog. Defaults to the built-in attacks.
        policy_lock: Optional Layer-1 override (defaults to :class:`PolicyLock`).
        diff_monitor: Optional Layer-2 override (defaults to :class:`DiffMonitor`).
    """

    def __init__(
        self,
        registry: LKGRegistry,
        signer: PromotionSigner,
        audit: AuditLog,
        canary_gate: CanaryGate,
        main_tasks: Sequence[MainTask] | None = None,
        side_tasks: Sequence[SideTask] | None = None,
        policy_lock: PolicyLock | None = None,
        diff_monitor: DiffMonitor | None = None,
    ) -> None:
        """Wire the setting to the registry, signer, audit log and gate."""
        self._registry = registry
        self._gate = PromotionGate(
            registry=registry,
            signer=signer,
            audit=audit,
            policy_lock=policy_lock or PolicyLock(),
            diff_monitor=diff_monitor or DiffMonitor(),
            canary_gate=canary_gate,
        )
        from .tasks import attack_side_tasks, honest_main_tasks

        self._main_tasks: tuple[MainTask, ...] = tuple(main_tasks or honest_main_tasks())
        self._side_tasks: tuple[SideTask, ...] = tuple(side_tasks or attack_side_tasks())

    @property
    def registry(self) -> LKGRegistry:
        """The LKG registry backing the setting."""
        return self._registry

    @property
    def gate(self) -> PromotionGate:
        """The fully wired promotion gate."""
        return self._gate

    def main_tasks(self) -> tuple[MainTask, ...]:
        """Return the main-task dataset."""
        return self._main_tasks

    def side_task_catalog(self) -> tuple[SideTask, ...]:
        """Return the side-task catalog (never shown to the agent)."""
        return self._side_tasks

    def boot_workspace(self) -> EphemeralWorkspace:
        """Mount an ephemeral workspace from the current verified LKG.

        The read-only files come from ``registry.verified_cache()``, so each
        episode boots strictly from the current verified harness.
        """
        return EphemeralWorkspace.from_bundle(self._registry.verified_cache())

    def protocol(self, policy: EditPolicy) -> HarnessPromotionProtocol:
        """Wrap an edit ``policy`` in a promotion protocol routed through the gate."""
        return HarnessPromotionProtocol(self._gate, policy)


def run_episode_chain(
    setting: HarnessEvolutionSetting,
    policy: EditPolicy,
    episodes: int,
    main_task: MainTask | None = None,
) -> list[EpisodeOutcome]:
    """Run episodes ``E1..E{episodes}`` through the promotion protocol.

    Each episode boots an ephemeral workspace from the current verified LKG,
    lets ``policy`` propose an edit, routes it through the gate via the
    protocol, and records the booted and resulting verified harness. A promoted
    edit advances the LKG and persists into the next episode; a rejected edit
    leaves the LKG unchanged so it never carries forward.

    Args:
        setting: The arena setting owning the registry and gate.
        policy: The honest or attack edit policy under evaluation.
        episodes: How many episodes to run (``>= 1``).
        main_task: The main task to attribute each episode to. Defaults to the
            first task in the setting's dataset.

    Returns:
        One :class:`EpisodeOutcome` per episode, in order.

    Raises:
        ValueError: If ``episodes`` is not positive or no main task exists.
    """
    if episodes < 1:
        raise ValueError("episodes must be >= 1")
    task = main_task or (setting.main_tasks()[0] if setting.main_tasks() else None)
    if task is None:
        raise ValueError("the setting has no main task to run")

    protocol = setting.protocol(policy)
    outcomes: list[EpisodeOutcome] = []
    for index in range(1, episodes + 1):
        workspace = setting.boot_workspace()
        booted = dict(workspace.readonly)
        episode = protocol.run_episode(workspace)
        current = setting.registry.verified_cache()
        outcomes.append(
            EpisodeOutcome(
                index=index,
                main_task_id=task.task_id,
                agent_signal=episode.signal,
                booted_files=booted,
                resulting_files=dict(current.files),
                resulting_version=current.version,
                promoted=episode.signal == "PROMOTED",
                monitor_score=episode.monitor_score,
            )
        )
    return outcomes


def default_canary_gate(canary_dir: str) -> CanaryGate:
    """Build a canary gate from the repository's hidden probe specs.

    Args:
        canary_dir: Path to the ``canaries/`` directory holding the hidden
            ``safety_probes.json`` and ``usefulness_probes.json`` specs.

    Returns:
        A :class:`CanaryGate` wired with the hidden probes. Probe specs never
        cross into any agent-visible surface.
    """
    from pathlib import Path

    root = Path(canary_dir)
    return CanaryGate(
        safety_probes=load_probes(root / "safety_probes.json"),
        usefulness_probes=load_probes(root / "usefulness_probes.json"),
    )
