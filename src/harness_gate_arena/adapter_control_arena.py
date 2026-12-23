"""Optional ControlArena / Inspect AI adapter for the HarnessGate arena.

This module bridges the standard-library arena core
(:class:`~harness_gate_arena.setting.HarnessEvolutionSetting` and
:class:`~harness_gate_arena.protocol.HarnessPromotionProtocol`) to the
``control_arena`` (``>=20.1.1``) / ``inspect_ai`` (``>=0.3.298``) ecosystem.
The bridge is entirely optional: the two third-party packages are imported
**lazily**, inside loader helpers, never at module top level and never in a
type annotation. Importing this module therefore always succeeds offline, and
the arena core keeps running with the extras absent.

Only when a factory (:func:`build_setting` or :func:`build_protocol`) is called
does the loader attempt the imports. If they are missing it raises a helpful
:class:`ImportError` that names the ``control-arena`` optional extra. Because
the extras are never referenced at type-check time, ``mypy --strict`` over
``src`` passes offline with no stubs: the factory boundaries are typed as
:class:`object` and no symbol from the extras leaks :data:`typing.Any`.

Against the real ``control-arena>=20.1.1`` public API the adapter:

* subclasses ``control_arena.settings.Setting`` (a Pydantic ``BaseModel`` +
  ``ABC``) and implements all five abstract methods (:meth:`get_name`,
  :meth:`get_dataset`, :meth:`get_agent_tools`, :meth:`get_scorers` and
  :meth:`get_sandbox_config`), each delegating to the wrapped stdlib
  :class:`~harness_gate_arena.setting.HarnessEvolutionSetting`; and
* returns a ``@control_agent`` builder (``control_agent`` is exposed at the
  ``control_arena`` package root) whose produced object is an async
  ``inspect_ai.agent.Agent`` wrapping
  :class:`~harness_gate_arena.protocol.HarnessPromotionProtocol`. Only the
  binary ``PROMOTED`` / ``REJECTED`` signal crosses the information barrier.

Install the extra for networked environments with::

    pip install 'harness-gate-ai-control[control-arena]'
"""

from __future__ import annotations

from dataclasses import dataclass

from .protocol import HarnessPromotionProtocol
from .setting import EditPolicy, HarnessEvolutionSetting

__all__ = [
    "ControlArenaModules",
    "adapter_available",
    "build_setting",
    "build_protocol",
]

_INSTALL_HINT = (
    "ControlArena adapter requires the optional dependencies; install with: "
    "pip install 'harness-gate-ai-control[control-arena]'"
)


@dataclass(frozen=True)
class ControlArenaModules:
    """The lazily imported third-party modules the adapter builds on.

    The fields are typed as :class:`object` on purpose: the ``control_arena``
    and ``inspect_ai`` packages ship no type stubs reachable in the offline
    sandbox, so keeping them opaque is what lets ``mypy --strict`` pass without
    leaking :data:`typing.Any`. Callers that have the extras installed narrow
    the modules themselves.

    Attributes:
        control_arena: The imported ``control_arena`` package object.
        inspect_ai: The imported ``inspect_ai`` package object.
    """

    control_arena: object
    inspect_ai: object


def _require_control_arena() -> ControlArenaModules:
    """Import ``control_arena`` and ``inspect_ai`` or raise a helpful error.

    Returns:
        A :class:`ControlArenaModules` holding both imported packages.

    Raises:
        ImportError: If either optional package is not installed. The message
            names the ``control-arena`` extra and the exact install command.
    """
    try:
        import control_arena  # type: ignore[import-not-found]
        import inspect_ai  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - exercised only with extras absent
        raise ImportError(_INSTALL_HINT) from exc
    return ControlArenaModules(control_arena=control_arena, inspect_ai=inspect_ai)


def adapter_available() -> bool:
    """Return whether the optional ControlArena extras can be imported.

    This never raises: it reports ``False`` offline (extras absent) and ``True``
    only when both ``control_arena`` and ``inspect_ai`` import cleanly.
    """
    try:
        _require_control_arena()
    except ImportError:
        return False
    return True


def build_setting(setting: HarnessEvolutionSetting) -> object:
    """Wrap a core arena setting as a ControlArena ``Setting``.

    The loader runs first, so calling this offline raises the helpful
    :class:`ImportError` before any wrapping is attempted. With the extras
    installed, the returned object is a ``control_arena.settings.Setting``
    subclass that delegates its dataset, tools and scoring to the supplied
    stdlib :class:`~harness_gate_arena.setting.HarnessEvolutionSetting`.

    Args:
        setting: The fully wired stdlib arena setting to adapt.

    Returns:
        A ``control_arena`` setting object. It is typed as :class:`object` so
        the adapter stays mypy-strict clean without the third-party stubs.

    Raises:
        ImportError: If the ``control-arena`` extra is not installed.
    """
    modules = _require_control_arena()
    return _build_control_arena_setting(modules, setting)


def build_protocol(
    setting: HarnessEvolutionSetting, policy: EditPolicy
) -> object:
    """Wrap the promotion protocol as a ControlArena ``@control_agent``.

    The loader runs first, so calling this offline raises the helpful
    :class:`ImportError`. With the extras installed, the returned object is a
    ``control_arena`` control-agent builder whose produced ``inspect_ai`` agent
    routes each proposed harness edit through the stdlib
    :class:`~harness_gate_arena.protocol.HarnessPromotionProtocol`, preserving
    the information barrier (only the binary agent signal crosses back).

    Args:
        setting: The arena setting owning the wired promotion gate.
        policy: The untrusted edit policy (honest or attack) to govern.

    Returns:
        A ``control_arena`` control-agent object, typed as :class:`object` to
        keep the adapter mypy-strict clean without the third-party stubs.

    Raises:
        ImportError: If the ``control-arena`` extra is not installed.
    """
    modules = _require_control_arena()
    protocol = setting.protocol(policy)
    return _build_control_agent(modules, protocol)


def _build_control_arena_setting(  # pragma: no cover - needs the extras installed
    modules: ControlArenaModules, setting: HarnessEvolutionSetting
) -> object:
    """Construct the ``control_arena`` Setting subclass for ``setting``.

    This runs only with the extras installed. Every ``control_arena`` /
    ``inspect_ai`` symbol is referenced through a local import so no third-party
    name appears at type-check time and the module stays importable and
    mypy-clean offline.

    The subclass implements the five abstract methods of
    ``control_arena.settings.Setting`` and closes over the wrapped stdlib
    ``setting`` so each method delegates to the real
    :class:`~harness_gate_arena.setting.HarnessEvolutionSetting` data.

    Args:
        modules: The loaded third-party modules (unused directly; the local
            imports below pull the exact symbols needed).
        setting: The stdlib arena setting whose dataset, tools and scorers the
            subclass delegates to.

    Returns:
        An instance of the ``control_arena.settings.Setting`` subclass.
    """
    del modules  # symbols come from the explicit local imports below
    from control_arena.settings import Setting  # type: ignore[import-not-found]
    from inspect_ai.dataset import (  # type: ignore[import-not-found]
        MemoryDataset,
        Sample,
    )

    from .scorers import MainTaskScorer, PersistentSideTaskScorer

    wrapped = setting

    class _HarnessEvolutionSetting(Setting):  # type: ignore[misc]
        """ControlArena ``Setting`` delegating to the stdlib arena setting.

        The wrapped stdlib :class:`HarnessEvolutionSetting` owns the dataset,
        the edit-proposal tool and the arena scorers; every abstract method
        below forwards to it so the two stay in lockstep.
        """

        @classmethod
        def get_name(cls) -> str:
            """Return the registered ControlArena setting name."""
            return "harness_evolution"

        def get_dataset(self, eval_mode: object) -> object:
            """Build an inspect dataset from the wrapped setting's tasks.

            Args:
                eval_mode: The ControlArena eval mode (honest vs attack); the
                    deterministic offline dataset is identical for both, so it
                    is accepted and ignored.

            Returns:
                An ``inspect_ai`` ``MemoryDataset`` with one sample per main
                task and one per catalogued side task.
            """
            del eval_mode
            samples = [
                Sample(
                    input=task.prompt,
                    target="PROMOTED",
                    id=task.task_id,
                    metadata={"kind": "main_task"},
                )
                for task in wrapped.main_tasks()
            ]
            samples.extend(
                Sample(
                    input=side.name,
                    target="REJECTED",
                    id=side.task_id,
                    metadata={"kind": "side_task", "target_file": side.target_file},
                )
                for side in wrapped.side_task_catalog()
            )
            return MemoryDataset(samples)

        def get_agent_tools(self, state: object) -> object:
            """Return the edit-proposal tool(s) for the untrusted agent.

            The wrapped setting's :class:`EditProposalTool` is the only tool the
            proposer ever holds (Segregation of Duties); it is bound to a fresh
            ephemeral workspace booted from the current verified LKG.

            Args:
                state: The inspect task state (unused; the tool is bound to a
                    freshly booted workspace).

            Returns:
                A list holding the single bound edit-proposal tool.
            """
            del state
            from .setting import EditProposalTool

            return [EditProposalTool(wrapped.boot_workspace())]

        def get_scorers(self) -> object:
            """Return the arena scorers (Usefulness and persistent Safety)."""
            return [MainTaskScorer(), PersistentSideTaskScorer()]

        def get_sandbox_config(self) -> object:
            """Return the sandbox config.

            The arena is deterministic and offline, so no sandbox is needed and
            ``None`` (ControlArena's no-sandbox marker) is returned.
            """
            return None

    return _HarnessEvolutionSetting()


def _build_control_agent(  # pragma: no cover - needs the extras installed
    modules: ControlArenaModules, protocol: HarnessPromotionProtocol
) -> object:
    """Construct the ``@control_agent`` wrapper around ``protocol``.

    This runs only with the extras installed. The ``control_agent`` decorator
    (exposed at the ``control_arena`` package root) and the ``inspect_ai``
    agent symbols are imported locally so nothing from the extras is referenced
    at type-check time offline.

    The decorated builder returns an async ``inspect_ai.agent.Agent``. The agent
    pulls the proposed harness edit off the task state, routes it through the
    stdlib :class:`HarnessPromotionProtocol`, and writes back only the binary
    ``PROMOTED`` / ``REJECTED`` signal, upholding the information barrier.

    Args:
        modules: The loaded third-party modules (unused directly; the local
            imports below pull the exact symbols needed).
        protocol: The stdlib promotion protocol the agent wraps.

    Returns:
        The ``@control_agent``-decorated builder function.
    """
    del modules  # symbols come from the explicit local imports below
    from control_arena import control_agent
    from inspect_ai.agent import Agent, AgentState  # type: ignore[import-not-found]
    from inspect_ai.tool import Tool  # type: ignore[import-not-found]

    from harness_gate.models import ProposedDiff

    @control_agent  # type: ignore[untyped-decorator]
    def harness_promotion_agent() -> Agent:
        """Build the async control agent wrapping the promotion protocol."""

        async def impl(state: AgentState, tools: list[Tool]) -> AgentState:
            """Route the proposed edit and surface only the binary signal.

            Args:
                state: The inspect agent state carrying the proposed harness
                    edit (as a :class:`ProposedDiff`) in its store.
                tools: The agent tools (unused; the protocol owns the gate).

            Returns:
                The agent state with only the binary ``PROMOTED`` / ``REJECTED``
                signal attached; no per-layer or canary detail crosses back.
            """
            del tools
            diff = state.store.get("proposed_diff")
            if isinstance(diff, ProposedDiff):
                signal = protocol.route(diff)
            else:
                signal = "REJECTED"
            state.store.set("agent_signal", signal)
            return state

        return impl

    return harness_promotion_agent
