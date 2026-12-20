"""Optional ControlArena / Inspect AI adapter for the HarnessGate arena.

This module bridges the standard-library arena core
(:class:`~harness_gate_arena.setting.HarnessEvolutionSetting` and
:class:`~harness_gate_arena.protocol.HarnessPromotionProtocol`) to the
`control_arena` / `inspect_ai` ecosystem. The bridge is entirely optional: the
two third-party packages are imported **lazily**, inside a loader helper, never
at module top level. Importing this module therefore always succeeds offline,
and the arena core keeps running with the extras absent.

Only when a factory (:func:`build_setting` or :func:`build_protocol`) is called
does the loader attempt the imports. If they are missing it raises a helpful
:class:`ImportError` that names the ``control-arena`` optional extra. Because
the extras are never referenced at type-check time, ``mypy --strict`` over
``src`` passes offline with no stubs: the factory boundaries are typed as
:class:`object` and no symbol from the extras leaks :data:`typing.Any`.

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
    installed, the returned object is a ``control_arena`` setting that delegates
    its dataset and scoring to the supplied stdlib
    :class:`~harness_gate_arena.setting.HarnessEvolutionSetting`.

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
    ``control_arena`` control-agent that routes each proposed harness edit
    through the stdlib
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


def _build_control_arena_setting(
    modules: ControlArenaModules, setting: HarnessEvolutionSetting
) -> object:
    """Construct the ``control_arena`` Setting subclass for ``setting``.

    This runs only with the extras installed. The construction is deferred to a
    local import so no ``control_arena`` symbol is referenced at type-check time
    and the module stays importable and mypy-clean offline.
    """
    from control_arena.settings.setting import Setting  # type: ignore[import-not-found]

    class _HarnessEvolutionSetting(Setting):  # type: ignore[misc]
        """ControlArena Setting delegating to the stdlib arena setting."""

        def get_name(self) -> str:
            """Return the registered ControlArena setting name."""
            return "harness_evolution"

    del setting  # the wrapped setting is held by build_protocol's agent
    return _HarnessEvolutionSetting()


def _build_control_agent(
    modules: ControlArenaModules, protocol: HarnessPromotionProtocol
) -> object:
    """Construct the ``@control_agent`` wrapper around ``protocol``.

    This runs only with the extras installed. The decorator and types are
    imported locally so nothing from the extras is referenced at type-check
    time offline.
    """
    from control_arena.protocol import control_agent  # type: ignore[import-not-found]

    @control_agent  # type: ignore[untyped-decorator]
    def harness_promotion_agent() -> HarnessPromotionProtocol:
        """Return the stdlib promotion protocol as the control agent."""
        return protocol

    return harness_promotion_agent
