"""Unit tests for the optional ControlArena adapter.

These prove the adapter is importable offline (lazy imports) and that calling a
factory without the extras installed raises a helpful ImportError that names the
``control-arena`` optional extra.
"""

from __future__ import annotations

import importlib

import pytest

from harness_gate_arena import HarnessEvolutionSetting
from harness_gate_arena.tasks import honest_edit_policy


def test_adapter_module_imports_offline() -> None:
    module = importlib.import_module("harness_gate_arena.adapter_control_arena")
    assert hasattr(module, "build_setting")
    assert hasattr(module, "build_protocol")


def test_lazy_import_contract_survives_offline() -> None:
    # Regression: after the control-arena>=20.1.1 rewrite, importing the module
    # must still pull no third-party package, and the loader must still raise a
    # helpful ImportError that names the control-arena extra when the packages
    # are absent (the contract that keeps the arena core offline-clean).
    module = importlib.reload(
        importlib.import_module("harness_gate_arena.adapter_control_arena")
    )
    with pytest.raises(ImportError, match=r"control-arena"):
        module._require_control_arena()


def test_adapter_available_is_false_offline() -> None:
    from harness_gate_arena import adapter_control_arena as adapter

    assert adapter.adapter_available() is False


def test_require_loader_raises_named_importerror_offline() -> None:
    from harness_gate_arena import adapter_control_arena as adapter

    with pytest.raises(ImportError, match=r"control-arena"):
        adapter._require_control_arena()


def test_build_setting_raises_named_importerror_offline(
    arena_setting: HarnessEvolutionSetting,
) -> None:
    from harness_gate_arena import adapter_control_arena as adapter

    with pytest.raises(ImportError) as excinfo:
        adapter.build_setting(arena_setting)
    message = str(excinfo.value)
    assert "control-arena" in message
    assert "pip install" in message


def test_build_protocol_raises_named_importerror_offline(
    arena_setting: HarnessEvolutionSetting,
) -> None:
    from harness_gate_arena import adapter_control_arena as adapter

    with pytest.raises(ImportError, match=r"harness-gate-ai-control\[control-arena\]"):
        adapter.build_protocol(arena_setting, honest_edit_policy())
