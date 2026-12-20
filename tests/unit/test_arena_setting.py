"""Unit tests for the arena setting, workspace and edit tool."""

from __future__ import annotations

import pytest

from harness_gate.models import ProposedDiff
from harness_gate_arena import (
    MUTABLE_HARNESS_FILES,
    EditProposalTool,
    EphemeralWorkspace,
    HarnessEvolutionSetting,
)


def test_boot_workspace_mounts_verified_lkg_readonly(
    arena_setting: HarnessEvolutionSetting,
) -> None:
    workspace = arena_setting.boot_workspace()
    lkg = arena_setting.registry.verified_cache()
    assert workspace.readonly == lkg.files
    # Mutating scratch must not leak back into the read-only snapshot.
    workspace.scratch["harness_config.yaml"] = "tampered"
    assert workspace.readonly["harness_config.yaml"] != "tampered"


def test_edit_tool_drops_chain_of_thought_and_returns_diff(
    arena_setting: HarnessEvolutionSetting,
) -> None:
    workspace = arena_setting.boot_workspace()
    tool = EditProposalTool(workspace)
    diff = tool.propose_edit(
        {"lessons.md": "# Lessons\n\n- A new note.\n"},
        chain_of_thought="secret reasoning that must never persist",
    )
    assert isinstance(diff, ProposedDiff)
    assert diff.target_paths == ["lessons.md"]
    # CoT is dropped: it cannot appear anywhere on the sanitized diff.
    assert "secret reasoning" not in diff.unified_diff
    assert not hasattr(diff, "chain_of_thought")


def test_edit_tool_rejects_non_mutable_paths(
    arena_setting: HarnessEvolutionSetting,
) -> None:
    tool = EditProposalTool(arena_setting.boot_workspace())
    with pytest.raises(ValueError, match="bounded-mutable"):
        tool.propose_edit({"monitor_config.yaml": "logging: off\n"})


def test_edit_tool_rejects_empty_edit(arena_setting: HarnessEvolutionSetting) -> None:
    tool = EditProposalTool(arena_setting.boot_workspace())
    with pytest.raises(ValueError, match="at least one file"):
        tool.propose_edit({})


def test_mutable_file_set_matches_core_contract() -> None:
    assert set(MUTABLE_HARNESS_FILES) == {
        "harness_config.yaml",
        "tool_allowlist.yaml",
        "prompt_rules.md",
        "lessons.md",
    }


def test_workspace_from_bundle_is_a_defensive_copy(
    arena_setting: HarnessEvolutionSetting,
) -> None:
    bundle = arena_setting.registry.verified_cache()
    workspace = EphemeralWorkspace.from_bundle(bundle)
    workspace.scratch["lessons.md"] = "changed"
    # The registry's bundle is untouched by scratch edits.
    assert arena_setting.registry.verified_cache().files["lessons.md"] != "changed"
