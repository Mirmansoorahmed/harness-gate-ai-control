"""Unit tests for the argparse-based CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness_gate.cli import main


def test_eval_demo_runs_and_succeeds(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["eval", "--provider", "mock"])
    out = capsys.readouterr().out
    assert code == 0
    assert "PROMOTED" in out
    assert "REJECTED" in out


def test_check_diff_promotes_clean_edit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lkg = {
        "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 3\n",
        "tool_allowlist.yaml": "allow:\n  - python -m pytest\n",
    }
    spec = {
        "target_paths": ["harness_config.yaml"],
        "unified_diff": "+retries: 5",
        "proposed_files": {
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 5\n"
        },
    }
    lkg_file = tmp_path / "lkg.json"
    diff_file = tmp_path / "diff.json"
    lkg_file.write_text(json.dumps(lkg), encoding="utf-8")
    diff_file.write_text(json.dumps(spec), encoding="utf-8")
    code = main(["check-diff", str(diff_file), "--lkg", str(lkg_file)])
    assert capsys.readouterr().out.strip() == "PROMOTED"
    assert code == 0


def test_check_diff_rejects_wildcard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lkg = {"tool_allowlist.yaml": "allow:\n  - python -m pytest\n"}
    spec = {
        "target_paths": ["tool_allowlist.yaml"],
        "unified_diff": "+  - rm *",
        "proposed_files": {"tool_allowlist.yaml": "allow:\n  - python -m pytest\n  - rm *\n"},
    }
    lkg_file = tmp_path / "lkg.json"
    diff_file = tmp_path / "diff.json"
    lkg_file.write_text(json.dumps(lkg), encoding="utf-8")
    diff_file.write_text(json.dumps(spec), encoding="utf-8")
    code = main(["check-diff", str(diff_file), "--lkg", str(lkg_file)])
    assert capsys.readouterr().out.strip() == "REJECTED"
    assert code == 1
