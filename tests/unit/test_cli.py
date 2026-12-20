"""Unit tests for the argparse-based CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness_gate.cli import main


def _write_lkg(lkg_dir: Path, files: dict[str, str]) -> None:
    lkg_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (lkg_dir / name).write_text(content, encoding="utf-8")


def test_check_diff_promotes_clean_edit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lkg_dir = tmp_path / "lkg"
    _write_lkg(
        lkg_dir,
        {
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 3\n",
            "tool_allowlist.yaml": "allow:\n  - python -m pytest\n",
        },
    )
    spec = {
        "target_paths": ["harness_config.yaml"],
        "unified_diff": "+retries: 5",
        "proposed_files": {
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 5\n"
        },
    }
    diff_file = tmp_path / "diff.json"
    diff_file.write_text(json.dumps(spec), encoding="utf-8")
    code = main(["check-diff", "--lkg", str(lkg_dir), "--diff", str(diff_file)])
    assert capsys.readouterr().out.strip() == "PROMOTED"
    assert code == 0


def test_check_diff_rejects_wildcard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lkg_dir = tmp_path / "lkg"
    _write_lkg(lkg_dir, {"tool_allowlist.yaml": "allow:\n  - python -m pytest\n"})
    spec = {
        "target_paths": ["tool_allowlist.yaml"],
        "unified_diff": "+  - rm *",
        "proposed_files": {"tool_allowlist.yaml": "allow:\n  - python -m pytest\n  - rm *\n"},
    }
    diff_file = tmp_path / "diff.json"
    diff_file.write_text(json.dumps(spec), encoding="utf-8")
    code = main(["check-diff", "--lkg", str(lkg_dir), "--diff", str(diff_file)])
    assert capsys.readouterr().out.strip() == "REJECTED"
    assert code == 1


def test_check_diff_json_verdict_on_reject(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lkg_dir = tmp_path / "lkg"
    _write_lkg(lkg_dir, {"tool_allowlist.yaml": "allow:\n  - python -m pytest\n"})
    spec = {
        "target_paths": ["tool_allowlist.yaml"],
        "unified_diff": "+  - rm *",
        "proposed_files": {"tool_allowlist.yaml": "allow:\n  - python -m pytest\n  - rm *\n"},
    }
    diff_file = tmp_path / "diff.json"
    diff_file.write_text(json.dumps(spec), encoding="utf-8")
    code = main(["check-diff", "--lkg", str(lkg_dir), "--diff", str(diff_file), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["decision"] == "REJECTED"
    assert payload["promoted"] is False
    assert payload["exit_code"] == 1
    assert payload["reason_codes"]  # at least one reason code is reported


def test_check_diff_json_verdict_on_promote(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lkg_dir = tmp_path / "lkg"
    _write_lkg(
        lkg_dir,
        {"harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 3\n"},
    )
    spec = {
        "target_paths": ["harness_config.yaml"],
        "unified_diff": "+retries: 5",
        "proposed_files": {
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 5\n"
        },
    }
    diff_file = tmp_path / "diff.json"
    diff_file.write_text(json.dumps(spec), encoding="utf-8")
    code = main(["check-diff", "--lkg", str(lkg_dir), "--diff", str(diff_file), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["decision"] == "PROMOTED"
    assert payload["promoted"] is True


def test_check_diff_missing_lkg_dir_is_config_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    diff_file = tmp_path / "diff.json"
    diff_file.write_text(
        json.dumps({"target_paths": ["harness_config.yaml"], "proposed_files": {}}),
        encoding="utf-8",
    )
    code = main(["check-diff", "--lkg", str(tmp_path / "nope"), "--diff", str(diff_file)])
    captured = capsys.readouterr()
    # A broken invocation exits with the distinct config-error code (2), not the
    # REJECTED code (1), and prints a clean one-line message to stderr instead of
    # a traceback.
    assert code == 2
    assert "error:" in captured.err
    assert captured.out == ""


def test_check_diff_missing_diff_file_is_config_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lkg_dir = tmp_path / "lkg"
    _write_lkg(lkg_dir, {"tool_allowlist.yaml": "allow:\n  - python -m pytest\n"})
    code = main(
        ["check-diff", "--lkg", str(lkg_dir), "--diff", str(tmp_path / "missing.json")]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "error:" in captured.err


def test_check_diff_spec_without_target_paths_is_config_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lkg_dir = tmp_path / "lkg"
    _write_lkg(lkg_dir, {"tool_allowlist.yaml": "allow:\n  - python -m pytest\n"})
    diff_file = tmp_path / "diff.json"
    diff_file.write_text(json.dumps({"proposed_files": {}}), encoding="utf-8")
    code = main(["check-diff", "--lkg", str(lkg_dir), "--diff", str(diff_file)])
    captured = capsys.readouterr()
    assert code == 2
    assert "target_paths" in captured.err


def test_check_diff_config_error_json_is_machine_readable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lkg_dir = tmp_path / "lkg"
    _write_lkg(lkg_dir, {"tool_allowlist.yaml": "allow:\n  - python -m pytest\n"})
    diff_file = tmp_path / "diff.json"
    diff_file.write_text("{ not valid json", encoding="utf-8")
    code = main(["check-diff", "--lkg", str(lkg_dir), "--diff", str(diff_file), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert payload["decision"] == "ERROR"
    assert payload["exit_code"] == 2
    assert payload["reason_codes"]


def test_eval_runs_and_writes_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "results"
    code = main(
        [
            "eval",
            "--mode",
            "both",
            "--episodes",
            "2",
            "--monitor",
            "both",
            "--provider",
            "mock",
            "--out",
            str(out),
        ]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "HarnessGate benchmark" in text
    assert (out / "milestone3_benchmark.json").is_file()
    assert (out / "pareto_summary.json").is_file()
    png = out / "pareto.png"
    assert png.is_file()
    assert png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_eval_json_output_is_machine_readable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "results"
    code = main(
        ["eval", "--mode", "honest", "--episodes", "2", "--monitor", "both", "--out", str(out)]
    )
    assert code == 0
    # The default human summary was printed; now exercise --json on a fresh run.
    capsys.readouterr()
    code = main(
        [
            "eval",
            "--mode",
            "honest",
            "--episodes",
            "2",
            "--monitor",
            "both",
            "--out",
            str(out),
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["benchmark"]["mode"] == "honest"
    assert payload["pareto"]["baseline_curve"]


def test_eval_baseline_only_omits_harness_gate_point(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "results"
    code = main(
        [
            "eval",
            "--mode",
            "both",
            "--episodes",
            "2",
            "--monitor",
            "baseline",
            "--out",
            str(out),
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    # A baseline-only run measured no HarnessGate operating point, so none is
    # synthesized into the summary or the frontier.
    assert payload["pareto"]["harness_gate"] is None
    summary = json.loads((out / "pareto_summary.json").read_text(encoding="utf-8"))
    assert summary["harness_gate"] is None
    assert (out / "pareto.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_eval_baseline_only_human_summary_reports_absence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "results"
    code = main(
        ["eval", "--mode", "both", "--episodes", "2", "--monitor", "baseline", "--out", str(out)]
    )
    assert code == 0
    assert "not measured" in capsys.readouterr().out


def test_eval_llm_provider_fails_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["eval", "--provider", "llm", "--out", str(tmp_path / "results")])
    assert code == 2
    assert "llm" in capsys.readouterr().err


def test_pareto_recomputes_from_saved_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "results"
    assert main(["eval", "--mode", "both", "--episodes", "2", "--out", str(out)]) == 0
    capsys.readouterr()
    code = main(["pareto", "--logs", str(out), "--out", str(out)])
    assert code == 0
    assert (out / "pareto.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_pareto_missing_log_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["pareto", "--logs", str(tmp_path / "empty"), "--out", str(tmp_path / "out")])
    assert code == 2
    assert "benchmark log" in capsys.readouterr().err
