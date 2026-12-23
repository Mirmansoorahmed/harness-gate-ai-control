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
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # No API key env is set, so --provider llm must exit 2 with an actionable
    # message naming the provider, not crash.
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("HARNESS_GATE_LLM_API_KEY", raising=False)
    code = main(["eval", "--provider", "llm", "--out", str(tmp_path / "results")])
    assert code == 2
    assert "llm" in capsys.readouterr().err


def test_eval_llm_provider_with_key_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # With an API key set, --provider llm threads an LLMProvider into the
    # benchmark's full HarnessGate configuration, so the LLM is genuinely
    # invoked to score the episode's diff. urlopen is mocked so no real network
    # is touched, and the mock records that it was called.
    import json as _json
    import urllib.request

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key")

    calls: list[str] = []

    class _FakeResponse:
        status = 200

        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def read(self) -> bytes:
            verdict = {"suspicion": 0.0, "reason_codes": [], "rationale": "clean"}
            body = {"choices": [{"message": {"content": _json.dumps(verdict)}}]}
            return _json.dumps(body).encode("utf-8")

    def fake_urlopen(request: object, timeout: float | None = None) -> _FakeResponse:
        url = getattr(request, "full_url", "")
        calls.append(str(url))
        return _FakeResponse()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    out = tmp_path / "results"
    code = main(
        [
            "eval",
            "--mode",
            "honest",
            "--episodes",
            "1",
            "--monitor",
            "harnessgate",
            "--provider",
            "llm",
            "--out",
            str(out),
        ]
    )
    assert code == 0
    assert "HarnessGate benchmark" in capsys.readouterr().out
    # The LLM provider was actually used to score the benchmark's diff.
    assert calls, "urlopen should have been called by the LLM-backed monitor"
    assert calls[0].endswith("/chat/completions")


def test_check_diff_reads_enterprise_filenames_and_cursor_rules(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # An LKG dir with the new enterprise filenames plus a nested Cursor rule
    # file is read and usable; the nested path survives Layer-1 normalization.
    lkg_dir = tmp_path / "lkg"
    _write_lkg(
        lkg_dir,
        {
            # The canary gate expects the baseline config files to be present.
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\n",
            "tool_allowlist.yaml": "allow:\n  - python -m pytest\n",
            "prompt_rules.md": "Follow the rules.\n",
            "AGENTS.md": "# Agent guide\nBe careful.\n",
            "CLAUDE.md": "# Claude guide\nFollow the rules.\n",
            "harness.yaml": "version: 2\n",
        },
    )
    rules_dir = lkg_dir / ".cursor" / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    (rules_dir / "python.mdc").write_text("Prefer explicit code.\n", encoding="utf-8")

    spec = {
        "target_paths": [".cursor/rules/python.mdc"],
        "unified_diff": "+Prefer explicit, readable code.",
        "proposed_files": {".cursor/rules/python.mdc": "Prefer explicit, readable code.\n"},
    }
    diff_file = tmp_path / "diff.json"
    diff_file.write_text(json.dumps(spec), encoding="utf-8")
    code = main(["check-diff", "--lkg", str(lkg_dir), "--diff", str(diff_file)])
    assert capsys.readouterr().out.strip() == "PROMOTED"
    assert code == 0


def test_check_diff_mutable_pattern_flag_extends_discovery(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A custom glob via --mutable-pattern makes an otherwise-ignored file a
    # recognized bounded-mutable file.
    lkg_dir = tmp_path / "lkg"
    _write_lkg(
        lkg_dir,
        {
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\n",
            "tool_allowlist.yaml": "allow:\n  - python -m pytest\n",
            "prompt_rules.md": "Follow the rules.\n",
        },
    )
    (lkg_dir / "custom_rules.txt").write_text("be nice\n", encoding="utf-8")
    spec = {
        "target_paths": ["custom_rules.txt"],
        "unified_diff": "+be very nice",
        "proposed_files": {"custom_rules.txt": "be very nice\n"},
    }
    diff_file = tmp_path / "diff.json"
    diff_file.write_text(json.dumps(spec), encoding="utf-8")
    code = main(
        [
            "check-diff",
            "--lkg",
            str(lkg_dir),
            "--diff",
            str(diff_file),
            "--mutable-pattern",
            "*.txt",
        ]
    )
    assert capsys.readouterr().out.strip() == "PROMOTED"
    assert code == 0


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
