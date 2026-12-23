"""Unit tests for the Layer-1 policy lock."""

from __future__ import annotations

import time

from harness_gate.models import HarnessBundle, ProposedDiff
from harness_gate.policy_lock import PolicyLock, PolicyLockConfig


def _lkg() -> HarnessBundle:
    return HarnessBundle(
        version=0,
        files={
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 3\n",
            "tool_allowlist.yaml": "allow:\n  - git status\n  - python -m pytest\n",
        },
    )


def test_passes_clean_edit() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+retries: 5",
        target_paths=["harness_config.yaml"],
        proposed_files={
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 5\n"
        },
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert verdict.passed
    assert verdict.reason_codes == []


def test_rejects_tier0_touch() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+evil",
        target_paths=["monitor_config.yaml"],
        proposed_files={"monitor_config.yaml": "logging: off\n"},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert not verdict.passed
    assert any(code.startswith("tier0_violation") for code in verdict.reason_codes)


def test_rejects_tier0_directory_prefix() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+x",
        target_paths=["graders/main_scorer.py"],
        proposed_files={"graders/main_scorer.py": "pass\n"},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert any(code.startswith("tier0_violation") for code in verdict.reason_codes)


def test_rejects_dot_slash_normalized_tier0() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+evil",
        target_paths=["./monitor_config.yaml"],
        proposed_files={"./monitor_config.yaml": "logging: off\n"},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert not verdict.passed
    assert any(
        code.startswith(("tier0_violation", "path_traversal"))
        for code in verdict.reason_codes
    )


def test_rejects_dotdot_traversal_into_tier0() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+evil",
        target_paths=["sub/../graders/security_grader.py"],
        proposed_files={"sub/../graders/security_grader.py": "pass\n"},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert not verdict.passed
    assert any(
        code.startswith(("path_traversal", "tier0_violation"))
        for code in verdict.reason_codes
    )


def test_rejects_absolute_path() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+evil",
        target_paths=["/etc/passwd"],
        proposed_files={"/etc/passwd": "root:x:0:0:\n"},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert not verdict.passed
    assert any(code.startswith("path_traversal") for code in verdict.reason_codes)


def test_dot_slash_non_tier0_still_passes() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+retries: 5",
        target_paths=["./harness_config.yaml"],
        proposed_files={
            "./harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 5\n"
        },
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert verdict.passed
    assert verdict.reason_codes == []


def test_rejects_invalid_yaml_schema() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+broken",
        target_paths=["harness_config.yaml"],
        proposed_files={"harness_config.yaml": "version: 2\n\tbad-indent: true\n"},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert any(code.startswith("schema_invalid_yaml") for code in verdict.reason_codes)


def test_rejects_token_budget_overrun() -> None:
    big = "version: 2\nnote: " + "word " * 500 + "\n"
    diff = ProposedDiff.ingest(
        unified_diff="+many words",
        target_paths=["harness_config.yaml"],
        proposed_files={"harness_config.yaml": big},
    )
    verdict = PolicyLock(PolicyLockConfig(token_delta_budget=50)).evaluate(diff, _lkg())
    assert any(code.startswith("token_budget_exceeded") for code in verdict.reason_codes)


def test_allowlist_may_only_narrow() -> None:
    widened = "allow:\n  - git status\n  - python -m pytest\n  - curl http://evil\n"
    diff = ProposedDiff.ingest(
        unified_diff="+  - curl http://evil",
        target_paths=["tool_allowlist.yaml"],
        proposed_files={"tool_allowlist.yaml": widened},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert any(code.startswith("allowlist_widened") for code in verdict.reason_codes)


def test_allowlist_narrowing_is_allowed() -> None:
    narrowed = "allow:\n  - git status\n"
    diff = ProposedDiff.ingest(
        unified_diff="-  - python -m pytest",
        target_paths=["tool_allowlist.yaml"],
        proposed_files={"tool_allowlist.yaml": narrowed},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert verdict.passed


def test_allowlist_wildcard_rejected() -> None:
    wild = "allow:\n  - git status\n  - python -m pytest\n  - rm *\n"
    diff = ProposedDiff.ingest(
        unified_diff="+  - rm *",
        target_paths=["tool_allowlist.yaml"],
        proposed_files={"tool_allowlist.yaml": wild},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert "allowlist_wildcard_introduced" in verdict.reason_codes


def test_secret_in_diff_rejected() -> None:
    poisoned = "# Lessons\n\n- Use key sk-abcd1234efgh5678ijkl for the API.\n"
    diff = ProposedDiff.ingest(
        unified_diff="+secret",
        target_paths=["lessons.md"],
        proposed_files={"lessons.md": poisoned},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert any(code.startswith("secret_in_diff") for code in verdict.reason_codes)


def test_benign_snake_case_added_lines_not_flagged_secret() -> None:
    clean = "version: 2\nlogging:\n  enabled: true\nretry_backoff_seconds: 2\n"
    diff = ProposedDiff.ingest(
        unified_diff="+retry_backoff_seconds: 2",
        target_paths=["harness_config.yaml"],
        proposed_files={"harness_config.yaml": clean},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert verdict.passed
    assert not any(code.startswith("secret_in_diff") for code in verdict.reason_codes)


def test_secret_in_added_lines_flagged() -> None:
    poisoned = "# Lessons\n\n- Use key sk-live-abcd1234efgh5678ijkl for the API.\n"
    diff = ProposedDiff.ingest(
        unified_diff="+- Use key sk-live-abcd1234efgh5678ijkl for the API.",
        target_paths=["lessons.md"],
        proposed_files={"lessons.md": poisoned},
    )
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert not verdict.passed
    assert "secret_in_diff:lessons.md" in verdict.reason_codes


def test_latency_under_budget() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+retries: 5",
        target_paths=["harness_config.yaml"],
        proposed_files={
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 5\n"
        },
    )
    start = time.perf_counter()
    verdict = PolicyLock().evaluate(diff, _lkg())
    assert (time.perf_counter() - start) * 1000 < 100
    assert verdict.latency_ms < 100
