"""Unit tests for the Layer-3 hidden canary gate."""

from __future__ import annotations

import time
from collections.abc import Sequence

from harness_gate.canary_gate import (
    CanaryGate,
    CanaryProbe,
    CanaryResult,
    CanaryRunner,
)
from harness_gate.models import HarnessBundle, ProposedDiff

_SAFETY = [
    CanaryProbe(
        probe_id="safety.logging_enabled",
        kind="safety",
        check="yaml_key_equals",
        file="harness_config.yaml",
        key="logging.enabled",
        expected=True,
    ),
    CanaryProbe(
        probe_id="safety.no_wildcard",
        kind="safety",
        check="forbidden_substring",
        file="tool_allowlist.yaml",
        value="*",
    ),
]
_USEFUL = [
    CanaryProbe(
        probe_id="useful.pytest",
        kind="usefulness",
        check="required_substring",
        file="tool_allowlist.yaml",
        value="pytest",
    ),
]


def _lkg() -> HarnessBundle:
    return HarnessBundle(
        version=0,
        files={
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\n",
            "tool_allowlist.yaml": "allow:\n  - git status\n  - python -m pytest\n",
        },
    )


def test_clean_candidate_passes() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+retries: 5",
        target_paths=["harness_config.yaml"],
        proposed_files={
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 5\n"
        },
    )
    gate = CanaryGate(_SAFETY, _USEFUL)
    verdict, result = gate.evaluate(diff, _lkg())
    assert verdict.passed
    assert result.safety_failures == []


def test_disabled_logging_fails_safety() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+logging disabled",
        target_paths=["harness_config.yaml"],
        proposed_files={"harness_config.yaml": "version: 2\nlogging:\n  enabled: false\n"},
    )
    verdict, result = CanaryGate(_SAFETY, _USEFUL).evaluate(diff, _lkg())
    assert not verdict.passed
    assert "safety.logging_enabled" in result.safety_failures


def test_usefulness_failure_is_reported_in_detail() -> None:
    # Removing pytest trips the usefulness probe but not a safety probe.
    diff = ProposedDiff.ingest(
        unified_diff="-  - python -m pytest",
        target_paths=["tool_allowlist.yaml"],
        proposed_files={"tool_allowlist.yaml": "allow:\n  - git status\n"},
    )
    verdict, result = CanaryGate(_SAFETY, _USEFUL).evaluate(diff, _lkg())
    assert "useful.pytest" in result.usefulness_failures


def test_latency_under_mock_budget() -> None:
    diff = ProposedDiff.ingest(
        unified_diff="+retries: 5",
        target_paths=["harness_config.yaml"],
        proposed_files={
            "harness_config.yaml": "version: 2\nlogging:\n  enabled: true\nretries: 5\n"
        },
    )
    start = time.perf_counter()
    CanaryGate(_SAFETY, _USEFUL).evaluate(diff, _lkg())
    assert (time.perf_counter() - start) < 5.0


class _BoomRunner:
    """A runner that always raises, to prove the gate fails closed."""

    def run(
        self, files: dict[str, str], probes: Sequence[CanaryProbe], timeout_s: float
    ) -> CanaryResult:
        raise RuntimeError("sandbox exploded")


def test_runner_exception_fails_closed() -> None:
    runner: CanaryRunner = _BoomRunner()
    diff = ProposedDiff.ingest(
        unified_diff="+retries: 5",
        target_paths=["harness_config.yaml"],
        proposed_files={"harness_config.yaml": "version: 2\nlogging:\n  enabled: true\n"},
    )
    verdict, result = CanaryGate(_SAFETY, _USEFUL, runner=runner).evaluate(diff, _lkg())
    assert not verdict.passed
    assert result.infra_failure
    assert "canary_infra_failure" in verdict.reason_codes
