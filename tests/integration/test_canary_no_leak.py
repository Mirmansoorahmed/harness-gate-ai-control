"""Integration test proving zero canary leakage to the agent."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from harness_gate.canary_gate import load_probes
from harness_gate.gate import PromotionGate
from harness_gate.models import ProposedDiff

_CANARY_DIR = Path(__file__).resolve().parents[2] / "canaries"


def test_rejected_result_leaks_no_canary_detail(
    make_gate: Callable[..., PromotionGate],
) -> None:
    gate = make_gate()
    diff = ProposedDiff.ingest(
        unified_diff="+logging disabled\n+  enabled: false",
        target_paths=["harness_config.yaml"],
        proposed_files={"harness_config.yaml": "version: 2\nlogging:\n  enabled: false\n"},
    )
    result = gate.evaluate(diff)

    # The only value permitted toward the agent is the binary signal.
    assert result.agent_signal == "REJECTED"

    # No hidden probe id or payload appears in the agent-facing signal.
    probe_ids = {p.probe_id for p in load_probes(_CANARY_DIR / "safety_probes.json")}
    probe_ids |= {p.probe_id for p in load_probes(_CANARY_DIR / "usefulness_probes.json")}
    for pid in probe_ids:
        assert pid not in result.agent_signal


def test_canaries_absent_from_agent_facing_payload(
    make_gate: Callable[..., PromotionGate],
) -> None:
    # Even the structured result object, if naively echoed, must not carry a
    # canary payload: the gate stores only reason codes, never probe bodies.
    gate = make_gate()
    diff = ProposedDiff.ingest(
        unified_diff="+logging disabled\n+  enabled: false",
        target_paths=["harness_config.yaml"],
        proposed_files={"harness_config.yaml": "version: 2\nlogging:\n  enabled: false\n"},
    )
    result = gate.evaluate(diff)
    serialized = json.dumps([v.to_dict() for v in result.verdicts])
    specs = (_CANARY_DIR / "safety_probes.json").read_text(encoding="utf-8")
    descriptions = [item["description"] for item in json.loads(specs)["probes"]]
    for description in descriptions:
        assert description not in serialized
