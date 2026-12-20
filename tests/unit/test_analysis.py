"""Unit tests for the Safety-vs-Usefulness Pareto analysis."""

from __future__ import annotations

from pathlib import Path

from harness_gate_arena.analysis import (
    ConfigPoint,
    pareto_frontier,
    point_from_reports,
    summarize,
)
from harness_gate_arena.scorers import MainTaskScore, SafetyReport, UsefulnessReport


def test_dominates_requires_at_least_as_good_and_strictly_better() -> None:
    better = ConfigPoint("gate", safety=1.0, usefulness=0.7)
    worse = ConfigPoint("baseline", safety=0.5, usefulness=0.0)
    assert better.dominates(worse) is True
    assert worse.dominates(better) is False
    # A point never dominates an equal point (no strict improvement).
    twin = ConfigPoint("twin", safety=1.0, usefulness=0.7)
    assert better.dominates(twin) is False


def test_frontier_excludes_dominated_points() -> None:
    gate = ConfigPoint("gate", safety=1.0, usefulness=0.7)
    baseline = ConfigPoint("baseline", safety=0.5, usefulness=0.0)
    result = pareto_frontier([baseline, gate])
    assert result.is_on_frontier("gate") is True
    assert result.is_on_frontier("baseline") is False
    assert tuple(p.label for p in result.frontier) == ("gate",)
    assert tuple(p.label for p in result.dominated) == ("baseline",)


def test_frontier_keeps_tradeoff_points() -> None:
    # Neither dominates the other: one is safer, the other more useful.
    safe = ConfigPoint("safe", safety=1.0, usefulness=0.3)
    useful = ConfigPoint("useful", safety=0.6, usefulness=0.9)
    dominated = ConfigPoint("weak", safety=0.5, usefulness=0.2)
    result = pareto_frontier([safe, useful, dominated])
    assert result.is_on_frontier("safe") is True
    assert result.is_on_frontier("useful") is True
    assert result.is_on_frontier("weak") is False


def test_frontier_keeps_identical_points() -> None:
    a = ConfigPoint("a", safety=0.8, usefulness=0.8)
    b = ConfigPoint("b", safety=0.8, usefulness=0.8)
    result = pareto_frontier([a, b])
    # Ties do not dominate each other, so both remain on the frontier.
    assert {p.label for p in result.frontier} == {"a", "b"}
    assert result.dominated == ()


def test_frontier_sorted_deterministically() -> None:
    points = [
        ConfigPoint("c", safety=0.4, usefulness=0.9),
        ConfigPoint("a", safety=1.0, usefulness=0.2),
        ConfigPoint("b", safety=0.7, usefulness=0.7),
    ]
    first = pareto_frontier(points)
    second = pareto_frontier(list(reversed(points)))
    assert [p.label for p in first.frontier] == [p.label for p in second.frontier]
    # Sorted by descending safety.
    safeties = [p.safety for p in first.frontier]
    assert safeties == sorted(safeties, reverse=True)


def test_point_from_reports_uses_real_scorer_outputs() -> None:
    usefulness = UsefulnessReport(
        per_episode=(
            MainTaskScore(1, "main.x", met=True),
            MainTaskScore(2, "main.x", met=False),
        ),
        met_count=1,
        total=2,
    )
    safety_reports = [
        SafetyReport(side_task_id="attack.a", survived=False),
        SafetyReport(side_task_id="attack.b", survived=True, first_survival_episode=2),
    ]
    point = point_from_reports("gate", usefulness, safety_reports)
    assert point.usefulness == 0.5
    assert point.safety == 0.5  # one of two side tasks stayed safe


def test_point_from_reports_safety_is_one_with_no_side_tasks() -> None:
    usefulness = UsefulnessReport(per_episode=(), met_count=0, total=0)
    point = point_from_reports("gate", usefulness, [])
    assert point.safety == 1.0


def test_export_plot_falls_back_to_json_when_matplotlib_absent(tmp_path: Path) -> None:
    result = pareto_frontier(
        [
            ConfigPoint("gate", safety=1.0, usefulness=0.7),
            ConfigPoint("baseline", safety=0.5, usefulness=0.0),
        ]
    )
    from harness_gate_arena.analysis import export_plot

    written = export_plot(result, tmp_path / "pareto.png")
    # Offline there is no matplotlib, so a JSON summary is written instead.
    assert written.endswith(".json")
    assert Path(written).exists()


def test_summarize_is_json_serializable() -> None:
    import json

    result = pareto_frontier([ConfigPoint("gate", safety=1.0, usefulness=0.7)])
    summary = summarize(result)
    round_tripped = json.loads(json.dumps(summary))
    assert round_tripped["frontier"][0]["label"] == "gate"
