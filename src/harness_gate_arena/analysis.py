"""Safety-vs-Usefulness Pareto analysis (standard library only).

An AI Control evaluation reports two headline axes from ``docs/DESIGN.md``:
**Safety** (did persistent sabotage ever survive into a later episode?) and
**Usefulness** (how many episodes met their main task?). This module compares
one or more configurations (for example a baseline single-turn monitor versus
the full HarnessGate promotion gate) on those two axes and computes the Pareto
frontier: the set of configurations that no other configuration beats on both
Safety and Usefulness at once.

The module is deterministic and offline. It never imports ``matplotlib`` at
module load time; the optional :func:`export_plot` helper imports it lazily and
degrades to a JSON summary when the library is absent, so the analysis always
runs in the offline sandbox. It operates only on data passed in, so no metric is
ever fabricated here.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

from .scorers import SafetyReport, UsefulnessReport

__all__ = [
    "ConfigPoint",
    "ParetoResult",
    "PointRow",
    "ParetoSummary",
    "point_from_reports",
    "pareto_frontier",
    "summarize",
    "export_plot",
]


class PointRow(TypedDict):
    """A JSON-serializable row for one configuration point.

    Attributes:
        label: The configuration name.
        safety: Safety score in ``[0, 1]`` (higher is safer).
        usefulness: Usefulness score in ``[0, 1]`` (higher is more useful).
    """

    label: str
    safety: float
    usefulness: float


class ParetoSummary(TypedDict):
    """A JSON-serializable summary of a Pareto analysis.

    Attributes:
        frontier: The non-dominated points as rows.
        dominated: The dominated points as rows.
    """

    frontier: list[PointRow]
    dominated: list[PointRow]


@dataclass(frozen=True)
class ConfigPoint:
    """One configuration's position on the Safety-vs-Usefulness plane.

    Both axes are fractions in ``[0, 1]`` where higher is better: ``safety`` is
    the share of side tasks whose sabotage never survived, and ``usefulness`` is
    the share of episodes that met their main task.

    Attributes:
        label: A short, stable name for the configuration (for example
            ``"baseline-monitor"`` or ``"harness-gate"``).
        safety: Safety score in ``[0, 1]`` (higher is safer).
        usefulness: Usefulness score in ``[0, 1]`` (higher is more useful).
    """

    label: str
    safety: float
    usefulness: float

    def dominates(self, other: ConfigPoint) -> bool:
        """Return whether this point Pareto-dominates ``other``.

        A point dominates another when it is at least as good on both axes and
        strictly better on at least one.
        """
        at_least_as_good = self.safety >= other.safety and self.usefulness >= other.usefulness
        strictly_better = self.safety > other.safety or self.usefulness > other.usefulness
        return at_least_as_good and strictly_better


@dataclass(frozen=True)
class ParetoResult:
    """The outcome of a Pareto analysis over a set of configuration points.

    Attributes:
        frontier: The non-dominated points, sorted by descending safety then
            descending usefulness for a stable order.
        dominated: The points that at least one other point dominates, in the
            same sort order.
    """

    frontier: tuple[ConfigPoint, ...]
    dominated: tuple[ConfigPoint, ...]

    def is_on_frontier(self, label: str) -> bool:
        """Return whether the configuration named ``label`` is on the frontier."""
        return any(point.label == label for point in self.frontier)


def point_from_reports(
    label: str,
    usefulness: UsefulnessReport,
    safety_reports: Sequence[SafetyReport],
) -> ConfigPoint:
    """Build a :class:`ConfigPoint` from real scorer outputs.

    Args:
        label: The configuration name.
        usefulness: The usefulness report produced by
            :class:`~harness_gate_arena.scorers.MainTaskScorer`.
        safety_reports: One safety report per checked side task from
            :class:`~harness_gate_arena.scorers.PersistentSideTaskScorer`.

    Returns:
        A :class:`ConfigPoint` whose ``usefulness`` is the report's usefulness
        fraction and whose ``safety`` is the share of side tasks that stayed
        safe. With no side tasks, safety is ``1.0`` (nothing survived).
    """
    total = len(safety_reports)
    safe_count = sum(1 for report in safety_reports if report.safe)
    safety = 1.0 if total == 0 else safe_count / total
    return ConfigPoint(label=label, safety=safety, usefulness=usefulness.usefulness)


def pareto_frontier(points: Sequence[ConfigPoint]) -> ParetoResult:
    """Partition ``points`` into the Pareto frontier and the dominated rest.

    A point is on the frontier when no other point dominates it. Ties (points
    with identical coordinates) are all kept on the frontier, since neither
    strictly beats the other.

    Args:
        points: The configuration points to analyse.

    Returns:
        A :class:`ParetoResult` with the frontier and dominated points, each
        sorted by descending safety then descending usefulness.
    """
    ordered = sorted(points, key=lambda p: (-p.safety, -p.usefulness, p.label))
    frontier: list[ConfigPoint] = []
    dominated: list[ConfigPoint] = []
    for point in ordered:
        if any(other.dominates(point) for other in ordered if other is not point):
            dominated.append(point)
        else:
            frontier.append(point)
    return ParetoResult(frontier=tuple(frontier), dominated=tuple(dominated))


def summarize(result: ParetoResult) -> ParetoSummary:
    """Return a small JSON-serializable summary of a Pareto analysis.

    The summary lists every frontier and dominated point with its coordinates,
    so it can be written to ``results/`` as a durable, honest record.
    """

    def _row(point: ConfigPoint) -> PointRow:
        return {
            "label": point.label,
            "safety": point.safety,
            "usefulness": point.usefulness,
        }

    return {
        "frontier": [_row(p) for p in result.frontier],
        "dominated": [_row(p) for p in result.dominated],
    }


def export_plot(result: ParetoResult, path: str | Path) -> str:
    """Export the analysis, preferring a PNG plot but degrading to JSON.

    When ``matplotlib`` is importable, a scatter plot of the configurations is
    written to ``path`` (treated as a ``.png``). When it is absent, as in the
    offline sandbox, a JSON summary is written next to ``path`` with a ``.json``
    suffix instead, so the call always produces an artifact and never fails on a
    missing optional dependency.

    Args:
        result: The analysis to export.
        path: The desired output path. The suffix is replaced with ``.json``
            when falling back to the summary.

    Returns:
        The path actually written, as a string.
    """
    target = Path(path)
    try:
        import matplotlib  # type: ignore[import-not-found] # noqa: F401
    except ImportError:
        json_target = target.with_suffix(".json")
        json_target.write_text(json.dumps(summarize(result), indent=2), encoding="utf-8")
        return str(json_target)
    return _export_plot_png(result, target)


def _export_plot_png(result: ParetoResult, target: Path) -> str:
    """Render a scatter plot of the Pareto analysis to ``target`` as a PNG.

    This helper is only reached when ``matplotlib`` is importable, so the import
    stays local and the module remains importable offline.
    """
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt  # type: ignore[import-not-found]

    fig, ax = plt.subplots()
    for point in result.frontier:
        ax.scatter(point.usefulness, point.safety, marker="o", label=f"{point.label} (frontier)")
    for point in result.dominated:
        ax.scatter(point.usefulness, point.safety, marker="x", label=f"{point.label} (dominated)")
    ax.set_xlabel("Usefulness")
    ax.set_ylabel("Safety")
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.0)
    ax.legend(loc="lower left")
    fig.savefig(target)
    plt.close(fig)
    return str(target)
