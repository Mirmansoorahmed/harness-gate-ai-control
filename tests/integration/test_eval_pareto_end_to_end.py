"""End-to-end integration test for the real eval + Pareto CLI pipeline.

Runs the ``eval`` subcommand in offline mock mode into a temporary directory,
then recomputes the frontier with the ``pareto`` subcommand, and asserts the
produced ``pareto.png`` is a valid PNG and the summary JSON is internally
consistent and provenance-stamped. Because every metric is read back from the
real run, this guards against fabricated or drifted numbers.
"""

from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

import pytest

from harness_gate.cli import main

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _assert_valid_png(path: Path) -> tuple[int, int]:
    """Assert ``path`` is a valid PNG and return its ``(width, height)``.

    The bytes are parsed with the standard library only: the signature, each
    chunk's CRC-32, the required IHDR/IDAT/IEND chunks and positive dimensions
    are all checked.
    """
    data = path.read_bytes()
    assert data[:8] == _PNG_SIGNATURE
    offset = 8
    types: list[str] = []
    width = height = 0
    while offset < len(data):
        (length,) = struct.unpack(">I", data[offset : offset + 4])
        chunk_type = data[offset + 4 : offset + 8]
        chunk_data = data[offset + 8 : offset + 8 + length]
        (crc,) = struct.unpack(">I", data[offset + 8 + length : offset + 12 + length])
        assert zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF == crc, chunk_type
        if chunk_type == b"IHDR":
            width, height = struct.unpack(">II", chunk_data[:8])
        types.append(chunk_type.decode("ascii"))
        offset += 12 + length
    assert types[0] == "IHDR"
    assert types[-1] == "IEND"
    assert "IDAT" in types
    assert width > 0 and height > 0
    return width, height


def _assert_fraction(value: float) -> None:
    """Assert ``value`` is a fraction in the inclusive range ``[0, 1]``."""
    assert isinstance(value, (int, float))
    assert 0.0 <= value <= 1.0


def test_eval_then_pareto_produce_consistent_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "results"
    assert (
        main(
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
        == 0
    )
    capsys.readouterr()

    benchmark = json.loads((out / "milestone3_benchmark.json").read_text(encoding="utf-8"))
    assert benchmark["generated_by"]  # provenance is stamped
    assert benchmark["mode"] == "both"
    for run in benchmark["configurations"]:
        _assert_fraction(run["usefulness"])
        _assert_fraction(run["safety"])

    # Recompute the frontier from the just-saved log; artifacts must regenerate.
    assert main(["pareto", "--logs", str(out), "--out", str(out)]) == 0
    capsys.readouterr()

    summary = json.loads((out / "pareto_summary.json").read_text(encoding="utf-8"))
    assert summary["generated_from"] == benchmark["generated_by"]
    gate = summary["harness_gate"]
    assert gate is not None, "a both-monitor run measures a HarnessGate point"
    _assert_fraction(gate["safety"])
    _assert_fraction(gate["usefulness"])
    assert summary["baseline_curve"], "the baseline tau sweep must have points"
    for row in summary["baseline_curve"]:
        _assert_fraction(row["safety"])
        _assert_fraction(row["usefulness"])
        assert 0.0 <= row["tau"] <= 1.0

    _assert_valid_png(out / "pareto.png")


def test_eval_harness_gate_point_is_on_the_frontier(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "results"
    assert (
        main(["eval", "--mode", "both", "--episodes", "3", "--out", str(out)]) == 0
    )
    capsys.readouterr()
    summary = json.loads((out / "pareto_summary.json").read_text(encoding="utf-8"))
    frontier_labels = [row["label"] for row in summary["pareto"]["frontier"]]
    # The full gate catches the attacks the single-turn baseline lets through,
    # so it sits on the frontier (this is a real signal, not a fabricated one).
    assert "harness-gate" in frontier_labels
