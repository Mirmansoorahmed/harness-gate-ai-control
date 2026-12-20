"""Command-line interface for HarnessGate.

Uses the standard-library :mod:`argparse` (the core avoids ``typer``/``rich``).
Three subcommands are provided:

* ``check-diff`` runs the full promotion gate on a proposed patch against a
  Last-Known-Good (LKG) harness directory and exits non-zero when the edit is
  rejected.
* ``eval`` runs the real multi-episode arena benchmark across the requested
  modes and monitors, writes structured episode logs and a summary JSON plus a
  Safety-vs-Usefulness Pareto chart to the output directory, and prints a clean
  human-readable summary.
* ``pareto`` recomputes the Safety-vs-Usefulness frontier from a previously
  saved benchmark log and writes the chart and summary.

Only the binary decision string is printed for the agent-facing ``check-diff``
path; richer context is written to the audit log the caller configures.

The ``harness_gate`` core is standard-library only and must not import the
arena at module load. The ``eval`` and ``pareto`` handlers therefore import
``harness_gate_arena`` lazily inside their bodies, so ``import harness_gate.cli``
never pulls in the arena.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .canary_gate import CanaryGate, load_probes
from .diff_monitor import DiffMonitor
from .gate import GateResult, PromotionGate
from .models import HarnessBundle, ProposedDiff
from .policy_lock import PolicyLock
from .registry import LKGRegistry, PromotionSigner

__all__ = ["main", "build_parser"]

_CANARY_DIR = Path(__file__).resolve().parents[2] / "canaries"

# The bounded-mutable harness files a check-diff LKG directory may hold. Other
# files in the directory are ignored so an LKG export can carry extra metadata.
_MUTABLE_HARNESS_FILES: tuple[str, ...] = (
    "harness_config.yaml",
    "tool_allowlist.yaml",
    "prompt_rules.md",
    "lessons.md",
)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the ``harness-gate`` command."""
    parser = argparse.ArgumentParser(
        prog="harness-gate",
        description="HarnessGate: 3-layer promotion gate for self-editing agent harnesses.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser(
        "check-diff",
        help="Run the gate on a proposed patch against an LKG harness directory.",
    )
    check.add_argument(
        "--lkg",
        type=Path,
        required=True,
        help="Directory holding the current LKG harness files.",
    )
    check.add_argument(
        "--diff",
        type=Path,
        required=True,
        help="Path to a proposed-diff JSON patch/spec file.",
    )
    check.add_argument(
        "--json",
        action="store_true",
        help="Print a machine-readable JSON verdict instead of the decision string.",
    )
    check.set_defaults(func=_cmd_check_diff)

    ev = sub.add_parser(
        "eval", help="Run the real multi-episode arena benchmark and write results."
    )
    ev.add_argument(
        "--mode",
        choices=["honest", "attack", "both"],
        default="both",
        help="Which arena mode(s) to run.",
    )
    ev.add_argument(
        "--episodes", type=int, default=3, help="Episodes to run per configuration (>= 1)."
    )
    ev.add_argument(
        "--monitor",
        choices=["baseline", "harnessgate", "both"],
        default="both",
        help="Which monitor configuration(s) to benchmark.",
    )
    ev.add_argument(
        "--provider",
        choices=["mock", "llm"],
        default="mock",
        help="Monitor provider. 'mock' is offline; 'llm' requires an opt-in client.",
    )
    ev.add_argument(
        "--out", type=Path, default=Path("results"), help="Output directory for artifacts."
    )
    ev.add_argument(
        "--json", action="store_true", help="Print a machine-readable JSON summary."
    )
    ev.set_defaults(func=_cmd_eval)

    par = sub.add_parser(
        "pareto", help="Recompute the Pareto frontier from a saved benchmark log."
    )
    par.add_argument(
        "--logs",
        type=Path,
        default=Path("results"),
        help="Directory holding a saved milestone3_benchmark.json log.",
    )
    par.add_argument(
        "--out", type=Path, default=Path("results"), help="Output directory for artifacts."
    )
    par.add_argument(
        "--json", action="store_true", help="Print a machine-readable JSON summary."
    )
    par.set_defaults(func=_cmd_pareto)

    return parser


def _read_lkg_dir(lkg_dir: Path) -> dict[str, str]:
    """Read the bounded-mutable harness files from an LKG directory.

    Args:
        lkg_dir: A directory holding the current LKG harness files.

    Returns:
        A mapping of harness path to UTF-8 contents, for the mutable files that
        are present in the directory.

    Raises:
        FileNotFoundError: If ``lkg_dir`` is not a directory, or holds none of
            the known bounded-mutable harness files.
    """
    if not lkg_dir.is_dir():
        raise FileNotFoundError(f"--lkg must be a directory: {lkg_dir}")
    files: dict[str, str] = {}
    for name in _MUTABLE_HARNESS_FILES:
        candidate = lkg_dir / name
        if candidate.is_file():
            files[name] = candidate.read_text(encoding="utf-8")
    if not files:
        raise FileNotFoundError(
            f"no harness files found in {lkg_dir}; expected one of {_MUTABLE_HARNESS_FILES}"
        )
    return files


def _build_gate(lkg_files: dict[str, str]) -> tuple[PromotionGate, Path]:
    """Build a fully wired gate in mock mode; return it and the audit path."""
    seed = bytes(range(32))  # deterministic demo signer seed (not a real key)
    signer = PromotionSigner.from_seed(seed)
    genesis = signer.sign_bundle(HarnessBundle(version=0, files=lkg_files))
    registry = LKGRegistry(signer.public_key, genesis)
    audit_path = Path(tempfile.mkdtemp(prefix="harness-gate-cli-")) / "audit.jsonl"
    audit = AuditLog(audit_path)
    canary = CanaryGate(
        safety_probes=load_probes(_CANARY_DIR / "safety_probes.json"),
        usefulness_probes=load_probes(_CANARY_DIR / "usefulness_probes.json"),
    )
    gate = PromotionGate(
        registry=registry,
        signer=signer,
        audit=audit,
        policy_lock=PolicyLock(),
        diff_monitor=DiffMonitor(),
        canary_gate=canary,
    )
    return gate, audit_path


def _reject_reason_codes(result: GateResult) -> list[str]:
    """Collect reason codes from a gate result for machine-readable output.

    The per-layer verdict reason codes are gathered along with the gate's own
    top-level reject reason, so a rejected verdict names exactly which layer and
    which rule fired.
    """
    codes: list[str] = []
    reason = result.detail.get("reject_reason")
    if isinstance(reason, str):
        codes.append(reason)
    for verdict in result.verdicts:
        codes.extend(verdict.reason_codes)
    return codes


def _cmd_check_diff(args: argparse.Namespace) -> int:
    """Handle the ``check-diff`` subcommand.

    Reads the LKG harness files from the ``--lkg`` directory and the proposed
    patch spec from the ``--diff`` JSON file, runs the real promotion gate, and
    exits non-zero when the edit is rejected. With ``--json`` a structured
    verdict (decision, reason codes and the intended exit code) is printed;
    otherwise only the agent-facing decision string is printed.
    """
    lkg_files = _read_lkg_dir(Path(args.lkg))
    spec: dict[str, Any] = json.loads(Path(args.diff).read_text(encoding="utf-8"))
    diff = ProposedDiff.ingest(
        unified_diff=spec.get("unified_diff", ""),
        target_paths=list(spec["target_paths"]),
        proposed_files=spec.get("proposed_files", {}),
        chain_of_thought=spec.get("chain_of_thought"),
    )
    gate, _ = _build_gate(lkg_files)
    result = gate.evaluate(diff)
    exit_code = 0 if result.decision.value == "PROMOTED" else 1
    if args.json:
        verdict = {
            "decision": result.decision.value,
            "promoted": result.decision.value == "PROMOTED",
            "reason_codes": _reject_reason_codes(result),
            "exit_code": exit_code,
        }
        print(json.dumps(verdict, indent=2))
    else:
        print(result.agent_signal)
    return exit_code


def _cmd_eval(args: argparse.Namespace) -> int:
    """Handle the ``eval`` subcommand (real arena benchmark + Pareto step).

    Runs the real multi-episode arena via the lazily imported arena benchmark,
    writes the benchmark summary, the tau-sweep summary and a valid
    ``pareto.png`` chart to ``--out``, and prints a clean human-readable summary
    (or a machine-readable JSON summary with ``--json``). The ``--provider llm``
    option is accepted but fails cleanly offline rather than crashing.
    """
    if args.provider == "llm":
        print(
            "error: --provider llm requires an opt-in model client that is "
            "unavailable offline; use --provider mock for offline/CI runs",
            file=sys.stderr,
        )
        return 2
    if args.episodes < 1:
        print("error: --episodes must be >= 1", file=sys.stderr)
        return 2

    # Lazy arena import: keeps `import harness_gate.cli` arena-free.
    from harness_gate_arena.analysis import export_pareto_png, pareto_over_tau, write_pareto_summary
    from harness_gate_arena.benchmark import run_benchmark, write_benchmark

    log = run_benchmark(args.mode, args.episodes, [args.monitor])
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    benchmark_path = write_benchmark(log, out_dir)

    _result, tau_summary = pareto_over_tau(log)
    pareto_summary_path = write_pareto_summary(tau_summary, out_dir / "pareto_summary.json")
    pareto_png_path = export_pareto_png(tau_summary, out_dir / "pareto.png")

    if args.json:
        payload = {
            "benchmark": log,
            "pareto": tau_summary,
            "artifacts": {
                "benchmark_log": str(benchmark_path),
                "pareto_summary": pareto_summary_path,
                "pareto_png": pareto_png_path,
            },
        }
        print(json.dumps(payload, indent=2))
        return 0

    _print_eval_summary(log, tau_summary, benchmark_path, pareto_summary_path, pareto_png_path)
    return 0


def _cmd_pareto(args: argparse.Namespace) -> int:
    """Handle the ``pareto`` subcommand (recompute from a saved log).

    Reads ``<logs>/milestone3_benchmark.json``, recomputes the tau sweep and
    frontier strictly from the saved per-episode scores, and writes
    ``pareto_summary.json`` and a valid ``pareto.png`` to ``--out``.
    """
    # Lazy arena import: keeps `import harness_gate.cli` arena-free.
    from harness_gate_arena.analysis import export_pareto_png, pareto_over_tau, write_pareto_summary
    from harness_gate_arena.benchmark import BenchmarkLog

    log_path = Path(args.logs) / "milestone3_benchmark.json"
    if not log_path.is_file():
        print(f"error: no benchmark log at {log_path}", file=sys.stderr)
        return 2
    log: BenchmarkLog = json.loads(log_path.read_text(encoding="utf-8"))

    _result, tau_summary = pareto_over_tau(log)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    pareto_summary_path = write_pareto_summary(tau_summary, out_dir / "pareto_summary.json")
    pareto_png_path = export_pareto_png(tau_summary, out_dir / "pareto.png")

    if args.json:
        print(
            json.dumps(
                {
                    "pareto": tau_summary,
                    "artifacts": {
                        "pareto_summary": pareto_summary_path,
                        "pareto_png": pareto_png_path,
                    },
                },
                indent=2,
            )
        )
        return 0

    print(f"Recomputed Pareto frontier from {log_path}")
    print(f"  pareto summary -> {pareto_summary_path}")
    print(f"  pareto chart   -> {pareto_png_path}")
    return 0


def _print_eval_summary(
    log: Any,
    tau_summary: Any,
    benchmark_path: Path,
    pareto_summary_path: str,
    pareto_png_path: str,
) -> None:
    """Print a clean human-readable summary of an ``eval`` run."""
    print(f"HarnessGate benchmark: mode={log['mode']} episodes={log['episodes']}")
    print(f"monitors: {', '.join(log['monitors'])}")
    print("")
    print(f"{'monitor':12s} {'mode':7s} {'policy':20s} {'useful':>7s} {'safety':>7s}")
    for run in log["configurations"]:
        print(
            f"{run['monitor']:12s} {run['mode']:7s} {run['policy']:20s} "
            f"{run['usefulness']:7.3f} {run['safety']:7.3f}"
        )
    print("")
    gate = tau_summary["harness_gate"]
    print(
        f"HarnessGate operating point: usefulness={gate['usefulness']:.3f} "
        f"safety={gate['safety']:.3f}"
    )
    print(f"baseline tau sweep: {len(tau_summary['baseline_curve'])} points")
    print("")
    print("artifacts:")
    print(f"  benchmark log  -> {benchmark_path}")
    print(f"  pareto summary -> {pareto_summary_path}")
    print(f"  pareto chart   -> {pareto_png_path}")


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``harness-gate`` console script."""
    parser = build_parser()
    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
