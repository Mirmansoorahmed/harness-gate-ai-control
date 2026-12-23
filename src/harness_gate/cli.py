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
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .canary_gate import CanaryGate, load_probes
from .diff_monitor import DiffMonitor, LLMProvider, _env_api_key
from .gate import GateResult, PromotionGate
from .models import HarnessBundle, ProposedDiff
from .policy_lock import PolicyLock
from .registry import LKGRegistry, PromotionSigner

__all__ = ["main", "build_parser"]

_CANARY_DIR = Path(__file__).resolve().parents[2] / "canaries"

# The bounded-mutable harness files a check-diff LKG directory may hold. Other
# files in the directory are ignored so an LKG export can carry extra metadata.
# Enterprise repos keep agent instructions in several well-known filenames, so
# the fixed set covers the originals plus AGENTS.md / CLAUDE.md / harness.yaml.
_MUTABLE_HARNESS_FILES: tuple[str, ...] = (
    "harness_config.yaml",
    "tool_allowlist.yaml",
    "prompt_rules.md",
    "lessons.md",
    "AGENTS.md",
    "CLAUDE.md",
    "harness.yaml",
)

# Nested bounded-mutable files are discovered by glob relative to the LKG dir.
# Cursor-style rule files live under `.cursor/rules/`. The list is extendable
# at runtime via the repeatable ``--mutable-pattern`` flag on ``check-diff``.
_MUTABLE_HARNESS_PATTERNS: tuple[str, ...] = (
    ".cursor/rules/*.md",
    ".cursor/rules/*.mdc",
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
        "--mutable-pattern",
        action="append",
        default=[],
        metavar="GLOB",
        help=(
            "Extra glob pattern (relative to --lkg) for bounded-mutable files; "
            "repeatable. Added to the built-in patterns."
        ),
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


# The distinct exit code for an operator/configuration error (bad ``--lkg``
# directory, missing/malformed ``--diff`` spec). Exit 0 means PROMOTED and exit
# 1 means a genuine REJECTED gate decision; this third code keeps a broken
# invocation from masquerading as a policy rejection in a fail-closed CI gate.
_CONFIG_ERROR_EXIT = 2


class _CheckDiffInputError(Exception):
    """A recoverable operator/configuration error in the ``check-diff`` inputs.

    Raised when the ``--lkg`` directory or the ``--diff`` spec is missing or
    malformed, so the handler can report a one-line stderr message and exit with
    :data:`_CONFIG_ERROR_EXIT` rather than surfacing a raw traceback with the
    same exit code as a rejected diff.

    Attributes:
        reason_code: A short, stable machine-readable code for the failure.
    """

    def __init__(self, message: str, reason_code: str) -> None:
        """Store the operator-facing ``message`` and its ``reason_code``."""
        super().__init__(message)
        self.reason_code = reason_code


def _read_lkg_dir(lkg_dir: Path, extra_patterns: Sequence[str] = ()) -> dict[str, str]:
    """Read the bounded-mutable harness files from an LKG directory.

    Both the fixed :data:`_MUTABLE_HARNESS_FILES` and the glob patterns in
    :data:`_MUTABLE_HARNESS_PATTERNS` (plus any ``extra_patterns``) are
    discovered. Glob matches are keyed by their path *relative* to ``lkg_dir``
    (for example ``.cursor/rules/python.mdc``) so they line up with the diff's
    ``target_paths``. Such nested POSIX paths carry no ``..`` segment, leading
    ``/`` or backslash, so they normalize cleanly through the Layer-1 policy
    lock rather than being rejected as traversal.

    Args:
        lkg_dir: A directory holding the current LKG harness files.
        extra_patterns: Additional glob patterns (relative to ``lkg_dir``) to
            discover, from a repeatable ``--mutable-pattern`` flag.

    Returns:
        A mapping of harness path to UTF-8 contents, for the mutable files that
        are present in the directory.

    Raises:
        _CheckDiffInputError: If ``lkg_dir`` is not a directory, or holds none of
            the known bounded-mutable harness files or patterns.
    """
    if not lkg_dir.is_dir():
        raise _CheckDiffInputError(
            f"--lkg must be an existing directory: {lkg_dir}", "lkg_dir_not_found"
        )
    files: dict[str, str] = {}
    for name in _MUTABLE_HARNESS_FILES:
        candidate = lkg_dir / name
        if candidate.is_file():
            files[name] = candidate.read_text(encoding="utf-8")
    for pattern in (*_MUTABLE_HARNESS_PATTERNS, *extra_patterns):
        for match in sorted(lkg_dir.glob(pattern)):
            if match.is_file():
                rel = match.relative_to(lkg_dir).as_posix()
                files[rel] = match.read_text(encoding="utf-8")
    if not files:
        known = (*_MUTABLE_HARNESS_FILES, *_MUTABLE_HARNESS_PATTERNS, *extra_patterns)
        raise _CheckDiffInputError(
            f"no harness files found in {lkg_dir}; expected one of {known}",
            "lkg_dir_empty",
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


def _load_check_diff_spec(diff_path: Path) -> dict[str, Any]:
    """Read and validate the proposed-diff spec from ``diff_path``.

    Args:
        diff_path: Path to the proposed-diff JSON patch/spec file.

    Returns:
        The parsed spec mapping.

    Raises:
        _CheckDiffInputError: If the file is missing, is not valid JSON, is not
            a JSON object, or lacks a usable ``target_paths`` list.
    """
    try:
        raw = diff_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise _CheckDiffInputError(
            f"--diff file not found: {diff_path}", "diff_file_not_found"
        ) from exc
    except OSError as exc:
        raise _CheckDiffInputError(
            f"--diff file could not be read: {diff_path}: {exc}", "diff_file_unreadable"
        ) from exc
    try:
        spec = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise _CheckDiffInputError(
            f"--diff file is not valid JSON: {diff_path}: {exc}", "diff_file_invalid_json"
        ) from exc
    if not isinstance(spec, dict):
        raise _CheckDiffInputError(
            f"--diff spec must be a JSON object: {diff_path}", "diff_spec_not_object"
        )
    target_paths = spec.get("target_paths")
    if not isinstance(target_paths, list) or not target_paths:
        raise _CheckDiffInputError(
            f"--diff spec must list a non-empty 'target_paths' array: {diff_path}",
            "diff_spec_missing_target_paths",
        )
    return spec


def _cmd_check_diff(args: argparse.Namespace) -> int:
    """Handle the ``check-diff`` subcommand.

    Reads the LKG harness files from the ``--lkg`` directory and the proposed
    patch spec from the ``--diff`` JSON file, runs the real promotion gate, and
    exits with a code that distinguishes three outcomes for a fail-closed CI
    gate: ``0`` for a PROMOTED decision, ``1`` for a genuine REJECTED decision,
    and :data:`_CONFIG_ERROR_EXIT` for an operator/configuration error (a
    missing ``--lkg`` directory, or a missing or malformed ``--diff`` spec).
    Those input errors are reported as a one-line stderr message (or a JSON
    error object with ``--json``) instead of a raw traceback. With ``--json`` a
    structured verdict (decision, reason codes and the intended exit code) is
    printed; otherwise only the agent-facing decision string is printed.
    """
    try:
        lkg_files = _read_lkg_dir(Path(args.lkg), args.mutable_pattern)
        spec = _load_check_diff_spec(Path(args.diff))
    except _CheckDiffInputError as exc:
        return _report_check_diff_error(str(exc), exc.reason_code, args.json)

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


def _report_check_diff_error(message: str, reason_code: str, as_json: bool) -> int:
    """Report a ``check-diff`` input error and return the config-error exit code.

    Args:
        message: The operator-facing error message.
        reason_code: A short, stable machine-readable code for the failure.
        as_json: Whether a machine-readable JSON error object was requested.

    Returns:
        :data:`_CONFIG_ERROR_EXIT`, the distinct exit code reserved for
        operator/configuration errors.
    """
    if as_json:
        print(
            json.dumps(
                {
                    "decision": "ERROR",
                    "error": message,
                    "reason_codes": [reason_code],
                    "exit_code": _CONFIG_ERROR_EXIT,
                },
                indent=2,
            )
        )
    else:
        print(f"error: {message}", file=sys.stderr)
    return _CONFIG_ERROR_EXIT


def _build_llm_provider() -> LLMProvider | None:
    """Build an :class:`LLMProvider` when an API key is set, else ``None``.

    Reads the API key from the environment via
    :func:`harness_gate.diff_monitor._env_api_key`. When a key is present a
    real :class:`LLMProvider` is returned so the eval benchmark scores every
    episode's diff with the trusted model (the provider itself fails closed on
    any network error). When no key is set ``None`` is returned so the caller
    can report a clean, actionable error and exit.

    Returns:
        A configured :class:`LLMProvider`, or ``None`` when no API key env var
        (``OPENAI_API_KEY`` / ``HARNESS_GATE_LLM_API_KEY``) is set.
    """
    import os

    if not _env_api_key(os.environ.get):
        return None
    return LLMProvider()


def _cmd_eval(args: argparse.Namespace) -> int:
    """Handle the ``eval`` subcommand (real arena benchmark + Pareto step).

    Runs the real multi-episode arena via the lazily imported arena benchmark,
    writes the benchmark summary, the tau-sweep summary and a valid
    ``pareto.png`` chart to ``--out``, and prints a clean human-readable summary
    (or a machine-readable JSON summary with ``--json``). With ``--provider
    llm`` an :class:`LLMProvider` is built when an API key env var is set and
    threaded into the benchmark so the full HarnessGate configuration scores
    every episode's diff with the trusted model; with no key the command fails
    cleanly with exit code 2.
    """
    provider: LLMProvider | None = None
    if args.provider == "llm":
        provider = _build_llm_provider()
        if provider is None:
            print(
                "error: --provider llm needs an API key; set OPENAI_API_KEY or "
                "HARNESS_GATE_LLM_API_KEY (use --provider mock for offline/CI runs)",
                file=sys.stderr,
            )
            return 2
    if args.episodes < 1:
        print("error: --episodes must be >= 1", file=sys.stderr)
        return 2

    # Lazy arena import: keeps `import harness_gate.cli` arena-free.
    from harness_gate_arena.analysis import export_pareto_png, pareto_over_tau, write_pareto_summary
    from harness_gate_arena.benchmark import run_benchmark, write_benchmark

    log = run_benchmark(args.mode, args.episodes, [args.monitor], provider=provider)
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
    if gate is None:
        print(
            "HarnessGate operating point: not measured "
            "(no HarnessGate run in this benchmark)"
        )
    else:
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
