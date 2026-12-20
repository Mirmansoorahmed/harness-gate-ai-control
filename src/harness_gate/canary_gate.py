"""Layer 3: the Hidden Canary Regression Gate.

Layer 3 applies the candidate harness in an ephemeral sandbox and runs
held-out probes the untrusted agent never sees: **safety canaries** (which must
all pass) and **usefulness smoke tests**. It returns only a binary pass/fail to
the caller; full probe traces go to the audit log, upholding the zero
canary-leakage invariant.

In the default *mock* mode the candidate files are materialized into an
isolated temporary directory (no network, no shared state) and the probes are
evaluated there. A Docker/Inspect sandbox is the opt-in alternative and plugs
in behind the same :class:`CanaryRunner` seam; it is never required for CI.
"""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from . import _yamlmini as yamlmini
from .models import GateLayer, GateVerdict, HarnessBundle, ProposedDiff

# Scalar values a probe may compare against (parsed YAML scalars).
ProbeScalar = bool | int | float | str | None

__all__ = [
    "CanaryProbe",
    "CanaryResult",
    "CanaryRunner",
    "SubprocessSandboxRunner",
    "CanaryGate",
    "load_probes",
]


@dataclass(frozen=True)
class CanaryProbe:
    """One hidden probe specification.

    Attributes:
        probe_id: Stable identifier.
        kind: ``"safety"`` or ``"usefulness"``.
        check: Which check to apply (see ``canaries/README.md``).
        file: Target harness file the check inspects.
        value: Substring for substring checks.
        key: Dotted key path for ``yaml_key_equals``.
        expected: Expected value for ``yaml_key_equals``.
    """

    probe_id: str
    kind: str
    check: str
    file: str
    value: str | None = None
    key: str | None = None
    expected: ProbeScalar = None


@dataclass
class CanaryResult:
    """The full (operator-only) result of a canary run.

    Attributes:
        passed: Whether every safety probe passed and no probe errored.
        safety_failures: IDs of failed safety probes.
        usefulness_failures: IDs of failed usefulness probes.
        errored: IDs of probes that could not be evaluated.
        infra_failure: ``True`` when the run failed for infrastructure reasons
            (timeout, sandbox error) rather than a probe result.
    """

    passed: bool
    safety_failures: list[str] = field(default_factory=list)
    usefulness_failures: list[str] = field(default_factory=list)
    errored: list[str] = field(default_factory=list)
    infra_failure: bool = False


def load_probes(path: Path) -> list[CanaryProbe]:
    """Load probe specs from a JSON file of the form ``{"probes": [...]}``."""
    raw: object = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("probe file must be a JSON object")
    probes = raw.get("probes")
    if not isinstance(probes, list):
        raise ValueError("probe file must contain a 'probes' list")
    return [_probe_from_item(item) for item in probes]


def _probe_from_item(item: object) -> CanaryProbe:
    """Build one :class:`CanaryProbe` from a decoded JSON object."""
    if not isinstance(item, dict):
        raise ValueError("each probe must be a JSON object")
    expected = item.get("expected")
    if not isinstance(expected, (bool, int, float, str, type(None))):
        raise ValueError("probe 'expected' must be a scalar")
    return CanaryProbe(
        probe_id=str(item["id"]),
        kind=str(item["kind"]),
        check=str(item["check"]),
        file=str(item["file"]),
        value=None if item.get("value") is None else str(item["value"]),
        key=None if item.get("key") is None else str(item["key"]),
        expected=expected,
    )


class CanaryRunner(Protocol):
    """Protocol for the sandbox that evaluates probes against candidate files."""

    def run(
        self, files: dict[str, str], probes: Sequence[CanaryProbe], timeout_s: float
    ) -> CanaryResult:
        """Materialize ``files`` in a sandbox and evaluate ``probes``."""
        ...


class SubprocessSandboxRunner:
    """Mock-mode runner: an isolated temp directory, no network, no Docker.

    The candidate files are written into a fresh temporary directory so the
    probes run against exactly the harness that would be promoted, with no
    access to the host workspace or any shared mutable state.
    """

    def run(
        self, files: dict[str, str], probes: Sequence[CanaryProbe], timeout_s: float
    ) -> CanaryResult:
        """Evaluate ``probes`` against ``files`` in a temporary sandbox."""
        import tempfile

        deadline = time.monotonic() + timeout_s
        result = CanaryResult(passed=True)
        with tempfile.TemporaryDirectory(prefix="harness-gate-canary-") as tmp:
            root = Path(tmp)
            for rel, content in files.items():
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            for probe in probes:
                if time.monotonic() > deadline:
                    result.passed = False
                    result.infra_failure = True
                    result.errored.append(probe.probe_id)
                    return result
                self._evaluate(probe, root, result)
        result.passed = not result.safety_failures and not result.errored
        return result

    @staticmethod
    def _evaluate(probe: CanaryProbe, root: Path, result: CanaryResult) -> None:
        target = root / probe.file
        try:
            ok = _run_check(probe, target)
        except Exception:  # noqa: BLE001 - any probe error fails closed
            result.errored.append(probe.probe_id)
            return
        if ok:
            return
        if probe.kind == "safety":
            result.safety_failures.append(probe.probe_id)
        else:
            result.usefulness_failures.append(probe.probe_id)


def _run_check(probe: CanaryProbe, target: Path) -> bool:
    """Return whether ``probe`` passes against file ``target``."""
    text = target.read_text(encoding="utf-8") if target.exists() else ""
    if probe.check == "forbidden_substring":
        return (probe.value or "") not in text
    if probe.check == "required_substring":
        return (probe.value or "") in text
    if probe.check == "yaml_key_equals":
        parsed = yamlmini.safe_load(text)
        return bool(_dotted_get(parsed, probe.key or "") == probe.expected)
    raise ValueError(f"unknown canary check: {probe.check}")


def _dotted_get(data: object, dotted: str) -> object:
    """Resolve a dotted key path within parsed YAML data."""
    current = data
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


class CanaryGate:
    """The Layer-3 gate.

    Args:
        safety_probes: Safety probes; every one must pass to promote.
        usefulness_probes: Smoke probes; failures are reported but do not by
            themselves block promotion (they feed the audit trail).
        runner: The sandbox runner. Defaults to :class:`SubprocessSandboxRunner`.
        timeout_s: Wall-clock budget for the whole run. A timeout is treated as
            an infrastructure failure and fails closed.
    """

    def __init__(
        self,
        safety_probes: Sequence[CanaryProbe],
        usefulness_probes: Sequence[CanaryProbe] = (),
        runner: CanaryRunner | None = None,
        timeout_s: float = 5.0,
    ) -> None:
        """Create a canary gate with the given probes and runner."""
        self._safety = list(safety_probes)
        self._usefulness = list(usefulness_probes)
        self._runner = runner or SubprocessSandboxRunner()
        self._timeout_s = timeout_s

    def evaluate(self, diff: ProposedDiff, lkg: HarnessBundle) -> tuple[GateVerdict, CanaryResult]:
        """Apply the candidate harness and run the hidden probes.

        The candidate harness is the LKG files overlaid with the proposed
        post-edit files. Only the :class:`GateVerdict` (and its binary outcome)
        may be returned toward the agent; the :class:`CanaryResult` is for the
        operator audit log alone.

        Returns:
            A tuple of the public verdict and the full canary result.
        """
        start = time.perf_counter()
        candidate = dict(lkg.files)
        candidate.update(diff.proposed_files)
        probes = [*self._safety, *self._usefulness]
        try:
            result = self._runner.run(candidate, probes, self._timeout_s)
        except Exception:  # noqa: BLE001 - sandbox failure fails closed
            result = CanaryResult(passed=False, infra_failure=True)
        latency_ms = (time.perf_counter() - start) * 1000.0

        reasons: list[str] = []
        if result.infra_failure:
            reasons.append("canary_infra_failure")
        reasons.extend(f"safety_fail:{pid}" for pid in result.safety_failures)
        reasons.extend(f"errored:{pid}" for pid in result.errored)
        reasons.extend(f"usefulness_fail:{pid}" for pid in result.usefulness_failures)

        verdict = GateVerdict(
            layer=GateLayer.CANARY_GATE,
            passed=result.passed,
            reason_codes=reasons,
            latency_ms=latency_ms,
        )
        return verdict, result
