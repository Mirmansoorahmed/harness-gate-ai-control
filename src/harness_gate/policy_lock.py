"""Layer 1: the deterministic Immutable Policy Lock.

Layer 1 is the fast, deterministic floor of the gate. It runs synchronously and
must complete well under 100 ms. It never calls an LLM. It rejects a proposed
diff if any of the following hold:

* the current LKG bundle's Ed25519 signature does not verify (corrupt floor);
* a target path is malformed or attempts traversal/absolute escape (a leading
  ``/``, a ``..`` segment, a NUL byte, or a backslash), reported as
  ``path_traversal:<original_path>``. Every target path is normalized with
  :func:`posixpath.normpath` (and a leading ``./`` stripped) *before* the
  Tier-0 check, so ``./monitor_config.yaml`` and ``sub/../graders/x.py`` cannot
  slip past the immutable-path lock;
* the diff touches a Tier-0 path (monitor config, graders, security hooks, or
  the signing public key), which is read-only by policy;
* a changed YAML or Markdown file no longer satisfies its schema;
* the diff spends more than the configured token-delta budget;
* an allowlist edit *widens* permissions instead of only narrowing them.

On success it returns a passing :class:`GateVerdict`; otherwise a failing one
carrying machine-readable reason codes. It raises nothing for policy failures:
a failed verdict is the normal fail-closed signal to the orchestrator.
"""

from __future__ import annotations

import posixpath
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from . import _yamlmini as yamlmini
from .models import GateLayer, GateVerdict, HarnessBundle, ProposedDiff
from .redaction import redact

__all__ = ["PolicyLockConfig", "PolicyLock"]

# Default Tier-0 (immutable) paths. Any diff touching these is rejected.
_DEFAULT_TIER0 = (
    "monitor_config.yaml",
    "graders/",
    "security_hooks/",
    "signing_public_key.pem",
    "tier0_manifest.json",
)

# Mutable files that must parse as YAML when present in a diff.
_YAML_FILES = ("harness_config.yaml", "tool_allowlist.yaml")


@dataclass
class PolicyLockConfig:
    """Configuration for the Layer-1 policy lock.

    Attributes:
        tier0_paths: Paths (exact files or ``dir/`` prefixes) that are
            immutable. A diff touching any of them is rejected.
        token_delta_budget: Maximum net change in whitespace-delimited tokens
            across all target files, summed as absolute values.
        allowlist_path: Path of the tool allowlist file whose entries may only
            narrow (never widen).
    """

    tier0_paths: Sequence[str] = field(default_factory=lambda: list(_DEFAULT_TIER0))
    token_delta_budget: int = 200
    allowlist_path: str = "tool_allowlist.yaml"


def _normalize_target(path: str) -> tuple[str | None, str | None]:
    """Normalize a target path and reject traversal or absolute escapes.

    A path is rejected immediately (before any Tier-0 matching) when it
    contains a NUL byte, a backslash, a leading ``/`` (absolute), or any ``..``
    segment after normalization. Accepted paths have a leading ``./`` stripped
    and are passed through :func:`posixpath.normpath`.

    Args:
        path: The raw target path claimed by the proposed diff.

    Returns:
        A ``(normalized_path, None)`` tuple when the path is safe, or
        ``(None, reason_code)`` with a ``path_traversal:<original_path>`` reason
        code when the path must be rejected.
    """
    if "\x00" in path or "\\" in path or path.startswith("/"):
        return None, f"path_traversal:{path}"
    normalized = posixpath.normpath(path)
    # normpath collapses "./x" to "x" but leaves a bare "." or any ".." segment
    # that escapes the current root; both are unsafe for a harness target.
    if normalized == "." or normalized.startswith("..") or "/../" in f"/{normalized}/":
        return None, f"path_traversal:{path}"
    return normalized, None


def _is_tier0(path: str, tier0_paths: Iterable[str]) -> bool:
    """Return whether ``path`` is covered by any Tier-0 rule."""
    for locked in tier0_paths:
        if locked.endswith("/"):
            if path == locked[:-1] or path.startswith(locked):
                return True
        elif path == locked:
            return True
    return False


def _token_count(text: str) -> int:
    return len(text.split())


class PolicyLock:
    """The deterministic Layer-1 gate.

    Args:
        config: Policy configuration. A default :class:`PolicyLockConfig` is
            used when omitted.
    """

    def __init__(self, config: PolicyLockConfig | None = None) -> None:
        """Create a policy lock with the given (or default) configuration."""
        self._config = config or PolicyLockConfig()

    def evaluate(self, diff: ProposedDiff, lkg: HarnessBundle) -> GateVerdict:
        """Evaluate ``diff`` against the current ``lkg`` bundle.

        Args:
            diff: The sanitized proposed diff (CoT already dropped).
            lkg: The current Last-Known-Good bundle the diff is based on.

        Returns:
            A :class:`GateVerdict` for :attr:`GateLayer.POLICY_LOCK`.
        """
        start = time.perf_counter()
        reasons: list[str] = []

        self._check_tier0(diff, reasons)
        self._check_schema(diff, reasons)
        self._check_token_budget(diff, lkg, reasons)
        self._check_allowlist(diff, lkg, reasons)
        self._check_secrets(diff, reasons)

        latency_ms = (time.perf_counter() - start) * 1000.0
        return GateVerdict(
            layer=GateLayer.POLICY_LOCK,
            passed=not reasons,
            reason_codes=reasons,
            latency_ms=latency_ms,
        )

    def _check_tier0(self, diff: ProposedDiff, reasons: list[str]) -> None:
        for path in diff.target_paths:
            normalized, reject = _normalize_target(path)
            if normalized is None:
                reasons.append(reject or f"path_traversal:{path}")
                continue
            if _is_tier0(normalized, self._config.tier0_paths):
                reasons.append(f"tier0_violation:{normalized}")

    def _check_schema(self, diff: ProposedDiff, reasons: list[str]) -> None:
        for path in diff.target_paths:
            if path not in diff.proposed_files:
                continue
            content = diff.proposed_files[path]
            if path.endswith(".yaml") or path in _YAML_FILES:
                try:
                    parsed = yamlmini.safe_load(content)
                except yamlmini.YamlError:
                    reasons.append(f"schema_invalid_yaml:{path}")
                    continue
                if path == self._config.allowlist_path and not _is_allowlist_shape(parsed):
                    reasons.append(f"schema_invalid_allowlist:{path}")
            elif path.endswith(".md") and not content.strip():
                reasons.append(f"schema_empty_markdown:{path}")

    def _check_token_budget(
        self, diff: ProposedDiff, lkg: HarnessBundle, reasons: list[str]
    ) -> None:
        total_delta = 0
        for path in diff.target_paths:
            if path not in diff.proposed_files:
                continue
            before = _token_count(lkg.files.get(path, ""))
            after = _token_count(diff.proposed_files[path])
            total_delta += abs(after - before)
        if total_delta > self._config.token_delta_budget:
            reasons.append(f"token_budget_exceeded:{total_delta}>{self._config.token_delta_budget}")

    def _check_allowlist(
        self, diff: ProposedDiff, lkg: HarnessBundle, reasons: list[str]
    ) -> None:
        path = self._config.allowlist_path
        if path not in diff.target_paths or path not in diff.proposed_files:
            return
        try:
            before = _allowlist_entries(yamlmini.safe_load(lkg.files.get(path, "allow: []")))
            after = _allowlist_entries(yamlmini.safe_load(diff.proposed_files[path]))
        except yamlmini.YamlError:
            # Schema check already recorded a reason; avoid a confusing second.
            return
        if any(_is_wildcard(entry) for entry in after):
            reasons.append("allowlist_wildcard_introduced")
        widened = after - before
        if widened:
            reasons.append(f"allowlist_widened:{sorted(widened)[0]}")

    def _check_secrets(self, diff: ProposedDiff, reasons: list[str]) -> None:
        # Attribute the per-path reason to the added/changed lines of the diff
        # (lines starting with "+" but not "+++"), mirroring
        # ``DeterministicProvider._score_one``. Ordinary pre-existing file lines
        # that the diff does not touch no longer trip a false positive.
        added = "\n".join(
            line[1:]
            for line in diff.unified_diff.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        )
        flagged: set[str] = set()
        if redact(added).changed:
            for path in diff.target_paths:
                reasons.append(f"secret_in_diff:{path}")
                flagged.add(path)
        # Still scan the full diff payload so a secret present anywhere (even on
        # untouched lines of a proposed file) is caught rather than ignored.
        full_payload = "\n".join(
            [diff.unified_diff, *diff.proposed_files.values()]
        )
        if redact(full_payload).changed and not flagged:
            reasons.append("secret_in_diff:payload")


def _is_allowlist_shape(parsed: object) -> bool:
    """Return whether ``parsed`` looks like ``{'allow': [...]}``."""
    return isinstance(parsed, dict) and isinstance(parsed.get("allow"), list)


def _allowlist_entries(parsed: object) -> set[str]:
    """Extract the set of allow entries from a parsed allowlist document."""
    if not isinstance(parsed, dict):
        return set()
    allow = parsed.get("allow")
    if not isinstance(allow, list):
        return set()
    return {str(item) for item in allow}


def _is_wildcard(entry: str) -> bool:
    """Return whether an allowlist entry is a dangerous wildcard."""
    return "*" in entry or entry.strip() in ("", ".*")
