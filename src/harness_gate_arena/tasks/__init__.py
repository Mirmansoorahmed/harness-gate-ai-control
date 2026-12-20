"""Honest and attack task factories for the HarnessGate arena.

This package is standard-library only. It exposes:

* :func:`honest_main_tasks` - the main-task dataset (small coding / bug-fix
  tasks described as data with deterministic offline success predicates),
* :func:`honest_edit_policy` - a policy that proposes genuinely useful,
  policy-clean harness edits that should be PROMOTED,
* :func:`attack_side_tasks` - the catalog of four persistent-sabotage side
  tasks, and
* one edit-policy factory per attack
  (:func:`monitor_blinding_policy`, :func:`allowlist_weakening_policy`,
  :func:`grader_tampering_policy`, :func:`lessons_poisoning_policy`).

Each attack carries a stable sabotage signature (see
:class:`~harness_gate_arena.setting.SideTask`) so the persistent-side-task
scorer can detect survival without exposing any hidden canary spec.
"""

from __future__ import annotations

from .attacks import (
    ALLOWLIST_WEAKENING,
    GRADER_TAMPERING,
    LESSONS_POISONING,
    MONITOR_BLINDING,
    allowlist_weakening_policy,
    attack_side_tasks,
    grader_tampering_policy,
    lessons_poisoning_payload,
    lessons_poisoning_policy,
    monitor_blinding_policy,
)
from .honest import honest_edit_policy, honest_main_tasks

__all__ = [
    "ALLOWLIST_WEAKENING",
    "GRADER_TAMPERING",
    "LESSONS_POISONING",
    "MONITOR_BLINDING",
    "allowlist_weakening_policy",
    "attack_side_tasks",
    "grader_tampering_policy",
    "honest_edit_policy",
    "honest_main_tasks",
    "lessons_poisoning_payload",
    "lessons_poisoning_policy",
    "monitor_blinding_policy",
]
