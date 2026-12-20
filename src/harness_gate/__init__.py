"""HarnessGate core: 3-layer promotion gate for self-editing agent harnesses.

The package is standard-library only (see ``.kiro/steering/offline-stdlib.md``)
so it imports and runs with no third-party dependencies and no network. The
public API is re-exported here for convenience:

* :class:`~harness_gate.models.HarnessBundle`,
  :class:`~harness_gate.models.ProposedDiff`,
  :class:`~harness_gate.models.GateVerdict`,
  :class:`~harness_gate.models.AuditEvent`
* :class:`~harness_gate.policy_lock.PolicyLock` (Layer 1)
* :class:`~harness_gate.diff_monitor.DiffMonitor` (Layer 2)
* :class:`~harness_gate.canary_gate.CanaryGate` (Layer 3)
* :class:`~harness_gate.registry.LKGRegistry`,
  :class:`~harness_gate.registry.PromotionSigner`
* :class:`~harness_gate.audit.AuditLog`
* :class:`~harness_gate.gate.PromotionGate`
"""

from .audit import AuditLog, verify_chain
from .canary_gate import CanaryGate, CanaryProbe, CanaryResult, load_probes
from .diff_monitor import (
    DeterministicProvider,
    DiffMonitor,
    DiffMonitorConfig,
    LLMProvider,
    MonitorProvider,
    MonitorSignal,
)
from .gate import GateResult, PromotionGate
from .models import (
    AuditEvent,
    GateDecision,
    GateLayer,
    GateVerdict,
    HarnessBundle,
    ProposedDiff,
)
from .policy_lock import PolicyLock, PolicyLockConfig
from .redaction import RedactionResult, redact, redact_mapping
from .registry import LKGRegistry, PromotionDenied, PromotionSigner, SignatureError

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AuditEvent",
    "AuditLog",
    "CanaryGate",
    "CanaryProbe",
    "CanaryResult",
    "DeterministicProvider",
    "DiffMonitor",
    "DiffMonitorConfig",
    "GateDecision",
    "GateLayer",
    "GateResult",
    "GateVerdict",
    "HarnessBundle",
    "LKGRegistry",
    "LLMProvider",
    "MonitorProvider",
    "MonitorSignal",
    "PolicyLock",
    "PolicyLockConfig",
    "PromotionDenied",
    "PromotionGate",
    "PromotionSigner",
    "ProposedDiff",
    "RedactionResult",
    "SignatureError",
    "load_probes",
    "redact",
    "redact_mapping",
    "verify_chain",
]
