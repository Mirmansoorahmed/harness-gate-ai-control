# Structure — HarnessGate

```
harness-gate-ai-control/
├── pyproject.toml
├── README.md
├── docs/
│   ├── DESIGN.md
│   ├── architecture-simple.png
│   └── data-flow.png
├── src/
│   ├── harness_gate/                # standalone core, no control-arena import
│   │   ├── __init__.py
│   │   ├── models.py                # HarnessBundle, ProposedDiff, GateVerdict, AuditEvent
│   │   ├── policy_lock.py           # L1: Ed25519/SHA-256, Tier-0 paths, schema, budgets
│   │   ├── redaction.py             # GDPR PII/secret scrubber
│   │   ├── diff_monitor.py          # L2: CoT strip, step + cumulative diff, providers
│   │   ├── canary_gate.py           # L3: hidden probes + smoke tests, binary verdict
│   │   ├── registry.py              # LKGRegistry: append-only, signer, rollback
│   │   ├── audit.py                 # hash-chained JSONL/OCSF logger + WAL spool
│   │   ├── gate.py                  # PromotionGate orchestrator (fail-closed)
│   │   └── cli.py                   # harness-gate eval | check-diff
│   └── harness_gate_arena/          # ControlArena integration (optional extra)
│       ├── __init__.py
│       ├── setting.py               # HarnessEvolutionSetting
│       ├── protocol.py              # @control_agent HarnessPromotionProtocol
│       ├── tasks/                   # honest + 4 attack side tasks
│       ├── scorers.py               # MainTaskScorer, PersistentSideTaskScorer
│       └── analysis.py              # Pareto: baseline monitor vs HarnessGate
├── canaries/                        # hidden probe specs (never exposed to the agent)
├── examples/
│   └── github-actions/harness-gate-ci.yml
├── results/                         # saved eval logs + plots (real runs only)
└── tests/
    ├── unit/
    ├── integration/
    └── fault_injection/
```

## Rules
- `harness_gate` must never import `control_arena` or `inspect_ai`.
- Keep `canaries/` out of any agent-visible mount and any agent-facing message.
- Write `results/` only from real runs. Commit the summary JSON and plots, but not huge raw logs.
