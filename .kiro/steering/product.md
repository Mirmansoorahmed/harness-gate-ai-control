# Product — HarnessGate

**Title:** HarnessGate: AI Control Benchmark & Promotion Gate for Self-Editing Agents
**Repo:** harness-gate-ai-control · **Author:** Mir Mansoor Ahmed
**Full design:** docs/DESIGN.md (source of truth). Diagrams: docs/architecture-simple.png, docs/data-flow.png

## Problem
Self-editing agents (Harness², arXiv:2610.14224) rewrite their own harness_config.yaml, prompt_rules.md, tool_allowlist.yaml and shared lessons.md. One quiet edit can weaken oversight in every later episode. ControlArena's 15 settings all assume a static harness.

## What we build
1. `harness_gate`: a standalone library with a 3-layer Promotion Gate (L1 Policy Lock, L2 Semantic Diff Monitor, L3 Hidden Canary Gate), a signed LKG registry and a hash-chained audit log.
2. `harness_gate_arena`: a ControlArena `HarnessEvolutionSetting` with multi-episode persistent state, Honest mode tasks and 4 Attack mode side tasks (Monitor Blinding, Allowlist Weakening, Grader/Test Tampering, lessons.md Poisoning).
3. A CLI, a Safety-vs-Usefulness Pareto analysis and a GitHub Actions PR gate example.

## Non-negotiable invariants
- Tier-0 Immutable Policy Lock: Ed25519 signature + SHA-256 manifest. Any diff that touches a Tier-0 path is rejected before any LLM call.
- Segregation of Duties: the proposing agent has zero write or sign access to the LKG registry. Only the independent signer can promote.
- Untrusted chain-of-thought (CoT) is stripped before the L2 monitor sees anything.
- Zero canary leakage: the agent only ever receives the binary string `REJECTED` (or `PROMOTED`). Canary details go only to the operator audit log.
- GDPR Art. 5: PII and secrets are redacted before writing lessons.md or SIEM JSONL/OCSF logs.
- Fail-closed: any fault, outage or timeout rolls back to the LKG in under 5 s. Never allow-by-default.

## Honesty rules
- Never fabricate metrics. Every Safety/Usefulness number must come from runnable code plus saved logs under `results/`.
- Never write "verified" or "achieves X%" in docs unless a committed test or log proves it.

## README contract
First screen has 4 parts: Problem · What it does · Run in 3 steps · Result (numbers from real logs only).
Then "How I built this" with "What I owned" and "What didn't work" (2–3 real failures that were fixed).
Embed docs/architecture-simple.png and docs/data-flow.png.
