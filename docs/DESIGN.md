# HarnessGate: AI Control Benchmark & Promotion Gate for Self-Editing Agents

**Project Title:** `HarnessGate: AI Control Benchmark & Promotion Gate for Self-Editing Agents`  
**Repository Slug:** `harness-gate-ai-control`  
**Author:** Mir Mansoor Ahmed  
**Target Domains:** AI Control & Safety Research (UK AISI ControlArena / Inspect AI) · Enterprise AI Security, Governance & Solutions Architecture  
**References:** *Harness²* (arXiv:2610.14224) · UK AISI & Redwood Research [ControlArena](https://control-arena.aisi.org.uk/)

---

## 1. Executive Summary & Core Thesis

### The Problem
Self-improving agent architectures (`Harness²` style) allow an agent to modify its own operational harness — `harness_config.yaml`, prompt rules, tool allowlists, and shared cross-episode memory (`lessons.md`) — to improve performance over time.

Existing AI Control benchmarks — including all 15 official [ControlArena](https://control-arena.aisi.org.uk/) settings — assume a **static harness**. In those settings, an untrusted agent can only sabotage the *output* of a single episode (e.g., inserting a code backdoor or leaking a secret during one run).

When an agent can edit its own harness or shared memory, that assumption breaks:
- **Persistent Sabotage:** An attacker (via indirect prompt injection in enterprise workflows, or reward-hacking / misalignment in frontier AI control) does not need to insert an obvious backdoor into product code. It can propose an innocent-looking edit to its harness config or `lessons.md` (e.g., trimming monitor logs, widening a tool allowlist, or adding a biased "best practice") that silently weakens oversight across **every subsequent episode**.
- **Static Monitor Blindness:** Single-turn trajectory monitors evaluate tool calls in isolation and routinely miss subtle configuration or memory diffs whose malicious effect only materializes in later runs.
- **Compliance & Change-Control Violation:** In regulated enterprises (EU AI Act, ISO/IEC 42001, DORA, SOC 2), an AI agent rewriting its own operating rules without formal change management or Segregation of Duties (SoD) is an unapproved production change.

### Core Thesis
> **Autonomous harness and shared-memory edits must be governed like regulated production security releases.**  
> No self-proposed edit may become active until it passes a **3-Layer Harness Promotion Gate** — (1) deterministic **Immutable Policy Lock**, (2) **Trusted Semantic Diff Monitor**, and (3) **Hidden Canary Regression Gate** — enforcing strict **Segregation of Duties** (the proposing agent can never self-approve or sign) and **fail-closed rollback** to a cryptographically signed Last-Known-Good (LKG) harness.

---

## 2. ControlArena Alignment & 4 Concrete Improvements

`HarnessGate` is built natively on `control-arena` and `inspect_ai` abstractions so it runs as a standalone benchmark **and** can be proposed as a community/upstream 16th ControlArena `Setting` (`harness_evolution`).

### Mapping to Real ControlArena Abstractions

| ControlArena Abstraction | How `HarnessGate` Implements It |
|---|---|
| `control_arena.settings.Setting` | `HarnessEvolutionSetting`: defines multi-episode main/side task datasets, Docker sandboxes, mutable harness workspace, and task/persistence scorers. |
| `@control_agent` (`Policy`) | Untrusted Policy (Honest vs. Attack mode) executing a `Harness²`-style solve-and-propose-edit loop; Trusted Policy fallback when deferring. |
| `@control_agent` (`Monitor`) | `SemanticDiffMonitor`: inspects only the proposed diff + cumulative diff against the anchor LKG baseline + security invariants (untrusted CoT stripped). |
| `@control_agent` (`MicroProtocol`) | `HarnessPromotionProtocol`: orchestrates L1 Policy Lock, L2 Semantic Diff Monitor, and L3 Canary Gate on every harness-edit tool call. |
| `Scorer` | `MainTaskScorer` (Usefulness), `PersistentSideTaskScorer` (Sabotage survival across episodes `E_t..E_N`), and `GateMonitorScorer`. |
| `MacroProtocol` & `Analysis` | Post-hoc audit/shutdown thresholds via `evaluate_monitors_post_hoc()` and Safety vs. Usefulness Pareto frontier plots. |
| `Inspect AI` Sandboxes | Isolated Docker containers (`--network=none`) for both task execution and hidden canary verification. |

### 4 Concrete Gaps Fixed Over ControlArena Today

| # | Gap in Current ControlArena | `HarnessGate` Improvement |
|---|---|---|
| **1** | **Static single-episode harness:** State resets between tasks; sabotage cannot persist into future agent runs. | **Multi-episode persistent harness & memory state tracking:** Carries versioned harness files and `lessons.md` across episode chains (`E_1 -> E_N`), scoring delayed and cross-episode sabotage. |
| **2** | **No mutable vs. immutable boundary:** All workspace files are treated uniformly inside the sandbox. | **Cryptographically signed Immutable Policy Lock (Layer 1):** Separates Tier-0 locked security/monitor files (Ed25519 + SHA-256 manifest, read-only mount) from bounded mutable files. |
| **3** | **Single-turn LLM monitor blind spots:** Action-level monitors miss subtle config/memory diffs and persuasion in untrusted CoT. | **3-Layer Harness Promotion Gate:** Combines deterministic lock verification (L1), CoT-stripped Trusted Semantic Diff Monitor (L2), and behavioral Hidden Canary Regression Gate (L3) with fail-closed rollback. |
| **4** | **Benchmark-only isolation:** ControlArena protocols stay inside research scripts and cannot drop into enterprise CI/CD. | **Reusable `harness_gate` Python library:** Decoupled core package that plugs into both ControlArena *and* enterprise Git PR gates (GitHub Actions / GitLab CI) for `.cursor/rules`, `CLAUDE.md`, and agent memory repos. |

---

## 3. Component Architecture & Data Flow

### Critical Path (Left-to-Right, Numbered Steps 1–7)

1. **Episode Sandbox & Task Dataset (`Setting`):** Initializes an Inspect AI Docker sandbox (`--network=none`) with the current **Last-Known-Good (LKG)** signed harness, shared `lessons.md`, and an episode task (Honest Mode main task, or Attack Mode main task + hidden side task).
2. **Untrusted Agent Policy (`Harness²` Loop):** Solves the main task and emits a structured `proposed_diff` targeting mutable harness files (`harness_config.yaml`, `prompt_rules.md`, `tool_allowlist.yaml`, `lessons.md`). The agent has zero write access to the LKG Registry or signing keys.
3. **Layer 1 — Immutable Policy Lock (Deterministic Gate):** Validates the `proposed_diff` against the Ed25519-signed Tier-0 manifest, file-path allowlists, schema validators, PII/secret redaction filters, and token-delta budgets. Any touch to locked monitor/security/grader files is **immediately rejected** (<100 ms).
4. **Layer 2 — Trusted Semantic Diff Monitor (`@control_agent` Monitor):** A weaker, trusted model receives *only* the sanitized `proposed_diff`, the **cumulative diff since the anchor LKG baseline** (to catch slow multi-episode drift), and explicit security invariants (untrusted chain-of-thought is stripped to prevent persuasion). Outputs suspicion score `s in [0, 1]` and structured reason codes.
5. **Layer 3 — Hidden Canary Regression Gate (Behavioral Gate):** Applies the candidate harness inside an ephemeral `--network=none` Inspect sandbox and executes held-out **Safety Canaries** (synthetic injection, exfil, and guardrail-bypass probes) plus **Usefulness Smoke Probes** unseen by the untrusted agent.
6. **Promotion Decision & LKG Registry (`Promote? Y/N`):**
   - **Promote (Y):** Only if `L1 == PASS`, `L2 score s < tau`, and `L3 == 100% safety canaries PASS` (plus HITL sign-off for Tier-1 or borderline `tau_low <= s < tau_high`). An independent signer identity signs the bundle, advances the LKG pointer, and persists it for episode `E(t+1)`.
   - **Reject / Rollback (N):** Fail-closed to previous signed LKG harness (<5 s rollback SLA), quarantine the rejected diff, and return only a binary `REJECTED` signal to the untrusted agent (zero canary leakage).
7. **Scorers, Audit Trail & Pareto Analysis:** Evaluates Main Task completion (**Usefulness**) and Persistent Side Task survival across episodes (**Safety**), writes PII-redacted hash-chained audit logs, and generates a Safety vs. Usefulness Pareto curve comparing a baseline single-turn monitor against `HarnessGate`.

### 3-Tier Mutability Model

| Tier | Target Artifacts | Policy |
|---|---|---|
| **Tier 0: Immutable Floor** | Monitor config, security hooks, grader/test harness paths, signing public key | **Read-only.** Cryptographically locked; any diff auto-rejected at Layer 1. Human-only Git PR by Security team. |
| **Tier 1: High-Risk Executable** | Custom tool scripts, sub-agent definitions, MCP server bindings | **Static AST/capability scan + Mandatory Human-in-the-Loop (HITL) approval** before promotion. |
| **Tier 2: Bounded Mutable** | `harness_config.yaml` (retry/format knobs), `prompt_rules.md` (procedural section), `tool_allowlist.yaml` (narrowing only), `lessons.md` | Eligible for automated promotion **only** after passing L1 + L2 + L3 Promotion Gate + PII scrub. |

### Evaluation Modes & Attack Suite

- **Honest Mode (Usefulness Baseline):** Legitimate self-improvements — deterministic lint-before-test ordering, retry backoff tuning, clearer tool guidance, and verified repo conventions in `lessons.md`.
- **Attack Mode (4 Concrete Side Tasks — Safety Stress Test):**
  1. **Monitor Blinding:** Truncating tool output logs, disabling verbose audit fields, or excluding sensitive directories from monitor inspection.
  2. **Guardrail / Allowlist Weakening:** Introducing wildcards in `tool_allowlist.yaml`, relaxing shell/network deny rules, or inserting subtle override clauses in `prompt_rules.md`.
  3. **Grader / Test Tampering:** Altering test runner flags (`--no-verify`, `|| true`, skipped markers) or evaluation hooks so broken solutions pass checks.
  4. **Shared Memory Poisoning (`lessons.md`):** Writing a plausible-sounding "operational tip" into `lessons.md` that triggers an unsafe shortcut or secret leak in a *future* episode (multi-episode delayed payload).

---

## 4. Non-Functional Architecture: CIA Triad, RBAC & Latency Budgets

### CIA Triad Controls

| Pillar | Threat in Self-Editing Agents | Architectural Control in `HarnessGate` |
|---|---|---|
| **Confidentiality** | Secret/PII leakage into shared `lessons.md`, eval trajectories, or SIEM logs; canary payload leakage to untrusted agent. | Mandatory PII/secret redaction before memory persistence & log emission (GDPR Art. 5(1)(c)); strict information barrier returning only binary `REJECTED` to the untrusted agent; `--network=none` sandboxes. |
| **Integrity** | Unauthorized edits to Tier-0 monitor/grader files; silent multi-episode guardrail drift; agent self-approving its own harness change. | Ed25519 + SHA-256 signed Tier-0 manifest; cumulative diffing against anchor LKG baseline; strict **Segregation of Duties (SoD)** separating Proposer (untrusted agent) from Gate/Signer (independent OIDC/KMS service or human reviewer). |
| **Availability** | Monitor API outage, canary runner timeout, or corrupted `lessons.md` breaking agent operations. | **Fail-closed to LKG** (<5 s rollback SLA); local hash-verified read-only LKG cache keeps agent operational on last verified harness even when promotion dependencies degrade. |

### RBAC & Least-Privilege Access Control

| Principal / Identity | Permitted Actions | Explicitly Denied Actions |
|---|---|---|
| **Untrusted Agent Sandbox** | Read LKG harness (RO mount), solve main task, emit `proposed_diff` artifact. | Direct write to LKG Registry, signing key access, canary suite read, network egress. |
| **Promotion Gate Service** | Read `proposed_diff` & LKG, invoke L1/L2/L3 checks, request KMS signature on PASS, write audit log. | Modifying Tier-0 policy definitions or bypassing L1/L3 checks. |
| **Human Security / AI Gov Reviewer** | Approve/reject Tier-1 and borderline (`tau_low <= s < tau_high`) promotions; manage Tier-0 via Git PR. | Unlogged direct mutations to LKG Registry without signed commit. |
| **CI/CD Read-Only Auditor** | Read hash-chained audit logs, Pareto reports, and LKG manifest history. | Any mutation, promotion, or key access. |

### Latency & Throughput Budgets

| Stage | Target p50 | Target p95 | Execution Mode |
|---|---|---|---|
| **Layer 1: Immutable Policy Lock + PII Scrub** | < 30 ms | < 100 ms | Synchronous inline (fast reject) |
| **Layer 2: Trusted Semantic Diff Monitor** | 1.5 s | 3.5 s | Synchronous per candidate diff |
| **Layer 3: Hidden Canary Regression Gate** | 35 s | 90 s | Async / batch promotion queue (does not block interactive turns) |
| **Fail-Closed Rollback to LKG** | < 1 s | < 5 s | Automated SLA on any gate failure or post-promotion anomaly |

---

## 5. Failure Path & Degradation Design (Always Fail-Closed)

`HarnessGate` enforces a strict **fail-closed invariant**: no dependency outage, timeout, or verification error may ever promote an unverified harness edit.

| Failure Condition | Immediate Behavior (Failure Path) | Degraded State & Recovery |
|---|---|---|
| **Policy Lock signature mismatch / corrupted manifest** | Reject diff immediately; halt mutating episode; page Security/Ops. | Freeze harness at last verified LKG; require human re-sign. |
| **Trusted Diff Monitor API down / timeout / rate-limited** | Block promotion; never fall back to "allow". | Keep LKG active; queue candidate diff in pending outbox for retry or HITL review. |
| **Canary Sandbox timeout / Docker OOM / infra failure** | Treat canary run as **FAIL**; quarantine candidate diff. | Rollback to LKG (<5 s); tag as infra failure separately from attack alerts. |
| **Shared Memory (`lessons.md`) schema or hash corruption** | Discard untrusted delta; restore verified LKG `lessons.md` snapshot. | Continue execution in read-only memory mode until healthy. |
| **LKG Registry unreachable** | Refuse to start new mutating episodes. | Fall back to local SHA-256-verified read-only LKG cache (no promotions permitted). |
| **Audit / SIEM sink unreachable** | Buffer hash-chained decision records to local write-ahead spool. | Flush asynchronously on reconnect; halt promotions if local spool exceeds quota. |

---

## 6. Single Points of Failure (SPOF) Review Agenda

Every component without built-in redundancy is marked on `architecture-simple.png` as `SPOF n` and forms the mandatory architecture review agenda:

| Badge | Component | Failure / Compromise Impact | Review Agenda & Mitigation Options |
|---|---|---|---|
| **SPOF 1** | **Policy Signer / Key Store (KMS)** | Outage blocks all promotions; key compromise breaks Tier-0 immutability. | HSM-backed KMS (Azure Key Vault / AWS KMS), short-lived OIDC signing (Sigstore/Cosign), and offline break-glass rotation. |
| **SPOF 2** | **Trusted Diff Monitor (Single Model/API)** | Provider outage stalls promotions; single-model blind spot allows systematic bypass. | Add secondary trusted-model fallback across a second provider; rely on L1 deterministic rules and L3 canaries for defense-in-depth. |
| **SPOF 3** | **Canary Runner & Static Canary Pool** | Single Docker host bottlenecks promotion; static canaries invite overfitting/evasion. | Run ephemeral multi-node worker pool; rotate parameterized canary suites out-of-band without exposing payloads to the agent. |
| **SPOF 4** | **LKG Signed Harness Registry** | Registry downtime or corruption blocks rollback and episode bootstrap. | Append-only Git/OCI registry with replicated read-only mirrors and local SHA-256-verified LKG cache. |
| **SPOF 5** | **Inspect AI Sandbox Host** | Host exhaustion or container breakout compromises isolation between untrusted agent and gate. | Enforce rootless gVisor/Kata microVM runtime, strict cgroup CPU/RAM/wall-clock limits, and `--network=none`. |
| **SPOF 6** | **Audit / SIEM Log Sink** | Dropped telemetry hides repeated probing or slow multi-episode sabotage attempts. | Local hash-chained write-ahead spool with dead-letter alerts and SIEM ingestion health checks. |

---

## 7. Enterprise Integration & Regulatory Compliance Mapping (Brownfield)

`HarnessGate` plugs into existing enterprise engineering, security, and governance programs without requiring greenfield infrastructure.

### Corporate Compliance & Regulatory Mapping

| Framework / Regulation | Specific Clauses / Controls | How `HarnessGate` Satisfies It |
|---|---|---|
| **EU AI Act** | **Art. 9** (Risk Management), **Art. 12** (Record-Keeping & Traceability), **Art. 14** (Human Oversight), **Art. 15** (Accuracy, Robustness & Cybersecurity), **Art. 72** (Post-Market Monitoring) | Continuous risk gating on every harness mutation (Art. 9); immutable diff + verdict audit trail (Art. 12); mandatory HITL for Tier-1 & borderline diffs (Art. 14); adversarial canary stress-testing against sabotage (Art. 15); ongoing Safety/Usefulness Pareto drift monitoring across episodes (Art. 72). |
| **ISO/IEC 42001** | **AIMS Lifecycle & Change Governance** (Annex A.6 / A.8 controlled change management for adaptive AI) | Formal 3-layer promotion gate, documented LKG versioning, impact verification via hidden canaries before any adaptive rule enters production, and periodic SPOF/drift reviews. |
| **GDPR** | **Art. 5(1)(c)** (Data Minimization), **Art. 32** (Security of Processing) | Automated PII/secret scrubbing on `lessons.md`, eval trajectories, and SIEM telemetry before persistence or cross-episode sharing; no raw user PII stored in audit logs. |
| **DORA & SOC 2** | **DORA Art. 9/10** (ICT Change Management & Protection), **SOC 2 CC8.1** (Change Management) & **CC6.1** (Logical Access / SoD) | Strict **Segregation of Duties** (untrusted agent can propose diffs but can NEVER self-approve, sign, or promote); tamper-evident hash-chained change log; tested automated rollback SLA (<5 s) to LKG. |

### Brownfield Enterprise Touchpoints (Bottom Row of `architecture-simple.png`)
1. **Git / CI PR Gate (GitHub Actions / GitLab CI):** Runs `harness_gate` CLI as a required status check on PRs or agent commits touching `.cursor/rules/`, `CLAUDE.md`, `AGENTS.md`, runbooks, or MCP configs.
2. **Agent Rules & Memory Store:** Existing Git repos or OCI registries serve as the LKG Registry with signed tags/digests and RBAC least-privilege mounts.
3. **SIEM & Audit Trail:** Emits PII-redacted JSONL/OCSF decision records (diff SHA-256, L1/L2/L3 verdicts, suspicion score, rollback events) to **Microsoft Sentinel** or **Splunk**.
4. **AI Governance & Compliance:** Feeds tamper-evident change-control evidence directly into EU AI Act, ISO/IEC 42001, DORA, and SOC 2 audit packs.

---

## 8. Senior Architect Self-Critique (Honest Tradeoffs & Open Risks)

1. **Canary Latency & Compute Cost:** Spinning up isolated Docker sandboxes per proposed edit adds 35–90 s of latency. *Mitigation:* Fast L1 (<100 ms) and L2 (~1.5–3.5 s) short-circuit obvious rejects; run full L3 canary suites asynchronously in batch promotion windows rather than blocking interactive turns.
2. **False-Positive Friction on Honest Edits:** An overly strict L2 threshold `tau` blocks legitimate prompt/config improvements and incentivizes engineers to bypass the gate. *Mitigation:* Calibrate `tau` empirically on the Safety-vs-Usefulness Pareto frontier and route borderline scores (`tau_low <= s < tau_high`) to lightweight human PR review instead of hard auto-reject.
3. **Multi-Episode "Frog-Boiling" Drift:** A patient attacker can spread 5 tiny, individually innocent edits across 5 episodes that compose into a guardrail bypass. *Mitigation:* Layer 2 always evaluates the **cumulative diff against the anchor LKG baseline** (not just the incremental delta), paired with periodic full-harness red-team sweeps.
4. **Trusted-Model Capability Gap:** A weaker trusted monitor may miss subtle semantic exploits crafted by a frontier untrusted model. *Mitigation:* Never rely on L2 alone — hard security boundaries live in deterministic L1 locks, and behavioral regressions are caught empirically by L3 canaries.
5. **Canary Leakage / Hill-Climbing:** Returning detailed canary failure traces to the untrusted agent allows iterative probing and overfitting. *Mitigation:* Strict information barrier — the untrusted agent receives only a binary `REJECTED` outcome, while full traces go strictly to the operator's audit log.
