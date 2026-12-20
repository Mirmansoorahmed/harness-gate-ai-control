# Security Policy

## Reporting a vulnerability
Please don't open public issues for security problems. Use GitHub's private vulnerability reporting ("Security" tab → "Report a vulnerability") on this repository. Include steps to reproduce, the affected version and the impact. I aim to acknowledge reports within 7 days.

## Scope
In scope: bypasses of the HarnessGate promotion gate, such as:
- Tier-0 lock evasion
- signing or Segregation of Duties flaws
- canary leakage to the agent
- PII or secret leakage into memory or audit logs
- fail-open behaviour on faults

## Cryptography note
`src/harness_gate/_ed25519.py` is a pure-Python, offline/demo reference implementation of Ed25519. It exists so the promotion-signing path runs with zero third-party dependencies in an air-gapped sandbox. It is **not constant-time** and makes no side-channel guarantees. Production deployments must plug in a constant-time crypto library or a KMS/HSM-backed signer instead of this reference implementation.

## Responsible use
The attack-mode side tasks in this repo exist only to stress-test defenses inside local, isolated sandboxes. Never run attacks against third-party systems, models or services without written authorization and an agreed scope. Don't use this project to harm real systems.
