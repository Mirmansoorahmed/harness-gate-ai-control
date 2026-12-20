# Tech — HarnessGate

## Stack
- Python >= 3.11, managed with `uv` and `pyproject.toml` (src layout).
- Core deps: pydantic v2, pyyaml, cryptography (Ed25519), typer (CLI), rich, matplotlib (Pareto plots).
- Optional extra `[control-arena]`: control-arena, inspect-ai. Import them lazily so the core library works without them.
- Dev extra: pytest, pytest-cov, ruff, mypy.

## Offline / deterministic mode (required)
- `HARNESS_GATE_PROVIDER=mock` is the default in tests and CI. The L2 monitor then uses a deterministic rule-based scorer, and L3 runs canaries in a local subprocess sandbox (temp dir, no network).
- `pytest` must pass 100% locally with no API keys and no Docker.
- The real LLM provider (any OpenAI-compatible or Anthropic endpoint) and the Docker / Inspect sandbox are opt-in through environment variables.

## Crypto & integrity
- Ed25519 via `cryptography`. Use SHA-256 manifests over the canonical bytes of each file.
- Generate test keys at runtime with fixtures. Never commit private keys.
- The audit log is JSONL. Each record carries `prev_hash` (SHA-256 chain) and has OCSF-style fields.

## Latency budgets
- L1: under 100 ms.
- L2 mock: under 50 ms (real provider about 2 s).
- L3 mock: under 5 s.
- Rollback: under 5 s. Assert this in tests.

## Git hygiene (strict)
- Author and committer: `Mir Mansoor Ahmed <mirmansoor7@gmail.com>`.
- No AI, Kiro or Cursor attribution anywhere. No `Co-authored-by` trailers. No generated-by footers.
- Small conventional commits (feat:, fix:, test:, docs:).

## Quality gates
- `ruff check`, `mypy src` and `pytest -q` must all pass before every commit.
- Fault-injection tests must exist for each of the 4 failure modes: signature mismatch, monitor outage/timeout, canary timeout, memory corruption.

## Open-source quality bar (applies to every milestone)
- Public API: clear docstrings on every public module, class and function. Strict `mypy` with full type hints and no `Any` leaks.
- No hardcoded local paths, usernames, keys or secrets. Use config and env vars, and generate test keys in fixtures.
- `uv sync --extra dev && uv run pytest` must work out of the box on a fresh clone, offline, in under 30 s.
- Before finishing, verify end-to-end: `uv run harness-gate --help`, `uv run harness-gate check-diff ...` (one passing and one rejected example) and `uv run harness-gate eval --provider mock`.
- Keep `LICENSE` (Apache-2.0), `CONTRIBUTING.md` and `SECURITY.md` intact and up to date.
- Never commit `.github/workflows/*`: the push token has no `workflow` scope. Keep CI in `examples/github-actions/` (ci.yml, harness-gate-ci.yml). Mir enables it manually.
