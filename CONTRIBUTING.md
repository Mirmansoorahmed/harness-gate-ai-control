# Contributing to HarnessGate

Thanks for your interest. This project is an AI Control benchmark and a promotion gate for self-editing agent harnesses.

## Setup
```bash
uv sync --extra dev
uv run pytest -q            # runs offline in mock mode, no API keys needed
```
Add `--extra control-arena` to work on the ControlArena setting.

## Before you open a PR
```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest -q
```

## PR checklist
- [ ] Tests added or updated, and `pytest` passes offline (`HARNESS_GATE_PROVIDER=mock`)
- [ ] Strict `mypy` passes and public functions have docstrings
- [ ] No secrets, private keys, local paths or large raw eval logs
- [ ] Security invariants kept: Tier-0 lock, Segregation of Duties, CoT stripping, binary-only verdicts to the agent, PII redaction, fail-closed rollback
- [ ] Any reported metric comes from a reproducible run saved in `results/`
- [ ] Docs updated if behaviour changed

## Style
Use small, focused commits with conventional prefixes (`feat:`, `fix:`, `test:`, `docs:`).
