# Contributing to HarnessGate

Thanks for your interest. This project is an AI Control benchmark and a promotion gate for self-editing agent harnesses.

## Setup

The core library is standard-library only, so it imports and runs with no
third-party packages and no network (see `.kiro/steering/offline-stdlib.md`).

```bash
uv sync                     # provisions the virtualenv (no runtime deps to fetch)
uv run pytest -q            # runs offline in mock mode, no API keys needed
```

`pytest` resolves the package from `src/` via `tool.pytest.ini_options`
(`pythonpath = ["src"]`), so no editable install is required. If your machine
cannot reach PyPI, run the dev tools from an interpreter that already has
`ruff`, `mypy` and `pytest` installed (for example `python -m pytest`).

Add `--extra control-arena` to work on the ControlArena setting (networked
environments only).

## Before you open a PR
```bash
ruff check .
mypy src tests
pytest -q
```

## PR checklist
- [ ] Tests added or updated, and `pytest` passes offline (`HARNESS_GATE_PROVIDER=mock`)
- [ ] `ruff check .` and strict `mypy` pass, and public functions have docstrings
- [ ] No secrets, private keys, local paths or large raw eval logs
- [ ] Security invariants kept: Tier-0 lock, Segregation of Duties, CoT stripping, binary-only verdicts to the agent, PII redaction, fail-closed rollback
- [ ] Any reported metric comes from a reproducible run saved in `results/`
- [ ] Docs updated if behaviour changed

## Style
Use small, focused commits with conventional prefixes (`feat:`, `fix:`, `test:`, `docs:`).
