# Offline / stdlib-only core (environment constraint)

The build sandbox has **no PyPI access** (the proxy returns 403 for
`pypi.org` and `files.pythonhosted.org`) and no network package index of any
kind. No PEP 517 build backend (`hatchling`, `setuptools`) can be fetched, and
no third-party runtime package (`pydantic`, `pyyaml`, `cryptography`, `typer`,
`rich`, `matplotlib`) can be installed.

Consequences for the `harness_gate` core:

- The core library is **standard-library only**. It must import and run with no
  third-party packages and no network.
- Data models use `dataclasses`, not `pydantic`. Validation is done with small,
  explicit helpers.
- Ed25519 signing/verification uses a vendored pure-Python implementation
  (`src/harness_gate/_ed25519.py`, RFC 8032) built on `hashlib`. Do not add
  `cryptography` to the core.
- YAML/MD schema checks use a tiny stdlib YAML-subset parser
  (`src/harness_gate/_yamlmini.py`). Do not add `PyYAML` to the core.
- The CLI uses `argparse`, not `typer`/`rich`.
- Dev tooling (`ruff`, `mypy`, `pytest`) is preinstalled in the base
  interpreter; run it directly (e.g. `python -m pytest`). `uv sync` is
  configured with `tool.uv.package = false` so it completes offline without a
  build backend.

Optional runner/ControlArena/Azure adapters are the only place third-party
packages may appear, and they must be feature-flagged and skip cleanly when the
package is absent. Do not add runtime dependencies to the core.
