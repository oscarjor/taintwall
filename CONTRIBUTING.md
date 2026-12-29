# Contributing to TaintWall

Thank you for helping make AI agents deterministically safer!

## Development Setup

Requires Python **3.11+** (tested on 3.11 and 3.12):

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Core Engineering Rules

1. **Zero heavy dependencies:** Core runtime dependencies in `pyproject.toml` MUST remain strictly `pydantic>=2.6,<3.0` plus the Python standard library. No external LLM calls or network calls in the core enforcement path.
2. **Zero plaintext secrets in storage:** Any secret tracking must use cryptographic hashes (`SecretFingerprint`) and redacted previews—never persist raw secrets to SQLite or audit logs.
3. **Zero false positives on benign workflows:** Every new rule or law must preserve a **0.0% false-positive rate** across `taintwall-bench` benign developer workflows.

## Verification Checklist

Run all checks locally before opening a pull request:

```bash
ruff check src tests
ruff format --check src tests
mypy src
pytest -v --cov=taintwall
python -m build && twine check --strict dist/*
rm -rf dist
```

Want to contribute a declarative JSON threat pack? See [packs/CONTRIBUTING_PACKS.md](packs/CONTRIBUTING_PACKS.md).
