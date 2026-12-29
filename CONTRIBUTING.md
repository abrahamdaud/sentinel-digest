# Contributing

Thank you for considering a contribution.

## Principles

1. **Defensive only** — no exploit code, no scanners against external systems.
2. **No fabricated data** — adapters must use real feeds or offline fixtures.
3. **One dead source must not fail the pipeline** — mark health and continue.
4. **Explainability** — scoring reasons must be human-readable (Indonesian for digests).
5. **Tests first for scoring/matching** — offline fixtures required.

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests
pytest
```

## Pull requests

- Keep PRs focused (one adapter or one feature area).
- Include tests for matching/scoring changes.
- Update README if user-facing behavior changes.
- Do not commit real watchlists, tokens, or large binary DBs to `main`.

## Code style

- Python 3.12+, type hints, pydantic models for external data.
- `ruff` + `mypy` (strict gradually).
