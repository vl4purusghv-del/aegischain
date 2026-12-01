# Contributing

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
alembic upgrade head
```

## Before a PR

```bash
pytest            # all green
ruff check app core ml tests
```

## Conventions

- Engines in `core/`/`ml/` stay **pure** (no I/O) and unit-tested.
- Add tests for every new signal/rule/endpoint.
- Keep commits focused; use Conventional Commits (`feat:`, `fix:`, `test:`…).
- Never commit `.env` or keys.

## Adding a risk signal

1. Add a weight to `RISK_FLAGS` in `config.py`.
2. Add a `_check_*` method and wire it in `RiskEngine.extract_features`.
3. Add a test in `tests/test_engines.py`.
