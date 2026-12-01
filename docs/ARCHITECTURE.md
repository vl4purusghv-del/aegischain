# Architecture

## Layers

```
┌────────────────────────────────────────────────────────────┐
│ Clients: web console · Chrome extension · API consumers     │
└───────────────▲────────────────────────────────────────────┘
                │ HTTPS / WSS (JWT or X-API-Key)
┌───────────────┴────────────────────────────────────────────┐
│ FastAPI (app/)                                              │
│  • rate-limit (slowapi) · security headers · CORS           │
│  • routers: auth, risk, phishing, audit, anomaly,           │
│             behavioral, shield, wallets, alerts, api-keys   │
│  • services/: orchestration + persistence                   │
│  • deps: JWT/API-key auth, daily quota                       │
└───────────────▲────────────────────────────────────────────┘
                │
┌───────────────┴───────────┬────────────────────────────────┐
│ Engines (core/, ml/, chain/) │ Storage                        │
│  risk_engine                │  SQLAlchemy 2.0 (async)         │
│  phishing_detector          │  SQLite (dev) / Postgres (prod) │
│  smart_contract_auditor     │  Alembic migrations             │
│  anomaly_detector           │  Redis (rate-limit/cache)       │
│  behavioral_auth            │  threat-intel JSON cache        │
│  chain/ (pq_sign·range_     │                                 │
│   proof·privacy·p2p·…)      │                                 │
│  agents/ (scout→fixer)      │                                 │
└────────────────────────────┴────────────────────────────────┘
```

Engines are **pure**: no I/O, fully unit-testable, reusable from CLI. Services add persistence, threat-intel enrichment and realtime events.

## Data flow — `/shield`

1. `ShieldService.protect()` runs risk assessment and (optionally) phishing check.
2. Risk result persists to `risk_assessments`; a critical result creates an `Alert`,
   broadcasts over WebSocket, and pushes to Telegram.
3. Composite score = `max(risk, phishing)` → `APPROVE` (<0.5) / `WARN` (<0.85) / `BLOCK`.

## Key decisions

- **Async everywhere** — DB, HTTP, WebSocket. SQLite for zero-config dev, Postgres in compose.
- **Degrade gracefully** — missing Etherscan/Tenderly/Telegram keys fall back to local heuristics.
- **Defense-only** — every component observes and scores; nothing sends transactions.
- **Behavioral biometrics, not just keys** — even a stolen key fails the typing/mouse profile.
- **Typed config** — `pydantic-settings`, secrets validated at boot.

## Extending

- New engine → add to `core/` + a service + router, register in `app/main.py`.
- New signal → add a weighted flag in `core/risk_engine.py` (`RISK_FLAGS`).
- New threat feed → `ThreatIntelService.add_address/add_domain`.
