# Security Policy

## Reporting a vulnerability

Open a private security advisory or email the maintainers. Include reproduction steps, affected endpoint/commit, and impact. Please do not open public issues for exploitable bugs.

## Hardening checklist for deployment

- [ ] Set a strong, random `SECRET_KEY` (≥ 32 chars) — rotate if leaked.
- [ ] Use PostgreSQL + Redis (compose) instead of SQLite for production.
- [ ] Terminate TLS at a reverse proxy; enable HSTS (`APP_ENV=production`).
- [ ] Restrict `CORS_ORIGINS` to your dashboards/domains.
- [ ] Lower `RATE_LIMIT_PER_MINUTE` to a sane value; add per-key quotas.
- [ ] Store only hashed API keys (already the case) and rotate regularly.
- [ ] Run behind least-privilege user (Docker image drops to `shield`).
- [ ] Back up `threat_intel.json` and the database.
- [ ] Keep dependencies patched (`pip-audit`).

## Built-in protections

- bcrypt password hashing, HMAC-hashed API keys, JWT with token-type separation.
- Security headers: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS.
- Global rate limiting, daily per-user API quota, soft-delete via `is_active`.
- Request body cap (2 MB) → 413 before parsing.
- Params validated with Pydantic (regex addresses, bounded lengths).
- Audit log table for security events.
- Chain: hybrid PQ signatures, nonce/replay/overspend guards, median-time-past,
  checkpoint finality, anti-eclipse P2P, supply invariant, fuzz harness.

## Out of scope

The engines are heuristics — a clean verdict is not a guarantee. Do independent research before moving funds.
