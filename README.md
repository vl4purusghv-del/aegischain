# 🛡️ AegisChain

[![CI](https://github.com/vl4purusghv-del/aegischain/actions/workflows/ci.yml/badge.svg)](https://github.com/vl4purusghv-del/aegischain/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)

**Post-quantum, attack-resistant private blockchain + AI security agents.**

🌐 Лендинг: https://vl4purusghv-del.github.io/aegischain/

> ⚠️ **Devnet.** Не для реальных денег. Собственные тесты — не внешний аудит.

**AI-powered defense layer that protects wallets and users from AI-driven crypto attacks** — transaction risk scoring, phishing detection, smart-contract auditing, behavioral biometrics, and real-time alerts.

> The threat has changed: attackers now use AI to generate perfect phishing sites, drain wallets in milliseconds, and front-run every transaction. AI Crypto Shield fights back with an AI of its own — on the **defense** side.

---

## Why

AI can clone a brand's site in seconds, script a wallet drainer, and outrun a human at a keyboard. Classic security (blocklists, 2FA) is reactive. This project is **proactive, real-time, and multi-signal**:

| Threat | Countermeasure |
|--------|----------------|
| Phishing / typosquat / homograph | 15-signal URL analyzer + typosquat distance + threat-intel |
| Wallet drainers | Balance-drain, new-recipient & gas-rush detection |
| Malicious contracts | 40+ static rules (reentrancy, selfdestruct, tx.origin…) |
| AI bots impersonating the owner | Behavioral biometrics (keystroke/mouse dynamics) |
| Sanctioned / mixer destinations | Embedded + remote threat-intel |
| Everything at once | `/shield` returns **APPROVE / WARN / BLOCK** in one call |

## Features

- **Risk Engine** — 40+ weighted signals, logistic aggregation, 0–1 score, block/2FA verdicts.
- **Phishing Detector** — entropy, Levenshtein-to-brand, suspicious TLDs, homographs, content forms.
- **Contract Auditor** — Solidity & Vyper static analysis with CWE/CVSS mapping and fix hints.
- **Anomaly Detector** — z-score outliers, new recipients, unusual hours, drain patterns.
- **Behavioral Auth** — enroll/verify a typing + mouse profile; flags likely bots.
- **Shield orchestrator** — one endpoint, unified verdict, persisted history.
- **Realtime** — WebSocket alerts + optional Telegram push.
- **Full stack** — async FastAPI, JWT + API keys, rate limiting, SQLAlchemy 2.0, Alembic, Postgres/Redis via Docker, Chrome extension, dashboard, 43+ tests.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                               # set SECRET_KEY
alembic upgrade head
python main.py server                              # http://127.0.0.1:8443
```

Open http://127.0.0.1:8443/ → register → use the console. Self-hosted landing at `/about`, API docs at `/docs`.

### Docker

```bash
docker compose up -d --build     # Postgres + Redis + API
```

## Usage

```bash
# register + login
curl -s localhost:8443/api/v1/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"me@x.io","password":"Str0ngPass1"}'
TOKEN=$(curl -s localhost:8443/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"me@x.io","password":"Str0ngPass1"}' | python -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

# full shield check
curl -s localhost:8443/api/v1/shield -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"from_address":"0x'$(printf '1%.0s' {1..40})'","to_address":"0x'$(printf '2%.0s' {1..40})'","value_eth":1,"url":"https://metamask-verify.xyz/claim"}'
```

### Browser extension

`chrome://extensions` → enable Developer mode → **Load unpacked** → select `extension/`. Open the extension Options, paste your API base + a JWT. It badges every page and warns on phishing.

## Architecture

```
app/                 FastAPI app, auth, rate-limit, routers, services, models
core/                risk_engine · anomaly_detector · behavioral_auth · smart_contract_auditor
ml/                  phishing_detector · tx_classifier (Naive Bayes) · pattern recognizer
chain/               AegisChain: pq_sign(WOTS+) · range_proof · privacy · p2p · block · chain
extension/           Chrome MV3 extension
dashboard/           console + landing (/about)
migrations/          Alembic
tests/               pytest (109+ cases, incl. attack lab)
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Testing

```bash
pytest                                   # full suite incl. fuzz + attack lab
pytest --cov=app --cov=core --cov=ml --cov=chain    # coverage
python main.py attack                    # standalone attack lab (16/16)
```

## AegisChain — атакоустойчивая приватная криптовалюта

AegisChain — собственная цепочка (пакет `chain/`) с эмиссией **21 000 000 AEG**
(10× биткоина, halving, половина комиссий сжигается). Спроектирована «под атаки»:

- **Пост-квантовые подписи** — гибрид Ed25519 + **WOTS+** (Winternitz над SHA3) в
  Merkle-дереве (MSS). Транзакция валидна, только если проходят **обе** подписи;
  квантовый взлом Ed25519 не отнимает средства. Подпись ~2 КБ (в 11× компактнее Lamport).
- **Приватные платежи** — stealth-адреса (гибрид X25519 + ML-KEM-768, анти-downgrade), shielded-пул (коммитменты в
  Merkle-дереве + nullifiers против двойной траты), **конфиденциальные суммы**
  (Pedersen-commitment + Borromean range proof в нулевое знание).
- **ИИ-команда безопасности** (`app/agents/`) — Scout → Analyst → Fixer → Verifier
  находит и заклеивает дыры в контрактах; Tx-Sentinel проверяет транзакции.
  Детали — [docs/AGENTS.md](docs/AGENTS.md).
- **Anti-*:** double-spend (nonce), replay (`chain_id`), malleability (txid без подписей),
  selfish-mining (fork choice по работе), time-warp (median-time-past), спам (мин. комиссия),
  RBF-абьюз, фронтраннинг (commit-reveal), **глубокая реорганизация (финальность-чекпоинты)**,
  **eclipse (P2P anti-eclipse: исходящий минимум, диверсификация подсетей, бан)**.
- **Аудит эмиссии** — инвариант `балансы == премайн + эмиссия − сожжено` (`/chain/supply-audit`).

**Лаборатория атак:**
```bash
python main.py attack      # 16/16 сценариев отражается
```
Матрица и пределы — [docs/ATTACKS.md](docs/ATTACKS.md). Whitepaper — [docs/WHITEPAPER.md](docs/WHITEPAPER.md).
Токеномика — [docs/TOKENOMICS.md](docs/TOKENOMICS.md). Приватность — [docs/PRIVACY.md](docs/PRIVACY.md).

```bash
# API: кошелёк → faucet → майнинг
curl -X POST localhost:8443/api/v1/chain/wallet -H "Authorization: Bearer $TOKEN"
curl -X POST localhost:8443/api/v1/chain/faucet -H "Authorization: Bearer $TOKEN" -d '{"address":"<addr>"}'
curl -X POST localhost:8443/api/v1/chain/mine   -H "Authorization: Bearer $TOKEN"

# приватность
curl -X POST localhost:8443/api/v1/privacy/stealth -H "Authorization: Bearer $TOKEN"
curl -X POST localhost:8443/api/v1/privacy/deposit -H "Authorization: Bearer $TOKEN" -d '{"stealth_id":"<id>","amount":3}'
curl -X POST localhost:8443/api/v1/privacy/spend   -H "Authorization: Bearer $TOKEN" -d '{"stealth_id":"<id>","index":0}'

# конфиденциальная сумма (commitment + range proof)
curl -X POST localhost:8443/api/v1/privacy/confidential/commit -H "Authorization: Bearer $TOKEN" -d '{"amount":5}'

# авто-ремонт контракта командой ИИ
curl -X POST localhost:8443/api/v1/agents/autoheal -H "Authorization: Bearer $TOKEN" -d '{"source_code":"..."}'
```

```bash
# CLI
python cli/chain.py new-wallet
python cli/chain.py faucet <addr> 100
python cli/chain.py mine
python cli/chain.py send <wallet> <recipient> 5 --secret mynonce
```

> Цепочка живёт в памяти процесса. Для персистентности — выгружайте блоки через
> `/api/v1/chain/blocks` (roadmap: P2P и БД блоков).

## Configuration

All settings via env / `.env` (see `.env.example`). Key vars: `SECRET_KEY`, `DATABASE_URL`, `REDIS_URL`, `ETHERSCAN_API_KEY`, `TENDERLY_*`, `TELEGRAM_*`. Everything external is optional — the system degrades gracefully to local heuristics.

## Security

Report issues per [SECURITY.md](docs/SECURITY.md). Never commit `.env`.

## License

MIT — see [../LICENSE](../LICENSE).
