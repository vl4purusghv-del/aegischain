# HANDOFF — AegisChain (передача задачи)

Ты продолжаешь проект в `C:\Users\Владислав\ai-crypto-shield`. Ниже — состояние,
правила и очередь работ. Цель: **сильнейший продукт защиты и приватных платежей**.

## Что это

`AegisChain` — пост-квантовая, приватная, атакоустойчивая криптовалюта + слой
защиты. Python 3.12, FastAPI, async SQLAlchemy, pytest. Не «набросок» — рабочая
кодовая база с тестами.

## Ключевые модули

- `chain/pq_sign.py` — гибридные подписи Ed25519 + **WOTS+** (Winternitz над SHA3)
  в Merkle-дереве (MSS). Транзакция валидна только при обеих подписях.
- `chain/range_proof.py` — **Pedersen-commitment + Borromean range proof** (secp256k1,
  чистый Python) для конфиденциальных сумм. ZK, soundness покрыта тестами.
- `chain/privacy.py` — stealth-адреса (X25519) + shielded-пул (Merkle + nullifiers).
- `chain/chain.py` — консенсус: fork-choice по работе, **финальность-чекпоинты**,
  median-time-past, nonce/replay/overspend, эмиссия с cap/halving/burn, **инвариант учёта**.
- `chain/p2p.py` — **anti-eclipse**: минимум исходящих, диверсификация подсетей, бан.
- `chain/attack_lab.py` — 16 атак, все отражаются.
- `app/agents/` — ИИ-команда Scout→Analyst→Fixer→Verifier + Tx-Sentinel.
- `app/` — FastAPI: auth (JWT+API-ключи), rate-limit, квоты, лимит тела 2 МБ,
  routers (risk, phishing, audit, anomaly, behavioral, shield, wallets, chain,
  privacy, agents, network), аудит-лог.
- `extension/` — Chrome MV3. `dashboard/` — консоль + лендинг `/about`.

## Как проверять (обязательно)

```bash
pip install -r requirements.txt
python -m pytest                 # весь набор, ~135+ тестов, покрытие ~80%
python main.py attack            # 16/16 атак
alembic upgrade head
python main.py server            # http://127.0.0.1:8443 (консоль), /about, /docs
```

## Жёсткие правила

1. **Не выдавай зелёное за факт** — реально запускай тесты/атаки, показывай вывод.
2. Никакого регресса: перед коммитом `pytest` полностью зелёный.
3. Движки в `chain/`, `core/`, `ml/` — чистые, покрыты unit-тестами.
4. Секреты — только в `.env`; ключи не коммить.
5. Приватность/безопасность — честно документируй пределы (`docs/ATTACKS.md`, `docs/PRIVACY.md`).
6. Не ломай API без обновления тестов и README.

## Очередь работ (по приоритету)

1. **PQ-KEM (ML-KEM)** для stealth вместо X25519 + гибрид transport; тесты.
2. **Bulletproofs** (агрегированные range proofs) — компактнее/быстрее; сохранить soundness-тесты.
3. **Персистентность цепочки** в БД (blocks/txs/state) + восстановление при старте.
4. **P2P bootstrap** — сиды, handshake, ping, реальный gossip-тест между двумя процессами.
5. **Лёгкий кошелёк** (CLI/десктоп) и **мобильный** клиент.
6. **Обязательный shielded-путь** для переводов + адресная книга.
7. Метрики/экспорт (Prometheus), Sentry, structured logging (structlog уже в зависимостях).
8. Формальная верификация правил `validate_block`.
9. UI: `#privacy` и `#confidential` в консоли, экспорт proof в файл.

## Известные ограничения

- Цепочка живёт в памяти процесса (нужна персистентность, п.3).
- X25519 не PQ (п.1). Await на PQ-KEM.
- Узлы общаются HTTP без gossip-handshake (п.4).
- Fixer правит только Solidity; Vyper — только обнаружение.

## Первый шаг

Запусти `python -m pytest` и `python main.py attack`, убедись что зелено, затем
начни с пункта 1 (PQ-KEM). Веди короткий журнал изменений в `docs/CHANGELOG.md`.
