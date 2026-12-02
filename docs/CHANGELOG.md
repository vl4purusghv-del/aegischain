# CHANGELOG

## Unreleased

### Changed
- Денежный лимит: 21 000 000 AEG (2.1e15 минимальных единиц). Premine учитывается
  в капе; субсидия обрезается остатком; при заполненном капе — 0.
- `audit_supply`: явные issued/burned/outstanding и проверка `issued ≤ MAX`.
- `block.header.state_root` вычисляется майнером и проверяется валидатором.

### Added
- `chain/store.py`: атомарный снапшот/восстановление цепочки и ключей.
- Сетевой агент-наблюдатель без ИИ (правила, обратимое троттлинг-право, 429).
- Зашифрованный backup ключей (PBKDF2-SHA256 200k + Fernet) и CLI backup/restore.
- `chain/validator.py`: SignerGuard (анти-эквивокация, персистентно), VoteTally (2/3 кворум).
- `chain/pq_kem.py`: гибрид X25519+ML-KEM-768 для stealth, анти-downgrade, тесты.
- Статусы/квитанции транзакций (submitted/mined/finalized).
- `chain/bft_sim.py` + `main.py bft`: безопасность/прогресс при <1/3 Byzantine.
- `scripts/devnet.py`: 4-узловой локальный devnet + e2e проверка сходимости/офлайна/догона.
- `GET /chain/blocks/range`, `POST /chain/sync`, периодическая синхронизация по `SEED_PEERS`.
- Доверенные checkpoints: `POST/GET /chain/checkpoint`, `GET /chain/checkpoint/verify` (light-client база).
- Сетевые BFT-голоса: `POST /chain/vote`, `GET /chain/consensus`; финальность по кворуму 2/3, SignerGuard.
- Lock/unlock при view-change.
- Персистентный лок (locks.json), batched confidential commit/verify, GitHub Pages лендинг, README-бейджи.
- View-change: раунды (`POST /chain/round`), weighted registry; e2e раздел 2+2 halt → heal → resume.
- Персистентность сервиса; тест рестарта; observer-тесты; wallet-backup-тесты.
- Границы MAX±1, premine-cap, capacity, state-root, snapshot-тесты.
- AGENT_STATE / BACKLOG / THREAT_MODEL / RUNBOOK / TEST_REPORT.

### Fixed
- `validate_block` не учитывал coinbase в state → расхождение state root.
- Фаззер: фиксированная сложность и достаточный запас one-time листьев.
