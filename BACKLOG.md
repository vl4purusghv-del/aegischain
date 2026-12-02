# BACKLOG

Статусы: DONE / WIP / TODO / BLOCKED. Приоритеты P0→P2.

## P0 — основа и безопасность

- DONE — лимит 21 000 000, единый учёт issued/burned, границы MAX±1, genesis-кап.
- DONE — детерминированный state_root + проверка.
- DONE — персистентность (снапшот/рестарт), сохранение ключей узла.
- DONE — финальность-чекпоинты, anti-eclipse P2P, supply-invariant, fuzz.
- DONE — гибридные PQ-подписи (Ed25519+WOTS+), звуковые тесты.
- DONE — один защитный агент: событие→проверяемое уведомление, без ИИ, ограниченные права (наблюдатель, обратимое троттлинг-право).
- DONE — зашифрованный backup/восстановление (PBKDF2+Fernet), тесты.
- DONE — матрица PQ-путей (docs/THREAT_MODEL.md).
- DONE — SignerGuard (анти-эквивокация, персистентно) + VoteTally (кворум 2/3, 2+2 без кворума, восстановление).
- DONE — BFT-симуляция 4 валидаторов (quorum/офлайн/2+2 halt/recover/double-sign), `main.py bft`.
- DONE — реальный 4-процессный devnet (порты/данные/БД на узел, mesh-сиды, синхронизация; e2e OK: сходимость, офлайн, догон).
- DONE — сетевые BFT-голоса (подписанные прекоммиты, кворум 2/3, финальность по сети; devnet e2e с finalized=3).
- DONE — view-change (раунды, `POST /chain/round`), weighted registry; e2e: раздел 2+2 → финальность встаёт, после лечения и нового раунда восстанавливается (finalized 5→7).
- DONE — АВТО- view-change по таймауту + ротация proposer; e2e heal восстанавливает финальность без ручного триггера.
- DONE — фазы prevote/commit (финальность только по commit-кворуму), детерминированная реконсиляция раунда.
- DONE — compose для Docker-сети (конфиг готов; демон не запущен — прогон не выполнялся).
- DONE — межконтейнерный Docker devnet (bridge-сеть, 4 узла): split→finality stall→heal resume, e2e OK.
- DONE — CI-джоба devnet (Linux, нативный запуск) + pinned deps (aiosqlite, email-validator, bcrypt 4.0.1).
- DONE — персистентный лок (locks.json) + тест рестарта/клона.
- DONE — batched confidential commit/verify (пакетно, независимые proof).
- DONE — GitHub Pages лендинг + README-бейджи/дисклеймер.
- DONE — нагрузка/фазз: p50 3.87с / p95 4.40с / p99 5.95с, фазз 150/150 без 5xx (`docs/BENCH.md`).
- TODO — истинные Bulletproofs; параллельная нагрузка несколькими отправителями.
- TODO — защита валидатора от двойного подписания после failover/клона (guard готов, нужен сетевой слой).

## P1 — продукт

- TODO — статусы перевода (отправлен/в блоке/финализирован) + квитанция.
- TODO — проверка адреса/сети/QR, адресная книга, предупреждение о новом получателе.
- TODO — понятная комиссия + подписываемый предел fee.
- TODO — доверенные checkpoint-ы (базово готово: POST/GET /chain/checkpoint, verify).
- TODO — диагностика/метрики/backup/restore, репетиция обновления.

## P2 — расширения

- DONE — PQ-KEM (ML-KEM-768) гибрид для stealth, анти-downgrade, тесты.
- TODO — Bulletproofs (агрегированные range proofs).
- TODO — опциональный shielded-путь по умолчанию, memo-шифрование.
- TODO — межхостовой devnet (если есть инфраструктура).

## Блокировки

- Внешняя сверка стандартов недоступна (сеть) — см. THREAT_MODEL.
