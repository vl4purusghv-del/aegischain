# AGENT_STATE

## Факт (эта сессия)

- Репозиторий инициализирован в git, baseline commit `bc476ab`.
- **Денежная политика:** лимит изменён на **21 000 000 AEG** (= 2.1e15 минимальных
  единиц, 8 знаков). Единый учёт: `premine + emitted = issued ≤ MAX`, `burned`,
  `outstanding = issued − burned`. Кап проверяется и на genesis, и на эмиссии.
  `audit_supply` считает `issued/burned/outstanding` и флаг `ok`.
- **Персистентность:** `chain/store.py` — атомарный JSON-снапшот (temp+fsync+replace),
  восстановление цепочки и ключей узла/кошельков; сервис сохраняет после майнинга и
  внешних блоков. Тест «рестарт сохраняет балансы/историю» проходит.
- **Детерминизм:** детерминированный `state_root` (пост-состояние, сортировка по
  адресу) вычисляется майнером и проверяется валидатором; подмена отклоняется.
- Тесты: добавлены границы MAX/MAX+1, premine, capacity, инвариант, состояние,
  снапшот/рестарт. Прогон идёт.

## Изменённые правила

- `MAX_SUPPLY = 21_000_000 * UNIT`; premine учитывается в капе; субсидия обрезается
  остатком `MAX − premine − emitted`; при заполненном капе субсидия = 0 (только fees).
- `state_root` включён в заголовок; пустой корень допускается только у старых
  ручных тест-блоков (у майнера всегда заполнен).

## Блокировки

- Нет доступа к внешним сетям для сверки актуальности FIPS/errata (пометка в
  THREAT_MODEL).
- Полный прогон долгий на чистом Python; в работе — оптимизация/тайминги.

## Добавлено (эта сессия)

- **PQ-KEM:** stealth переведён на гибрид X25519 + ML-KEM-768 (FIPS 203, kyber-py
  1.2.0), ML-KEM-компонент обязателен (анти-downgrade), тесты.
- **Статусы tx:** submitted/mined/finalized + квитанция; `finalized` строго по
  финальности, не по ответу RPC.
- **BFT-симуляция:** 4 валидатора, quorum/офлайн/2+2 halt/recover/double-sign
  (`python main.py bft`), SignerGuard + VoteTally.

- **Сетевые BFT-голоса:** подписанные прекоммиты через `/chain/vote`, кворум 2/3,
  финальность по сети (`force_finalize`), SignerGuard на узел. Devnet e2e:
  finalized=3 на всех узлах, офлайн/догон.

- **Docker-сеть:** `docker-compose.devnet.yml` + `up-docker/check-docker/down-docker`; **прогнано межконтейнерно**: split→finality stall→heal 7, OK. Deps запинены.

## Точное следующее действие

1. Зафиксировать результат docker-прогона; CI-джоба devnet.
2. Lock/unlock при view-change.
3. Bulletproofs.

Все проверки: `pytest` (191), `main.py attack` 16/16, `main.py bft` OK,
`scripts/devnet.py check` OK (финальность по кворуму).
