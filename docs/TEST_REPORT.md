# TEST_REPORT

## Окружение

- Windows, Python 3.12, repo `ai-crypto-shield`.
- Devnet в памяти процесса; ключи/состояние — в `data/`.

## Выполненные проверки (эта сессия)

| Команда | Результат |
|---------|-----------|
| `pytest` (весь набор, `--timeout=150`) | PASS — 200 тестов |
| `python main.py attack` | 16/16 DEFENDED |
| `python main.py bft` | OK (4 валидатора: quorum, офлайн, 2+2 halt, recover, double-sign) |
| `python scripts/devnet.py check` | OK (4 узла: сходимость, офлайн/догон, finalized=3; раздел 2+2 → finality stall 5, heal + reconcile round → finality 7) |
| Живой рестарт: mine → стоп → старт → баланс | `balance=10000000000`, `height=1`, `supply_ok=True` |

## Свойства

- cap: genesis == MAX ok; > MAX отклоняется; premine=MAX → субсидия 0.
- инвариант: `issued/burned/outstanding`, `issued ≤ MAX`, балансы == outstanding.
- state_root: заполняется майнером, подмена отклоняется.
- персистентность: рестарт сохраняет баланс/высоту/ключа; инвариант ок.
- атаки: 16/16.

| docker compose devnet + check-docker | OK (split stall→heal 7, e2e) |

## Не запускалось / ограничено

- Межхостовой P2P devnet (нет инфраструктуры).
- Внешняя сверка FIPS/errata (нет сети).
- Нагрузка/латентность финализации на большом объёме — не измерялась.

## Вывод

Изменения денежной политики и персистентности проверены целевыми тестами.
Проект **не** объявляется готовым к реальным деньгам.
