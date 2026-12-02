# Аудит безопасности API и P2P — AegisChain

- Ветка: `audit/api-p2p`. Master не сливается.
- Ограничение: `chain/chain.py`, эмиссия, genesis, денежные инварианты и токеномика
  не менялись.
- Метод: чтение кода + воспроизведения через ASGI/локальный сервер. Скрипты:
  `scripts/audit_*.py`. Позитивные контроли выполнены.
- Статусы: **ВОСПРОИЗВЕДЕНО** / по коду.

## Сводка

| ID | Sev | Область | Статус |
|----|-----|---------|--------|
| A1 | High | Блокировка event loop тяжёлыми ручками | ФИКС (threadpool) |
| A2 | High | Дефолтный `SECRET_KEY` + 4 воркера | ВОСПРОИЗВЕДЕНО |
| A3 | Medium | Scopes API-ключей не проверяются | ФИКС |
| A4 | Medium | Истёкшие API-ключи принимаются | ФИКС |
| A5 | Medium | Суточная квота не персистится | ФИКС |
| A6 | Medium | P2P-мутации без токена + SSRF | ФИКС (node-token) |
| A7 | Medium | Анонимный `/chain/round` (view-change спам) | ВОСПРОИЗВЕДЕНО |
| A8 | Medium | Кривой тип `transactions` → HTTP 500 | ВОСПРОИЗВЕДЕНО |
| A9 | Medium | Пустой `state_root` принимается | ВОСПРОИЗВЕДЕНО |
| A10 | Medium | Полный snapshot цепи на каждый внешний блок | ВОСПРОИЗВЕДЕНО (замер) |
| A11 | Medium | Ноты публичны/без владельца | ФИКС |
| A12 | Medium | CORS `*` вместе с credentials | ВОСПРОИЗВЕДЕНО |
| A13 | Low | Нет валидации peer-URL | ФИКС |
| A14 | Low | P2P под общим лимитом 120/мин | ВОСПРОИЗВЕДЕНО |
| A15 | Low | Приватные ключи в plaintext `node_keys.json` | ВОСПРОИЗВЕДЕНО |
| A16 | Low | Публичные инфо-ручки | ВОСПРОИЗВЕДЕНО |
| A17 | Low | Утечка текста исключений в dev | ВОСПРОИЗВЕДЕНО |
| A18 | Low | `transactions={}` принимается | ВОСПРОИЗВЕДЕНО |
| A19 | Low | Enumeration email по 409 | ВОСПРОИЗВЕДЕНО |
| A20 | Low | Нет отдельного лимита/локаута на login | по коду |
| A21 | Low | Checkpoint может добавлять любой пользователь | по коду |

---

## A1. Тяжёлые синхронные ручки блокируют event loop

- Файлы: `app/api/v1/privacy_api.py:70` (`conf_commit`), `app/api/v1/agents_api.py:32`,
  `app/api/v1/chain_api.py:174` (`mine`), `app/main.py` (async-воркер 1).
- Воспроизведение: `python scripts/audit_block.py` (поднять сервер на 8512).
  Idle health ≈0.002 c; во время `confidential/commit` — health max **0.684 c**,
  сама ручка 0.734 c.
- Последствия: один клиент range-proof/аудитом блокирует API целиком (DoS на воркере).
- Исправление: вынести CPU-работу в `run_in_threadpool`/процесс-пул, ограничить
  параллелизм, отдельный лимит на тяжёлые ручки.

## A2. `SECRET_KEY` генерируется случайно на процесс

- Файлы: `app/config.py:36` (`default_factory=token_urlsafe`), `Dockerfile:28`
  (`--workers 4`), `docker-compose.yml` (env есть), `docker-compose.devnet.yml`.
- Воспроизведение: два запуска `Settings().SECRET_KEY` дают разные значения:
  `-2VkXO9t74WN` и `kz4zco1tC4C3`.
- Последствия: при 4 воркерах/перезапуске без `SECRET_KEY` токены, выданные одним
  воркером, невалидны в другом — случайные 401; ломается auth.
- Исправление: обязательный `SECRET_KEY` вне test/dev, fail-fast; прокидывать один
  во все воркеры; в compose/Dockerfile задать явно.

## A3. Scopes API-ключей не проверяются

- Файлы: `app/api/deps.py` (`get_current_user`, ключи), `app/models` (`ApiKey.scopes`).
- Воспроизведение: ключ `scopes="read"` → `POST /chain/mine` → **200**.
- Последствия: read-ключ выполняет write (mine/tx в будущем), нарушение least privilege.
- Исправление: зависимость `require_scope("assess"/"write"/"admin")`, парсинг scopes,
  проверка в ручках; дефолт — минимальные права.

## A4. Истёкшие API-ключи принимаются

- Файл: `app/api/deps.py` (`_user_from_api_key`), поле `ApiKey.expires_at` не читается.
- Воспроизведение: `scripts/audit_repro.py` (G): ключ с `expires_at` в прошлом →
  `GET /auth/me` → **200**.
- Последствия: скомпрометированный/просроченный ключ работает бессрочно.
- Исправление: проверять `expires_at` → 401; учитывать в списке/реvoke.

## A5. Суточная квота обходится

- Файлы: `app/api/deps.py:85-99` (инкремент), `app/database.py:get_db` (нет commit).
- Воспроизведение: `scripts/audit_repro.py` (H): quota=1, calls=0, два `/auth/me` →
  **200, 200**, в БД `api_calls_today=0`.
- Последствия: суточный лимит не работает на ручках без собственного commit.
- Исправление: отдельный commit/`UPDATE ... SET calls=calls+1` в зависимости или
  квота в Redis с TTL; сбрасывать атомарно.

## A6. Анонимные P2P-мутации и SSRF

- Файлы: `app/api/v1/network_api.py:41,53` (POST/DELETE peers без auth),
  `app/api/v1/chain_api.py:55` (`/chain/sync` без auth),
  `app/services/chain_service.py:sync_from_peer` (httpx на произвольный URL).
- Воспроизведение: `scripts/audit_repro.py` (A): анонимные add/del peer и sync → 200;
  sync ходит на заданный URL, возвращает ошибку из httpx.
- Последствия: перехват пиров (eclipse), SSRF к внутренним сервисам, амплификация
  запросов, шум в логах.
- Исправление: auth (или подпись узла) на мутации; allowlist схем/сетей, таймауты,
  лимит размера ответа, нормализация URL, отдельный лимит.
- **Исправлено:** опциональный `X-Node-Token` (config `NODE_TOKEN`) на `/network/peers`,
  `/chain/sync`, `/chain/round`, `/chain/block`, `/chain/vote`; при заданном токене
  аноним получает 403. Devnet/CI передают токен. Для прода — задать обязательно.

## A7. Анонимный `/chain/round`

- Файл: `app/api/v1/chain_api.py:234`.
- Воспроизведение: POST без токена → **200**.
- Последствия: любой поднимает раунды → лишние голоса/нагрузка, wasted rounds.
- Исправление: auth или подпись узла; дебаунс (не чаще N/сек).

## A8. Неверный тип `transactions` → 500

- Файлы: `chain/block.py:100` (`Transaction.from_dict(t)`), `app/api/v1/chain_api.py:252`
  (ловит только `ChainError/KeyError/ValueError`).
- Воспроизведение: `scripts/audit_types.py`: `transactions=[1,2]` → **500**
  `'int' object is not subscriptable`.
- Последствия: P2P/клиент получает 500 вместо 400, ретраи, шум; в prod — скрытый текст.
- Исправление: валидировать структуру (list of dict) и типы полей, ловить `TypeError`.

## A9. Пустой `state_root` принимается

- Файл: `chain/chain.py:validate_block` (проверка только если непусто) — файл чужой.
- Воспроизведение: `scripts/audit_repro.py` (I): валидный блок без `state_root` → **200**.
- Последствия: внешний узел может не подтверждать state root; ослаблен контроль состояния.
- Исправление (предложить владельцу chain.py): требовать непустой root у всех блоков,
  кроме genesis; обновить тест-хелперы.

## A10. Полный snapshot на каждый внешний блок

- Файлы: `app/services/chain_service.py` (`add_external_block` → `_save`),
  `chain/store.py:save_chain` (сериализует всю цепь).
- Замер: `save_chain` на 400 пустых блоках — 0.01 c, 172 КБ; рост линейный, вставка
  тормозит как O(N) на блок (при 10k блоков — сотни мс на блок).
- Последствия: квадратичный ingest, DoS диском/CPU потоком валидных блоков.
- Исправление: инкрементальная запись (БД/append-лог), периодический snapshot,
  батч-commit.

## A11. Приватные ноты публичны и не привязаны к владельцу

- Файлы: `app/api/v1/privacy_api.py:43` (GET notes без auth), `:49` (spend без привязки),
  `app/services/privacy_service.py` (ключ — `stealth_id`).
- Воспроизведение: `scripts/audit_notes.py`: анонимный GET отдаёт amount/nullifier;
  Bob тратит ноту Alice → **200**.
- Последствия: утечка сумм, чужой тратит ноту (релиз), нет owner-модели.
- Исправление: `owner_id` у stealth/notes; auth на notes; проверка владельца в spend.
- **Исправлено:** `stealth_id` привязан к `user.id`; notes требуют auth; чужой доступ → 403.

## A12. CORS `*` + credentials

- Файл: `app/main.py:115-116` (`allow_origins=["*"]`, `allow_credentials=True`).
- Воспроизведение: `scripts/audit_repro.py` (C): `allow-origin: *`,
  `allow-credentials: true`.
- Последствия: при `*` браузер не шлёт cookies/credentials; путаница в интеграциях.
- Исправление: явный список origin в prod, либо `*` без credentials.

## A13. Нет валидации peer-URL

- Файл: `chain/p2p.py:add`, `app/api/v1/network_api.py:PeerReq` (только min_length).
- Воспроизведение: `scripts/audit_urls.py`: приняты `1.2.3.4:8443`, `http://u:p@host`,
  `http://x/#frag`; `ftp://` падает позже при sync.
- Последствия: «мёртвые» пиры, потеря пути при `f"{peer}/api/..."`, утечка кредов в ошибках.
- Исправление: `urlparse`, требовать http(s)+host, нормализовать, хранить только origin.

## A14. P2P под общим лимитом

- Файл: `app/main.py` (SlowAPIMiddleware, `default_limits` 120/мин).
- Воспроизведение: `scripts/audit_p2p_limit.py`: 50 POST `/chain/block` → далее **20×429**.
- Последствия: при догоне/всплеске голосов узел сам себя режет (по маршруту).
- Исправление: исключить/повысить лимит для `/chain/block|vote|sync`, отдельный
  per-peer лимит.

## A15. Приватные ключи в plaintext

- Файлы: `app/services/chain_service.py:_save` (пишет `node_keys.json` со всеми
  кошельками), `chain/wallet.py:save` (chmod только CLI-путь).
- Воспроизведение: создать кошелёк → в `node_keys.json` есть `ed25519` (64 hex) и
  `chains` приватных ключей всех кошельков.
- Последствия: чтение файла = кража всех ключей; нет шифрования at-rest по умолчанию.
- Исправление: шифровать store паролем/DPAPI, chmod/ACL, ограничить каталог.

## A16–A21 (низкие)

- A16: публичны `/chain/blocks`, `/chain/supply-audit`, `/stats`, `/chain/tx/{id}/status`
  (`scripts/audit_repro.py` B, 200) — приемлемо, но отметить.
- A17: `app/main.py:172` — в dev отдаётся `str(exc)` (видели текст bcrypt).
- A18: `transactions={}` принимается как пустой (`scripts/audit_types.py`).
- A19: register 409 раскрывает существующий email.
- A20: login только под общим лимитом; нет локаута/капчи.
- A21: `POST /chain/checkpoint` — любой аутентифицированный; checkpoints не подписаны.

---

## Подтверждённые положительные контроли

- Rate limit работает: при 50/мин — 49×200, затем 429 (`scripts/audit_repro.py` J).
- Ограничение тела 2 МБ → **413** (`tests/test_api.py::test_payload_too_large`).
- RBAC: audit-логи только admin (403 пользователю) — тест проходит.
- Агенты требуют auth (401) — `scripts/audit_repro.py` D.
- Пароли bcrypt, ключи HMAC-хеш, JWT с разделением типов; `X-API-Key`/Bearer.
- Валидация блока: PoW, merkle, время (median/дрейф), сложность, подписи, баланс,
  nonce/replay, `state_root` при наличии.
- Мемпул: лимит, min fee, RBF только выше; голоса проверяются и идемпотентны.
- Security-заголовки, 2 МБ cap, блокировка двойного подписания.

## Исправления в ветке (проверены)

Ветка `audit/api-p2p`, тесты `tests/test_audit_fixes.py` (9) + полный набор.

- A1: тяжёлые ручки (`mine`, `block`, audit, agents autoheal, confidential*) вынесены
  в `run_in_threadpool` — CPU вне event loop.
- A2: `SECRET_KEY` обязателен вне dev/test (fail-fast); `ENV` в Dockerfile.
- A3/A4/A5: проверка scopes (write для мутаций), проверка `expires_at`, commit квоты.
- A6/A7: node-token на P2P-мутации; devnet/CI шлют токен.
- A8: строгая проверка типа блока/`transactions` → 400 вместо 500.
- A11: владелец нот, auth на notes, 403 чужому.
- A12: `allow_credentials` выключается при wildcard-origin.
- A13: валидатор peer-URL (только http(s), нормализация origin).

Осталось (в отчёте): A9 (нужен `chain.py`), A10 (персистентность инкрементом),
A14 (отдельный лимит P2P), A15 (шифрование ключей), A16–A21 (низкие).

## Приоритет исправлений

1. A1 (event loop), A2 (SECRET_KEY) — доступность/auth.
2. A3/A4/A5 — авторизация и лимиты.
3. A6/A7/A8/A9 — P2P/парсинг.
4. A10–A15 — устойчивость/хранение.
