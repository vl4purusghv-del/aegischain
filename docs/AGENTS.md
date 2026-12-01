# ИИ-команда безопасности

Пайплайн авто-ремонта и защиты. Каждый агент изолирован и покрыт тестами.

## Состав

| Агент | Роль |
|-------|------|
| **Scout** | Статический поиск уязвимостей (движок аудита) |
| **Analyst** | Триаж, дедуп, приоритизация по CVSS |
| **Fixer** | Безопасные авто-патчи по правилам |
| **Verifier** | Повторный аудит, расчёт прироста score |
| **Tx-Sentinel** | Проверка транзакции перед отправкой |

## Оркестрация

`PatchTeam.run(code)` → Scout.scan → Analyst.triage → Fixer.fix → Verifier.verify.
Возвращает исходный/итоговый score, diff и отчёт. Патчи применяются только при
однозначном совпадении и отсутствии существующей защиты.

## Что умеет Fixer

- `tx.origin` → `msg.sender`
- фиксация плавающей pragma на `0.8.20`
- `ReentrancyGuard` (nonReentrant) на функции с внешним `.call`
- `onlyOwner` на `withdraw`/`kill`/`selfdestruct`
- проверки `address(0)`
- инъекция инфраструктуры `owner`/модификаторов/конструктора

## Tx-Sentinel

Проверяет: устаревший nonce, чужой `chain_id`, низкую комиссию, отсутствие
commit-reveal. Возвращает severity (`info`/`warn`/`critical`) и действия.

## Наблюдатель сети (без ИИ)

`app/agents/observer.py` — правила над счётчиками: всплеск tx, перегрузка мемпула,
крупный блок, высокий процент отклонённых. Права ограничены и обратимы: только
локальный троттлинг RPC на 60 с и уведомление; консенсус не меняется. Работает
при отключённом ИИ. Статус: `GET /api/v1/network/observer`. При троттлинге tx-
эндпоинты отдают 429.

## Backup

`app`-независимо: `Wallet.export_encrypted(password)` / `load_encrypted` —
PBKDF2-SHA256(200k)+Fernet, случайная соль. CLI: `python cli/chain.py backup <addr> <out> <pass>`,
`restore <file> <pass>`.

## API

```
POST /api/v1/agents/autoheal    {source_code, language}
POST /api/v1/agents/inspect-tx  {sender, nonce, fee, chain_id, commitment}
```

## Ограничения

Патчи rule-based, не заменяют человека: всегда ревьюьте diff. Fixer работает для
Solidity; Vyper — только обнаружение. Формальная верификация — в дорожной карте.
