# RUNBOOK (devnet)

Рабочая директория: `C:\Users\Владислав\ai-crypto-shield`.

## Установка

```powershell
python -m pip install -r requirements.txt
alembic upgrade head
```

## Запуск узла/API

```powershell
$env:PYTHONPATH="$PWD"
python main.py server
```
Консоль: http://127.0.0.1:8443/ · лендинг: /about · OpenAPI: /docs

## Проверки

```powershell
python -m pytest
python main.py attack
python main.py bft        # BFT-симуляция 4 валидаторов
```

## Деньги и цепочка (API)

```powershell
# регистрация/логин → TOKEN
curl -s localhost:8443/api/v1/auth/register -H 'Content-Type: application/json' -d '{"email":"me@x.io","password":"Str0ngPass1"}'
# кошелёк, faucet, майнинг
curl -X POST localhost:8443/api/v1/chain/wallet  -H "Authorization: Bearer $TOKEN"
curl -X POST localhost:8443/api/v1/chain/faucet  -H "Authorization: Bearer $TOKEN" -d '{"address":"<addr>"}'
curl -X POST localhost:8443/api/v1/chain/mine    -H "Authorization: Bearer $TOKEN"
curl       localhost:8443/api/v1/chain/supply-audit

# доверенные checkpoints (для light client; доверие явное)
curl -X POST localhost:8443/api/v1/chain/checkpoint -H "Authorization: Bearer $TOKEN"
curl       localhost:8443/api/v1/chain/checkpoints
```

## Персистентность

Состояние: `data/chain_state.json`, ключи узла: `data/node_keys.json`.
Оба сохраняются после майнинга/блоков. Сброс devnet — удалить оба файла (ключи и
история пропадут) при остановленном узле.

## Диагностика

```powershell
curl localhost:8443/api/v1/chain/info
curl localhost:8443/api/v1/network/health
```

## Остановка

`Ctrl+C`. Файлы уже на диске (атомарная запись).

## 4-узловой devnet (локально)

```powershell
$env:PYTHONPATH="$PWD"
python scripts/devnet.py up
python scripts/devnet.py status
python scripts/devnet.py check   # сходимость, офлайн узла, догон
python scripts/devnet.py down
```
Каталоги/БД/порты на узел (8501–8504), общий genesis копируется заранее,
mesh-сиды через `SEED_PEERS`, синхронизация каждые 5 с. Узлы обмениваются
подписанными прекоммитами (SignerGuard), блок финализируется по кворуму 2/3;
`check` подтверждает финальность, а также безопасный раздел 2+2 (финальность
встаёт) и восстановление после лечения через новый раунд (view-change).
Один хост ≠ децентрализация.

## Docker-сеть (опционально)

`docker-compose.devnet.yml` поднимает те же 4 узла в bridge-сети (порты 8601–8604).
Прогнано: раздел 2+2 стопорит финальность, лечение + реконсиляция поднимает до 7 — OK.
```powershell
$env:PYTHONPATH="$PWD"
python scripts/devnet.py up; python scripts/devnet.py down   # подготовить shared genesis
$env:DEVNET_DOCKER="1"; $env:DEVNET_PORTS="8601,8602,8603,8604"
python scripts/devnet.py up-docker
python scripts/devnet.py check-docker
python scripts/devnet.py down-docker
```

## Ограничения

- Один процесс, без P2P-межхоста. Перезапуск с теми же файлами сохраняет историю.
- Ключи в JSON без шифрования (TODO: зашифрованный backup).
