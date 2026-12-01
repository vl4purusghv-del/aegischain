"""
AegisChain — персистентность цепочки (атомарный JSON-снапшот).

Сохраняет блоки, genesis-аллокацию, финальность. Запись атомарна (temp+replace).
Восстановление не пере-валидирует (доверенный локальный файл), состояние
пересчитывается лениво и детерминированно.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from chain.chain import Account, Chain
from chain.errors import ChainError
from chain.block import Block

FORMAT_VERSION = 1


def save_chain(chain: Chain, path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    ghash = chain.genesis_hash()
    genesis_state = chain.state_at(ghash)
    ordered = []
    for h in range(0, chain.max_height() + 1):
        for bh in chain.height_index.get(h, []):
            ordered.append(chain.blocks[bh].to_dict())
    data = {
        "version": FORMAT_VERSION,
        "chain_id": chain.chain_id,
        "premine": chain.premine,
        "finalized_hash": chain.finalized_hash,
        "genesis_alloc": {a: acc.balance for a, acc in genesis_state.items()},
        "blocks": ordered,
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load_chain(path: Path) -> Chain | None:
    path = Path(path)
    if not path.exists():
        return None
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if data.get("version") != FORMAT_VERSION:
        raise ChainError("unsupported chain snapshot version")

    chain = Chain(chain_id=data["chain_id"])
    chain.premine = int(data.get("premine", 0))
    chain.finalized_hash = data.get("finalized_hash", "")

    for bd in data["blocks"]:
        b = Block.from_dict(bd)
        bh = b.hash()
        chain.blocks[bh] = b
        chain.height_index.setdefault(b.header.height, []).append(bh)

    genesis = chain.blocks.get(chain.genesis_hash())
    if genesis is None:
        raise ChainError("corrupt snapshot: no genesis")
    chain._state_cache[genesis.hash()] = {
        a: Account(int(bal), 0) for a, bal in data.get("genesis_alloc", {}).items()
    }
    chain.check_supply_invariant()
    return chain
