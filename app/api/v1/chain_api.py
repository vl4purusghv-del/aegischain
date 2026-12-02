"""AegisChain — API-роутер (кошельки, транзакции, блоки, майнинг)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field

from starlette.concurrency import run_in_threadpool

from app.api.deps import CurrentUser, NodeToken
from app.agents.observer import observer
from app.services.chain_service import UNIT, get_chain_service
from app.services.events import notify
from chain.block import Block
from chain.errors import ChainError
from chain.transaction import Transaction

router = APIRouter(prefix="/chain", tags=["AegisChain"])


class FaucetReq(BaseModel):
    address: str = Field(min_length=6)


class TxSignReq(BaseModel):
    wallet: str = Field(min_length=6)
    recipient: str = Field(min_length=6)
    amount: float = Field(gt=0, description="Сумма в AEG")
    fee: float = Field(default=0.0001, ge=0, description="Комиссия в AEG")
    memo: str = ""
    secret: str = Field(default="", description="Секрет для commit-reveal анти-фронтраннинга")


class RawTxReq(BaseModel):
    tx: dict


@router.get("/info")
async def info():
    return get_chain_service().info()


@router.get("/blocks")
async def blocks(limit: int = 20):
    return get_chain_service().chain_dump(min(limit, 100))


@router.get("/blocks/range")
async def blocks_range(from_: int = Query(0, alias="from"), limit: int = 100):
    return get_chain_service().blocks_range(from_, min(limit, 200))


class SyncReq(BaseModel):
    peers: list[str] = Field(default_factory=list)


@router.post("/sync")
async def sync(payload: SyncReq, _nt: NodeToken):
    svc = get_chain_service()
    out = []
    for p in payload.peers[:16]:
        out.append(await svc.sync_from_peer(p))
    return {"results": out, "height": svc.height}


@router.get("/balance/{address}")
async def balance(address: str):
    svc = get_chain_service()
    return {"address": address, "balance_units": svc.balance(address),
            "balance_aeg": svc.balance(address) / UNIT}


@router.get("/nonce/{address}")
async def nonce(address: str):
    return {"address": address, "nonce": get_chain_service().nonce(address)}


@router.get("/mempool")
async def mempool():
    svc = get_chain_service()
    return {"size": svc.mempool.size(),
            "txs": [t.to_dict() for t in svc.mempool.all()]}


@router.get("/supply-audit")
async def supply_audit():
    return get_chain_service().chain.audit_supply()


@router.get("/tx/{txid}/status")
async def tx_status(txid: str):
    return get_chain_service().tx_status(txid)


@router.get("/tx/{txid}/receipt")
async def tx_receipt(txid: str):
    st = get_chain_service().tx_status(txid)
    st["disclaimer"] = "RPC-ответ не является доказательством финализации; ориентируйтесь на finalized."
    return st


class CheckpointReq(BaseModel):
    height: int
    hash: str


@router.get("/checkpoints")
async def checkpoints():
    return get_chain_service().list_checkpoints()


@router.post("/checkpoint")
async def add_checkpoint(user: CurrentUser):
    return get_chain_service().add_checkpoint()


@router.get("/checkpoint/verify")
async def verify_checkpoint(height: int, hash: str):
    return {"ok": get_chain_service().verify_checkpoint(height, hash)}


@router.post("/wallet", status_code=status.HTTP_201_CREATED)
async def create_wallet(user: CurrentUser):
    svc = get_chain_service()
    addr = svc.create_wallet()
    return {"address": addr, "note": "Hybrid Ed25519+PQ key. Keep it secret; keys live in node memory."}


@router.post("/faucet")
async def faucet(payload: FaucetReq):
    try:
        return get_chain_service().faucet_drip(payload.address)
    except ChainError as e:
        raise HTTPException(400, str(e))


@router.post("/tx/sign")
async def sign_tx(payload: TxSignReq, user: CurrentUser):
    if observer.throttled():
        raise HTTPException(429, f"mempool throttled {observer.throttle_left()}s")
    svc = get_chain_service()
    try:
        txid = svc.sign_and_submit(
            payload.wallet, payload.recipient,
            round(payload.amount * UNIT), round(payload.fee * UNIT),
            payload.memo, payload.secret,
        )
    except ChainError as e:
        raise HTTPException(400, str(e))
    alerts = observer.on_tx(svc.mempool.size())
    if alerts:
        import asyncio
        for a in alerts:
            asyncio.create_task(notify(user.id, a["level"], a["title"], a["body"]))
    return {"txid": txid, "status": "submitted"}


@router.post("/tx/raw")
async def raw_tx(payload: RawTxReq, user: CurrentUser):
    if observer.throttled():
        raise HTTPException(429, f"mempool throttled {observer.throttle_left()}s")
    try:
        tx = Transaction.from_dict(payload.tx)
        txid = get_chain_service().submit(tx)
    except (ChainError, KeyError, ValueError) as e:
        raise HTTPException(400, str(e))
    svc = get_chain_service()
    alerts = observer.on_tx(svc.mempool.size())
    if alerts:
        import asyncio
        for a in alerts:
            asyncio.create_task(notify(user.id, a["level"], a["title"], a["body"]))
    return {"txid": txid, "status": "submitted"}


@router.post("/mine")
async def mine(user: CurrentUser):
    import asyncio
    from chain.p2p import manager
    try:
        block = await run_in_threadpool(get_chain_service().mine)
    except ChainError as e:
        raise HTTPException(400, str(e))
    asyncio.create_task(manager.broadcast_block(block))
    for a in observer.on_block(len(block["transactions"])):
        asyncio.create_task(notify(user.id, a["level"], a["title"], a["body"]))
    asyncio.create_task(_cast_and_broadcast(get_chain_service(), block["header"]["height"], block["hash"]))
    return block


async def _cast_and_broadcast(svc, height: int, block_hash: str) -> None:
    cons = svc.consensus()
    vote = cons.own_vote(height, block_hash)
    if vote:
        await cons.broadcast(vote, svc.peer_urls())


class VoteReq(BaseModel):
    height: int
    hash: str
    validator: str
    digest: str = ""
    phase: str = "prevote"
    round: int = 0
    signature: dict


@router.post("/vote")
async def receive_vote(payload: VoteReq, _nt: NodeToken):
    import asyncio
    svc = get_chain_service()
    cons = svc.consensus()
    r_before = cons.current_round(payload.height)
    res = cons.receive(payload.model_dump())
    if res.get("ok") and res.get("round", 0) > r_before:
        pv = cons.own_vote(payload.height, payload.hash, res["round"], "prevote")
        if pv:
            asyncio.create_task(cons.broadcast(pv, svc.peer_urls()))
    if res.get("prevote_quorum") and res.get("ok"):
        cv = cons.own_vote(payload.height, payload.hash, res["round"], "commit")
        if cv:
            asyncio.create_task(cons.broadcast(cv, svc.peer_urls()))
    return res


@router.get("/consensus")
async def consensus_status():
    return get_chain_service().consensus().status()


class RoundReq(BaseModel):
    height: int
    round: int | None = None


@router.post("/round")
async def advance_round(payload: RoundReq, _nt: NodeToken):
    import asyncio
    svc = get_chain_service()
    cons = svc.consensus()
    r = cons.set_round(payload.height, payload.round) if payload.round is not None else cons.advance_round(payload.height)
    tip = svc.chain.best_block()
    vote = cons.own_vote(tip.header.height, tip.hash(), r, "prevote")
    if vote:
        asyncio.create_task(cons.broadcast(vote, svc.peer_urls()))
    return {"round": r, "height": tip.header.height}


@router.post("/block")
async def add_block(payload: RawTxReq, _nt: NodeToken):
    """Принять внешний блок (P2P-совместимость)."""
    import asyncio
    raw = payload.tx
    if not isinstance(raw, dict):
        raise HTTPException(400, "block must be an object")
    if "header" not in raw or not isinstance(raw["header"], dict):
        raise HTTPException(400, "missing/invalid header")
    txs = raw.get("transactions", [])
    if not isinstance(txs, list) or not all(isinstance(t, dict) for t in txs):
        raise HTTPException(400, "transactions must be a list of objects")
    try:
        block = Block.from_dict(raw)
        svc = get_chain_service()
        ok = await run_in_threadpool(svc.add_external_block, block)
        if ok:
            asyncio.create_task(_cast_and_broadcast(svc, block.header.height, block.hash()))
        return {"accepted": ok, "hash": block.hash(), "height": block.header.height}
    except (ChainError, KeyError, ValueError, TypeError) as e:
        raise HTTPException(400, str(e))
