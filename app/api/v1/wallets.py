"""Wallets-роутер: управление кошельками под защитой."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.api.deps import DB, CurrentUser
from app.integrations.blockchain import explorer_client
from app.models import TrackedWallet
from app.schemas import WalletCreate, WalletOut

router = APIRouter(prefix="/wallets", tags=["Wallets"])


@router.post("", response_model=WalletOut, status_code=status.HTTP_201_CREATED)
async def add_wallet(payload: WalletCreate, db: DB, user: CurrentUser):
    existing = await db.execute(
        select(TrackedWallet).where(
            TrackedWallet.owner_id == user.id,
            TrackedWallet.address == payload.address.lower(),
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status.HTTP_409_CONFLICT, "Wallet already tracked")

    wallet = TrackedWallet(
        owner_id=user.id,
        address=payload.address.lower(),
        chain=payload.chain,
        label=payload.label,
        protection_level=payload.protection_level,
    )
    db.add(wallet)
    await db.commit()
    await db.refresh(wallet)
    return wallet


@router.get("", response_model=list[WalletOut])
async def list_wallets(db: DB, user: CurrentUser):
    result = await db.execute(
        select(TrackedWallet).where(TrackedWallet.owner_id == user.id)
    )
    return list(result.scalars().all())


@router.delete("/{wallet_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_wallet(wallet_id: int, db: DB, user: CurrentUser):
    wallet = await db.get(TrackedWallet, wallet_id)
    if wallet is None or wallet.owner_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Wallet not found")
    await db.delete(wallet)
    await db.commit()


@router.get("/{wallet_id}/enrich")
async def enrich_wallet(wallet_id: int, db: DB, user: CurrentUser):
    """Ончейн-обогащение (Etherscan при наличии ключа)."""
    wallet = await db.get(TrackedWallet, wallet_id)
    if wallet is None or wallet.owner_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Wallet not found")

    info = await explorer_client.address_info(wallet.address)
    wallet.balance_wei = str(info.balance_wei)
    await db.commit()
    return {
        "address": info.address,
        "balance_eth": info.balance_wei / 1e18,
        "tx_count": info.tx_count,
        "age_hours": info.age_hours,
        "is_contract": info.is_contract,
        "explorer_enabled": explorer_client.enabled,
    }
