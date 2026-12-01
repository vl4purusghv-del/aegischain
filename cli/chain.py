"""AegisChain CLI — локальный кошелёк и работа с узлом (в памяти процесса)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import typer

from app.services.chain_service import UNIT, get_chain_service

app = typer.Typer(help="AegisChain wallet & node CLI")


@app.command()
def info():
    """Информация о цепочке."""
    i = get_chain_service().info()
    typer.echo(f"chain={i['chain_id']} height={i['height']} mempool={i['mempool_size']} difficulty={i['difficulty']}")


@app.command()
def new_wallet():
    """Создать кошелёк (в памяти узла)."""
    typer.echo(get_chain_service().create_wallet())


@app.command()
def faucet(address: str, amount: float = 100.0):
    """Пополнить адрес из faucet (в AEG)."""
    typer.echo(get_chain_service().faucet_drip(address, round(amount * UNIT))["txid"])


@app.command()
def balance(address: str):
    """Показать баланс."""
    typer.echo(f"{get_chain_service().balance(address) / UNIT:.8f} AEG")


@app.command()
def send(wallet: str, recipient: str, amount: float, fee: float = 0.0001, secret: str = ""):
    """Подписать и отправить перевод (в AEG)."""
    txid = get_chain_service().sign_and_submit(wallet, recipient, round(amount * UNIT), round(fee * UNIT), secret=secret)
    typer.echo(txid)


@app.command()
def mine():
    """Смайнить блок из мемпула."""
    b = get_chain_service().mine()
    typer.echo(f"mined height={b['header']['height']} hash={b['hash']} txs={len(b['transactions'])}")


@app.command()
def blocks(limit: int = 10):
    """Показать последние блоки."""
    for b in get_chain_service().chain_dump(limit):
        typer.echo(f"#{b['header']['height']} {b['hash'][:16]} txs={len(b['transactions'])}")


if __name__ == "__main__":
    app()
