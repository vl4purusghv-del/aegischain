"""
AI Crypto Shield — CLI Tool
Консольный интерфейс для быстрой проверки без API.
"""

import sys
import json
from pathlib import Path

# Добавляем корень в PYTHONPATH
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress
from rich.syntax import Syntax
from rich import print as rprint

from config import APP_NAME, VERSION

app = typer.Typer(
    name="shield",
    help=f"{APP_NAME} CLI — Command-line security toolkit",
)
console = Console()


def banner():
    return f"=== AI CRYPTO SHIELD v{VERSION} ===\nBlockchain Security Command Center"


# ==================== RISK COMMANDS ====================

@app.command()
def check_tx(
    from_addr: str = typer.Option(..., "--from", "-f", help="Адрес отправителя"),
    to_addr: str = typer.Option(..., "--to", "-t", help="Адрес получателя"),
    value: float = typer.Option(..., "--value", "-v", help="Сумма в ETH"),
    chain: str = typer.Option("ethereum", "--chain", "-c", help="Блокчейн"),
    gas: float = typer.Option(0.0, "--gas", "-g", help="Цена газа (Gwei)"),
    data: str = typer.Option("", "--data", "-d", help="Input data транзакции"),
):
    """
    Оценить риск одной транзакции.
    """
    from core.risk_engine import RiskEngine, TransactionContext

    console.print(banner(), style="bold")

    engine = RiskEngine()
    ctx = TransactionContext(
        from_address=from_addr,
        to_address=to_addr,
        value_eth=value,
        chain=chain,
        gas_price_gwei=gas,
        data=data,
    )

    with Progress() as progress:
        task = progress.add_task("[cyan]Анализирую транзакцию...", total=1)
        result = engine.assess(ctx)
        progress.update(task, completed=1)

    # Вывод результата
    risk_colors = {
        "low": "green",
        "medium": "yellow",
        "high": "red",
        "critical": "bold red",
    }
    color = risk_colors.get(result.risk_level.value, "white")

    panel = Panel.fit(
        f"[{color}]Risk Score: {result.risk_score:.2%}[/{color}]\n"
        f"[{color}]Level: {result.risk_level.value.upper()}[/{color}]\n\n"
        f"* {result.recommendation}\n\n"
        f"ID Assessment: {result.assessment_id}\n"
        f"BLOCK: {'YES' if result.should_block else 'NO'}\n"
        f"2FA Required: {'YES' if result.requires_2fa else 'NO'}",
        title="Transaction Risk Assessment",
        border_style=color,
    )
    console.print(panel)

    if result.flags_triggered:
        table = Table(title="Triggered Risk Flags")
        table.add_column("Flag", style="cyan")
        table.add_column("Detail", style="yellow")

        for flag in result.flags_triggered:
            detail = result.flags_details.get(flag, "")
            table.add_row(flag, detail)

        console.print(table)


# ==================== PHISHING COMMANDS ====================

@app.command()
def check_url(
    url: str = typer.Argument(..., help="URL для проверки"),
):
    """
    Проверить URL на фишинг.
    """
    from ml.phishing_detector import PhishingDetector

    console.print(banner(), style="bold")

    detector = PhishingDetector()

    with Progress() as progress:
        task = progress.add_task("[cyan]Проверяю URL...", total=1)
        result = detector.analyze_url(url)
        progress.update(task, completed=1)

    verdict_color = "red" if result.is_phishing else "green"
    verdict_text = "[PHISHING!]" if result.is_phishing else "[SAFE]"

    panel = Panel.fit(
        f"URL: {result.url}\n"
        f"[{verdict_color}]Verdict: {verdict_text}[/{verdict_color}]\n"
        f"Confidence: {result.confidence:.2%}\n"
        f"Target Brand: {result.target_brand or 'N/A'}\n"
        f"Analysis: {result.analysis_time_ms:.1f}ms\n\n"
        f"* {result.recommendation}",
        title="URL Phishing Check",
        border_style=verdict_color,
    )
    console.print(panel)

    if result.risk_factors:
        table = Table(title="Risk Factors")
        table.add_column("#", style="dim")
        table.add_column("Factor", style="yellow")
        for i, factor in enumerate(result.risk_factors, 1):
            table.add_row(str(i), factor)
        console.print(table)


# ==================== AUDIT COMMANDS ====================

@app.command()
def audit(
    file: Path = typer.Argument(..., help="Путь к .sol или .vy файлу"),
):
    """
    Аудировать смарт-контракт на уязвимости.
    """
    from core.smart_contract_auditor import SmartContractAuditor

    console.print(banner(), style="bold")

    if not file.exists():
        console.print(f"[red]Файл не найден: {file}[/red]")
        raise typer.Exit(1)

    source = file.read_text(encoding="utf-8", errors="ignore")
    language = "solidity" if file.suffix == ".sol" else "vyper" if file.suffix == ".vy" else "solidity"

    auditor = SmartContractAuditor()

    with Progress() as progress:
        task = progress.add_task(f"[cyan]Аудирую {file.name}...", total=1)
        report = auditor.quick_scan(source, language)
        progress.update(task, completed=1)

    # Score
    score_color = "green" if report.security_score >= 90 else "yellow" if report.security_score >= 70 else "red"
    console.print(Panel(
        f"[{score_color}]Security Score: {report.security_score:.0f}/100[/{score_color}]",
        title=f"Audit: {file.name}"
    ))

    console.print(f"[bold]{report.summary}[/bold]\n")

    # Уязвимости
    if report.vulnerabilities:
        sev_colors = {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "cyan",
            "INFO": "dim",
        }

        table = Table(title=f"Found: {len(report.vulnerabilities)} vulnerabilities")
        table.add_column("ID", style="dim")
        table.add_column("Severity")
        table.add_column("Title")
        table.add_column("Line")
        table.add_column("CWE")

        for v in report.vulnerabilities:
            sev_color = sev_colors.get(v.severity.value, "white")
            table.add_row(
                v.id,
                f"[{sev_color}]{v.severity.value}[/{sev_color}]",
                v.title,
                str(v.line_number),
                v.cwe_id
            )

        console.print(table)

        # Детали
        for v in report.vulnerabilities:
            console.print(f"\n[bold]{v.id}: {v.title}[/bold]")
            console.print(f"  {v.description}")
            console.print(f"  [green]Fix: {v.fix_suggestion}[/green]")
            if v.code_snippet:
                console.print(f"  [dim]Code: {v.code_snippet}[/dim]")

    # Recommendations
    console.print("\n[bold]Recommendations:[/bold]")
    for rec in report.recommendations:
        console.print(f"  • {rec}")


# ==================== SHIELD COMMAND ====================

@app.command()
def protect(
    from_addr: str = typer.Option(..., "--from", "-f"),
    to_addr: str = typer.Option(..., "--to", "-t"),
    value: float = typer.Option(..., "--value", "-v"),
    url: str = typer.Option("", "--url", "-u"),
    chain: str = typer.Option("ethereum", "--chain", "-c"),
    gas: float = typer.Option(0.0, "--gas", "-g"),
):
    """
    Комплексная защита: проверяет всё сразу.
    """
    import requests

    console.print(banner(), style="bold")

    with Progress() as progress:
        task = progress.add_task("[cyan]SHIELD: Comprehensive check...", total=3)

        # 1. Risk
        from core.risk_engine import RiskEngine, TransactionContext
        engine = RiskEngine()
        ctx = TransactionContext(
            from_address=from_addr,
            to_address=to_addr,
            value_eth=value,
            chain=chain,
            gas_price_gwei=gas,
        )
        risk = engine.assess(ctx)
        progress.update(task, advance=1, description="[cyan][OK] Risk check done")

        # 2. Phishing
        if url:
            from ml.phishing_detector import PhishingDetector
            detector = PhishingDetector()
            phish = detector.analyze_url(url)
            progress.update(task, advance=1, description="[cyan][OK] Phishing check done")
        else:
            phish = None
            progress.update(task, advance=1, description="[cyan]>> Phishing skipped")

        progress.update(task, advance=1, description="[cyan][OK] Complete")

    # Composite verdict
    scores = [risk.risk_score]
    if phish:
        scores.append(phish.confidence)

    composite = max(scores)

    if composite >= 0.85:
        verdict = "BLOCK"
        verdict_color = "bold red"
    elif composite >= 0.5:
        verdict = "WARN"
        verdict_color = "yellow"
    else:
        verdict = "APPROVE"
        verdict_color = "green"

    console.print(Panel(
        f"[{verdict_color}]VERDICT: {verdict}[/{verdict_color}]\n"
        f"Composite Score: {composite:.2%}\n\n"
        f"Risk: {risk.risk_score:.2%} ({risk.risk_level.value})\n"
        f"Phishing: {phish.confidence:.2%}" if phish else f"Risk: {risk.risk_score:.2%}\nPhishing: N/A",
        title="SHIELD Verdict",
        border_style=verdict_color,
    ))

    if verdict == "BLOCK":
        console.print("\n[bold red]TRANSACTION BLOCKED![/bold red]")
        if risk.flags_triggered:
            console.print("Reasons:")
            for flag in risk.flags_triggered:
                console.print(f"  • {flag}")
    elif verdict == "WARN":
        console.print("\n[yellow][WARN] Additional verification required.[/yellow]")
    else:
        console.print("\n[green][OK] Transaction is safe.[/green]")


# ==================== UTILS ====================

@app.command()
def test():
    """
    Запустить self-test всех модулей.
    """
    console.print(banner(), style="bold")

    tests = []

    with Progress() as progress:
        task = progress.add_task("[cyan]Testing modules...", total=6)

        # Risk Engine
        try:
            from core.risk_engine import RiskEngine, TransactionContext
            engine = RiskEngine()
            ctx = TransactionContext(
                from_address="0x1234567890123456789012345678901234567890",
                to_address="0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b",
                value_eth=10.0,
            )
            result = engine.assess(ctx)
            tests.append(("Risk Engine", True, f"Score: {result.risk_score:.2%}, Flags: {len(result.flags_triggered)}"))
        except Exception as e:
            tests.append(("Risk Engine", False, str(e)))
        progress.update(task, advance=1)

        # Phishing Detector
        try:
            from ml.phishing_detector import PhishingDetector
            detector = PhishingDetector()
            r = detector.analyze_url("https://metamask-verify.com/restore")
            tests.append(("Phishing Detector", True, f"Detected: {r.is_phishing}, Score: {r.confidence:.2%}"))
        except Exception as e:
            tests.append(("Phishing Detector", False, str(e)))
        progress.update(task, advance=1)

        # Smart Contract Auditor
        try:
            from core.smart_contract_auditor import SmartContractAuditor
            auditor = SmartContractAuditor()
            code = '''
pragma solidity ^0.8.0;
contract Test {
    function withdraw() public {
        (bool success, ) = msg.sender.call{value: address(this).balance}("");
    }
}'''
            report = auditor.quick_scan(code)
            tests.append(("Contract Auditor", True, f"Score: {report.security_score:.0f}, Vulns: {len(report.vulnerabilities)}"))
        except Exception as e:
            tests.append(("Contract Auditor", False, str(e)))
        progress.update(task, advance=1)

        # Anomaly Detector
        try:
            from core.anomaly_detector import AnomalyDetector
            det = AnomalyDetector()
            tests.append(("Anomaly Detector", True, "Initialized"))
        except Exception as e:
            tests.append(("Anomaly Detector", False, str(e)))
        progress.update(task, advance=1)

        # Behavioral Auth
        try:
            from core.behavioral_auth import BehavioralAuth
            auth = BehavioralAuth()
            tests.append(("Behavioral Auth", True, "Initialized"))
        except Exception as e:
            tests.append(("Behavioral Auth", False, str(e)))
        progress.update(task, advance=1)

        # ML Classifier
        try:
            from ml.tx_classifier import TransactionClassifier
            clf = TransactionClassifier()
            clf.train_on_synthetic_data(500)
            tests.append(("ML Classifier", True, "Trained on synthetic data"))
        except Exception as e:
            tests.append(("ML Classifier", False, str(e)))
        progress.update(task, advance=1)

    # Results table
    table = Table(title="Self-Test Results")
    table.add_column("Module", style="cyan")
    table.add_column("Status")
    table.add_column("Details", style="dim")

    all_passed = True
    for name, passed, detail in tests:
        status = "[green][PASS][/green]" if passed else "[red][FAIL][/red]"
        if not passed:
            all_passed = False
        table.add_row(name, status, detail)

    console.print(table)

    if all_passed:
        console.print("\n[bold green][OK] All modules working correctly![/bold green]")
    else:
        console.print("\n[bold red][FAIL] Some modules failed. Check details above.[/bold red]")


@app.command()
def version():
    """Показать версию"""
    console.print(f"[bold cyan]{APP_NAME}[/bold cyan] v{VERSION}")
    console.print("AI-Powered Cryptocurrency Security Shield")
    console.print("Protect your crypto from AI-powered attacks.")


if __name__ == "__main__":
    app()
