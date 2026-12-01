"""
AegisChain — ИИ-команда безопасности (Patch Team).

Конвейер: Scout (поиск) → Analyst (триаж) → Fixer (патч) → Verifier (проверка).
Каждый агент изолирован и тестируется. Патчи rule-based, консервативные:
применяются только при однозначном совпадении и отсутствии защиты.

Ничего не «магически» не компилируется — цель: поднять security score и убрать
классы уязвимостей, оставив человеку финальный ревью.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from core.smart_contract_auditor import Severity, SmartContractAuditor


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    line: int
    cvss: float


@dataclass
class Patch:
    rule_id: str
    description: str
    applied: bool = False


@dataclass
class TeamReport:
    before_score: float
    after_score: float
    findings: list[Finding]
    patches: list[Patch] = field(default_factory=list)
    fixed_code: str = ""
    remaining_vulns: int = 0
    summary: str = ""

    def to_dict(self) -> dict:
        return {
            "before_score": self.before_score,
            "after_score": self.after_score,
            "improvement": round(self.after_score - self.before_score, 1),
            "findings": [f.__dict__ for f in self.findings],
            "patches": [p.__dict__ for p in self.patches],
            "remaining_vulns": self.remaining_vulns,
            "summary": self.summary,
        }


class ScoutAgent:
    """Ищет уязвимости статическим аудитором."""

    def __init__(self):
        self.auditor = SmartContractAuditor()

    def scan(self, code: str, language: str = "solidity"):
        report = self.auditor.quick_scan(code, language)
        return report


class AnalystAgent:
    """Триаж и приоритизация находок."""

    def triage(self, report) -> list[Finding]:
        seen: set[str] = set()
        findings: list[Finding] = []
        for v in sorted(report.vulnerabilities, key=lambda x: -x.cvss_score):
            if v.id in seen:
                continue
            seen.add(v.id)
            findings.append(Finding(v.id, v.title, v.severity.value, v.line_number, v.cvss_score))
        return findings


class FixerAgent:
    """Применяет безопасные патчи по правилам."""

    def __init__(self, language: str = "solidity"):
        self.language = language

    def fix(self, code: str, findings: list[Finding]) -> tuple[str, list[Patch]]:
        patches: list[Patch] = []
        ids = {f.rule_id for f in findings}
        out = code

        if self.language != "solidity":
            return out, patches  # функции-фиксы ниже — для Solidity

        if "SOL-009" in ids:
            out, p = self._fix_pragma(out)
            patches.append(p)

        if "SOL-003" in ids:
            out, p = self._fix_tx_origin(out)
            patches.append(p)

        needs_infra = bool({"SOL-001", "SOL-004", "SOL-005"} & ids)
        if needs_infra:
            out = self._ensure_infra(out)

        if "SOL-001" in ids:
            out, p = self._add_modifier_to_callers(out, "nonReentrant")
            patches.append(p)

        if "SOL-004" in ids:
            out, p = self._add_modifier_named(out, {"kill", "destroy", "selfdestruct"}, "onlyOwner")
            patches.append(p)

        if "SOL-005" in ids:
            out, p = self._add_modifier_named(out, {"withdraw", "drain", "emergencyWithdraw", "extract"}, "onlyOwner")
            patches.append(p)

        if "SOL-014" in ids:
            out, p = self._add_zero_address_checks(out)
            patches.append(p)

        return out, patches

    # ------- конкретные фиксы -------

    def _fix_pragma(self, code: str) -> tuple[str, Patch]:
        new = re.sub(r"pragma\s+solidity\s+[^;]+;", "pragma solidity 0.8.20;", code, count=1)
        return new, Patch("SOL-009", "Зафиксирована версия компилятора 0.8.20", new != code)

    def _fix_tx_origin(self, code: str) -> tuple[str, Patch]:
        new = code.replace("tx.origin", "msg.sender")
        return new, Patch("SOL-003", "tx.origin → msg.sender", new != code)

    def _ensure_infra(self, code: str) -> str:
        if "modifier onlyOwner" in code:
            return code
        m = re.search(r"contract\s+\w+[^{]*{", code)
        if not m:
            return code
        infra = (
            "\n    address public owner;\n"
            "    bool private _locked;\n"
            "    modifier onlyOwner() { require(msg.sender == owner, \"not owner\"); _; }\n"
            "    modifier nonReentrant() { require(!_locked, \"reentrant\"); _locked = true; _; _locked = false; }\n"
            "    constructor() { owner = msg.sender; }\n"
        )
        end = m.end()
        return code[:end] + infra + code[end:]

    def _functions_containing(self, code: str, needle: str) -> list[tuple[int, int]]:
        """Возвращает (start_header, end_body) функций, где встречается needle."""
        spans = []
        for m in re.finditer(r"function\s+\w+\s*\([^)]*\)[^{;]*{", code):
            start = m.start()
            i = m.end() - 1
            depth = 0
            while i < len(code):
                if code[i] == "{":
                    depth += 1
                elif code[i] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            body = code[m.end():i]
            if needle in body:
                spans.append((start, m.end()))
        return spans

    def _add_modifier_to_callers(self, code: str, modifier: str) -> tuple[str, Patch]:
        spans = self._functions_containing(code, ".call{")
        applied = False
        for start, header_end in sorted(spans, reverse=True):
            header = code[start:header_end]
            if modifier in header:
                continue
            new_header = re.sub(r"\)(\s*)(?={)", r") " + modifier + r"\1", header, count=1)
            if new_header != header:
                code = code[:start] + new_header + code[header_end:]
                applied = True
        return code, Patch("SOL-001", "Добавлен ReentrancyGuard на функции с внешним .call", applied)

    def _add_modifier_named(self, code: str, names: set[str], modifier: str) -> tuple[str, Patch]:
        applied = False
        for m in re.finditer(r"function\s+(\w+)\s*\(([^)]*)\)([^{;]*){", code):
            if m.group(1) not in names:
                continue
            if modifier in m.group(3):
                continue
            header_end = m.end() - 1
            start = m.start()
            header = code[start:header_end]
            new_header = re.sub(r"\)(\s*)(?={)$", r") " + modifier + r"\1", header, count=1)
            if new_header != header:
                code = code[:start] + new_header + code[header_end:]
                applied = True
        return code, Patch("SOL-004/005", f"Добавлен {modifier} на привилегированные функции", applied)

    def _add_zero_address_checks(self, code: str) -> tuple[str, Patch]:
        applied = False
        def repl(m: re.Match) -> str:
            nonlocal applied
            applied = True
            header = m.group(0)
            body_start = m.end()
            return header + "\n        require(" + m.group(2) + " != address(0), \"zero address\");"
        new = re.sub(r"(function\s+\w+\s*\([^)]*address\s+(\w+)[^)]*\)[^{;]*\{)", repl, code)
        return new, Patch("SOL-014", "Добавлены проверки address(0)", applied and new != code)


class VerifierAgent:
    def __init__(self):
        self.auditor = SmartContractAuditor()

    def verify(self, code: str, language: str) -> tuple[float, int]:
        rep = self.auditor.quick_scan(code, language)
        return rep.security_score, len(rep.vulnerabilities)


class PatchTeam:
    """Оркестратор команды."""

    def run(self, code: str, language: str = "solidity") -> TeamReport:
        scout = ScoutAgent()
        analyst = AnalystAgent()
        fixer = FixerAgent(language)
        verifier = VerifierAgent()

        before = scout.scan(code, language)
        findings = analyst.triage(before)

        fixed, patches = fixer.fix(code, findings) if findings else (code, [])
        after, remaining = verifier.verify(fixed, language)

        return TeamReport(
            before_score=before.security_score,
            after_score=after,
            findings=findings,
            patches=patches,
            fixed_code=fixed,
            remaining_vulns=remaining,
            summary=self._summary(before.security_score, after, len(findings)),
        )

    @staticmethod
    def _summary(before: float, after: float, n: int) -> str:
        delta = after - before
        if delta <= 0:
            return f"Найдено {n} проблем, авто-фикс без прироста. Нужен ручной ревью."
        return f"Найдено {n} проблем, security score {before:.0f} → {after:.0f} (+{delta:.0f}). Проверьте diff."


# ==================== Sentry для транзакций ====================

@dataclass
class TxAdvice:
    severity: str
    actions: list[str]


class TxSentinelAgent:
    """Инспектирует транзакцию перед отправкой и советует защитные меры."""

    def inspect(self, mempool_nonce: int, tx_nonce: int, fee: int, expected_fee: int,
                chain_id: str, expected_chain: str, commitment: str) -> TxAdvice:
        actions: list[str] = []
        severity = "info"

        if tx_nonce < mempool_nonce:
            actions.append(f"Nonce {tx_nonce} устарел (ожидается >= {mempool_nonce}) — возможен replay")
            severity = "critical"
        if chain_id != expected_chain:
            actions.append(f"chain_id '{chain_id}' != '{expected_chain}' — риск replay между сетями")
            severity = "critical"
        if fee < expected_fee:
            actions.append(f"Комиссия {fee} ниже рекомендованной {expected_fee} — застрянет в мемпуле")
            severity = "warn" if severity != "critical" else severity
        if not commitment:
            actions.append("Нет commit-reveal — уязвимо к фронтраннингу (добавьте secret)")
            if severity == "info":
                severity = "warn"
        if not actions:
            actions.append("Транзакция выглядит корректно")
        return TxAdvice(severity, actions)


patch_team = PatchTeam()
tx_sentinel = TxSentinelAgent()
