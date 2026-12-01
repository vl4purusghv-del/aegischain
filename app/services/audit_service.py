"""
AI Crypto Shield — Audit Service
"""

from __future__ import annotations

from app.schemas import AuditRequest, AuditResult, VulnerabilityOut
from core.smart_contract_auditor import SmartContractAuditor


class AuditService:
    def __init__(self):
        self.auditor = SmartContractAuditor()

    def audit(self, req: AuditRequest) -> AuditResult:
        if req.language == "vyper":
            report = self.auditor.audit_vyper(req.source_code, req.contract_name)
        else:
            report = self.auditor.audit_solidity(req.source_code, req.contract_name)

        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        vulns = []
        for v in report.vulnerabilities:
            counts[v.severity.value.lower()] = counts.get(v.severity.value.lower(), 0) + 1
            vulns.append(VulnerabilityOut(
                id=v.id, title=v.title, severity=v.severity.value,
                description=v.description, line_number=v.line_number,
                code_snippet=v.code_snippet, fix_suggestion=v.fix_suggestion,
                cwe_id=v.cwe_id, cvss_score=v.cvss_score,
            ))

        return AuditResult(
            contract_name=report.contract_name,
            language=report.language,
            security_score=report.security_score,
            summary=report.summary,
            vulnerabilities=vulns,
            counts=counts,
            recommendations=report.recommendations,
        )


_service: AuditService | None = None


def get_audit_service() -> AuditService:
    global _service
    if _service is None:
        _service = AuditService()
    return _service
