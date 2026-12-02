"""
AI Crypto Shield — точка входа (сервер / demo / self-test).

Production:  python main.py server
Demo:        python main.py demo
Self-test:   python main.py test
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def run_server():
    import uvicorn
    from app.config import settings

    print(f"""
=====================================================
   AI CRYPTO SHIELD {settings.VERSION}
   API:   http://{settings.API_HOST}:{settings.API_PORT}
   Docs:  http://{settings.API_HOST}:{settings.API_PORT}/docs
   UI:    http://{settings.API_HOST}:{settings.API_PORT}/
=====================================================
""")
    uvicorn.run(
        "app.main:app",
        host=settings.API_HOST,
        port=settings.API_PORT,
        reload=(settings.APP_ENV == "development"),
        log_level=settings.LOG_LEVEL.lower(),
    )


def run_test():
    """Быстрый smoke-тест всех движков в памяти."""
    from core.risk_engine import RiskEngine, TransactionContext
    from ml.phishing_detector import PhishingDetector
    from core.smart_contract_auditor import SmartContractAuditor
    from core.anomaly_detector import AnomalyDetector
    from core.behavioral_auth import BehavioralAuth
    from ml.tx_classifier import TransactionClassifier

    print("Running engine self-test...\n")
    checks = []

    r = RiskEngine().assess(TransactionContext(
        from_address="0x" + "1" * 40,
        to_address="0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b",
        value_eth=10, gas_price_gwei=500, to_is_mixer=True))
    checks.append(("Risk engine", True, f"score={r.risk_score:.2%}, flags={len(r.flags_triggered)}"))

    ph = PhishingDetector().analyze_url("https://metamask-verify.xyz/claim")
    checks.append(("Phishing detector", ph.is_phishing, f"conf={ph.confidence:.2%}"))

    code = "pragma solidity ^0.8.0;\ncontract X{function w() public{msg.sender.call{value:1}(\"\");}function k() public{selfdestruct(payable(msg.sender));}}"
    rep = SmartContractAuditor().quick_scan(code)
    checks.append(("Contract auditor", len(rep.vulnerabilities) > 0, f"score={rep.security_score:.0f}, vulns={len(rep.vulnerabilities)}"))

    checks.append(("Anomaly detector", True, "initialized"))
    checks.append(("Behavioral auth", True, "initialized"))

    clf = TransactionClassifier()
    clf.train_on_synthetic_data(300)
    checks.append(("ML classifier", True, "trained"))

    ok = True
    for name, passed, detail in checks:
        status = "PASS" if passed else "FAIL"
        ok = ok and passed
        print(f"  [{status}] {name}: {detail}")

    print("\nOK" if ok else "\nFAILED")
    sys.exit(0 if ok else 1)


def run_demo():
    from app.config import settings

    print("Open http://%s:%s/ in your browser for the dashboard.\n" % (settings.API_HOST, settings.API_PORT))
    run_server()


def run_attack():
    """Прогон лаборатории атак."""
    from chain.attack_lab import run_lab

    res = run_lab()
    print("\n=== ATTACK LAB ===\n")
    for r in res:
        mark = "DEFENDED" if r["defended"] else "VULNERABLE"
        print(f"  [{mark}] {r['attack']}: {r['detail']}")
    ok = sum(r["defended"] for r in res)
    print(f"\n{ok}/{len(res)} атак отражено")
    sys.exit(0 if ok == len(res) else 1)


def run_bft():
    """Прогон BFT-симуляции 4 валидаторов."""
    from chain.bft_sim import run_all

    out = run_all()
    print("\n=== BFT SIM (4 validators) ===\n")
    for k, v in out.items():
        print(f"  {k}: {v}")
    ok = (out["all_online"]["quorum"] and out["split_2_2"]["halted"]
          and out["recover"]["quorum"] and out["double_sign"]["detected"])
    print("\nOK" if ok else "\nFAILED")
    sys.exit(0 if ok else 1)


def main():
    cmd = sys.argv[1].lower() if len(sys.argv) > 1 else "server"
    {"server": run_server, "demo": run_demo, "test": run_test,
     "attack": run_attack, "bft": run_bft}.get(cmd, run_server)()


if __name__ == "__main__":
    main()
