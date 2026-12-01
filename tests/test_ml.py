"""Unit-тесты ML-моделей (классификатор, pattern recognizer)."""

from __future__ import annotations

import numpy as np

from ml.tx_classifier import AttackPatternRecognizer, TransactionClassifier, TxFeatureVector


def test_classifier_trains_and_predicts():
    clf = TransactionClassifier()
    clf.train_on_synthetic_data(600)
    vec = TxFeatureVector(value_log=0.5, gas_price_zscore=0.2, balance_drain_ratio=0.1)
    res = clf.predict_single(vec)
    assert res["prediction"] in ("safe", "suspicious", "attack")
    assert 0.0 <= res["confidence"] <= 1.0
    assert abs(sum(res["probabilities"].values()) - 1.0) < 0.01


def test_classifier_attack_bias():
    """Высокорисковый вектор должен чаще классифицироваться как attack/suspicious."""
    clf = TransactionClassifier()
    clf.train_on_synthetic_data(1000)
    attack_vec = TxFeatureVector(
        value_log=4.5, gas_price_zscore=5.0, balance_drain_ratio=1.0,
        is_new_recipient=1.0, is_large_value=1.0, is_high_gas=1.0,
        recipient_risk_score=0.95, wallet_tx_freq=40.0,
    )
    res = clf.predict_single(attack_vec)
    assert res["prediction"] in ("attack", "suspicious")


def test_classifier_save_load(tmp_path):
    clf = TransactionClassifier()
    clf.train_on_synthetic_data(300)
    path = tmp_path / "model.json"
    clf.save(path)

    clf2 = TransactionClassifier()
    assert clf2.load(path) is True
    vec = TxFeatureVector(value_log=1.0)
    assert clf2.predict_single(vec)["prediction"] in ("safe", "suspicious", "attack")


def test_classifier_untrained_defaults():
    clf = TransactionClassifier()
    probs = clf.predict_proba(np.zeros((1, TxFeatureVector.size())))
    assert probs.shape == (1, 3)


def test_pattern_recognizer_reentrancy():
    txs = [
        {"method_signature": "0x3a53857b", "timestamp": 100},
        {"method_signature": "0x3a53857b", "timestamp": 110},
    ]
    findings = AttackPatternRecognizer.identify_attack_pattern(txs)
    names = [f["pattern"] for f in findings]
    assert any("Reentrancy" in n for n in names)


def test_pattern_recognizer_batch_score():
    txs = [{"method_signature": "0x3a53857b", "timestamp": i} for i in range(50)]
    score = AttackPatternRecognizer.calculate_batch_anomaly_score(txs)
    assert 0.0 <= score <= 1.0


def test_feature_vector_size():
    assert TxFeatureVector.size() == len(TxFeatureVector().to_array())
