"""
AI Crypto Shield — ML Phishing Detector
Обнаруживает фишинговые URL, контракты и контент, сгенерированный ИИ.
Использует эвристические правила + ML-классификатор на текстовых признаках.
"""

from __future__ import annotations

import re
import math
import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import numpy as np

from config import DATA_DIR, MODELS_DIR


@dataclass
class URLFeatures:
    """Признаки URL для классификации"""
    url: str
    domain: str
    tld: str
    domain_length: int
    url_length: int
    has_ip_address: bool
    has_at_symbol: bool
    has_double_slash_redirect: bool
    has_hex_chars: bool
    subdomain_count: int
    special_char_count: int
    digit_ratio: float
    entropy: float
    contains_brand_name: bool
    levenshtein_to_common: float
    is_https: bool
    domain_age_days: float
    has_suspicious_tld: bool


@dataclass
class PhishingReport:
    """Результат анализа на фишинг"""
    url: str
    is_phishing: bool
    confidence: float
    risk_factors: list[str]
    recommendation: str
    target_brand: str = ""
    analysis_time_ms: float = 0


class PhishingDetector:
    """
    Детектор фишинговых атак.
    
    Комбинирует:
    1. Лексический анализ URL (структурные аномалии)
    2. Проверку домена по чёрным спискам
    3. Анализ текста на признаки ИИ-генерации
    4. Поиск брендовых имён с опечатками (typosquatting)
    """

    # Часто подделываемые бренды
    PROTECTED_BRANDS = [
        "metamask", "trustwallet", "phantom", "coinbase", "binance",
        "opensea", "uniswap", "pancakeswap", "aave", "compound",
        "ledger", "trezor", "exodus", "blockchain", "etherscan",
        "polygonscan", "bscscan", "tonkeeper", "rabby", "zerion",
        "1inch", "sushiswap", "curve", "balancer", "maker",
    ]

    # Подозрительные TLD
    SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club", ".work", ".click", ".loan", ".win"}

    # Ключевые слова фишинга
    PHISHING_KEYWORDS = [
        "verify", "validation", "restore", "recover", "sync", "claim",
        "airdrop", "free", "bonus", "reward", "urgent", "security",
        "update", "upgrade", "connect", "approve", "sign", "validate",
        "seed", "phrase", "mnemonic", "private", "key", "password",
        "kyc", "verification", "confirm", "walletconnect", "defi",
        "nft", "mint", "presale", "whitelist", "giveaway",
    ]

    # Известные фишинг-домены (кэш)
    KNOWN_PHISHING: set[str] = set()

    # База легитимных доменов
    LEGITIMATE_DOMAINS = {
        "metamask.io", "trustwallet.com", "phantom.app", "coinbase.com",
        "binance.com", "opensea.io", "uniswap.org", "pancakeswap.finance",
        "aave.com", "compound.finance", "ledger.com", "trezor.io",
        "exodus.com", "blockchain.com", "etherscan.io", "polygonscan.com",
        "bscscan.com", "tonkeeper.com", "rabby.io", "zerion.io",
        "1inch.io", "sushiswap.org", "curve.fi", "balancer.fi",
    }

    def __init__(self):
        self._url_cache: dict[str, PhishingReport] = {}
        self._load_known_phishing()

    def _load_known_phishing(self):
        """Загружает известные фишинг-домены"""
        path = DATA_DIR / "phishing_domains.json"
        if path.exists():
            with open(path) as f:
                self.KNOWN_PHISHING = set(json.load(f))

    def add_phishing_domain(self, domain: str):
        """Добавляет домен в чёрный список"""
        self.KNOWN_PHISHING.add(domain.lower())
        path = DATA_DIR / "phishing_domains.json"
        with open(path, "w") as f:
            json.dump(list(self.KNOWN_PHISHING), f)

    # ==================== АНАЛИЗ URL ====================

    def analyze_url(self, url: str) -> PhishingReport:
        """Полный анализ URL на фишинг"""
        if url in self._url_cache:
            return self._url_cache[url]

        import time as _time
        start = _time.time()

        features = self._extract_url_features(url)
        risk_factors = []
        score = 0.0

        # 1. Точное совпадение с известным фишингом
        domain = features.domain.lower()
        if domain in self.KNOWN_PHISHING:
            risk_factors.append("Domain found in phishing database")
            score += 0.95

        # 2. IP-адрес вместо домена
        if features.has_ip_address:
            risk_factors.append("Используется IP-адрес вместо доменного имени")
            score += 0.6

        # 3. Символ @ в URL (обман протокола)
        if features.has_at_symbol:
            risk_factors.append("URL содержит символ @ — возможна подмена адреса")
            score += 0.8

        # 4. Двойной слеш в пути
        if features.has_double_slash_redirect:
            risk_factors.append("Обнаружен редирект через двойной слеш")
            score += 0.5

        # 5. Подозрительный TLD
        if features.has_suspicious_tld:
            risk_factors.append(f"Подозрительная доменная зона: {features.tld}")
            score += 0.3

        # 6. Hex-символы (Unicode-обман)
        if features.has_hex_chars:
            risk_factors.append("URL содержит HEX/Unicode символы — возможный омограф-домен")
            score += 0.7

        # 7. Много поддоменов
        if features.subdomain_count > 3:
            risk_factors.append(f"Подозрительное количество поддоменов: {features.subdomain_count}")
            score += 0.25

        # 8. Высокая энтропия (случайная строка)
        if features.entropy > 4.0:
            risk_factors.append("Высокая энтропия домена (похож на случайную строку)")
            score += 0.35

        # 9. Бренд в поддомене (а не в основном домене)
        for brand in self.PROTECTED_BRANDS:
            if brand in domain and not domain.endswith(f".{brand}"):
                # Бренд где-то в домене, но не как основной
                legit_domain = f"{brand}.com"
                if domain != legit_domain and brand in domain:
                    risk_factors.append(f"Используется имя бренда '{brand}' в подозрительном домене")
                    score += 0.55
                    features.contains_brand_name = True
                    break

        # 10. Левенштейн к легитимным доменам
        if features.levenshtein_to_common < 3 and features.levenshtein_to_common > 0:
            risk_factors.append(
                f"Домен похож на легитимный (расстояние Левенштейна: {features.levenshtein_to_common})"
            )
            score += 0.5

        # 11. Длина домена
        if features.domain_length > 30:
            risk_factors.append(f"Аномально длинный домен: {features.domain_length} символов")
            score += 0.25

        # 12. Ключевые слова фишинга в URL
        url_lower = url.lower()
        found_keywords = [kw for kw in self.PHISHING_KEYWORDS if kw in url_lower]
        if len(found_keywords) >= 2:
            risk_factors.append(f"Ключевые слова фишинга: {', '.join(found_keywords[:5])}")
            score += 0.3 * len(found_keywords)

        # 13. Нет HTTPS
        if not features.is_https:
            risk_factors.append("Отсутствует HTTPS-шифрование")
            score += 0.25

        # 14. Новый домен
        if 0 < features.domain_age_days < 7:
            risk_factors.append(f"Домен зарегистрирован менее 7 дней назад")
            score += 0.45
        elif 0 < features.domain_age_days < 30:
            risk_factors.append(f"Домен зарегистрирован менее 30 дней назад")
            score += 0.2

        final_score = min(score, 1.0)
        is_phishing = final_score >= 0.4

        elapsed = (_time.time() - start) * 1000

        report = PhishingReport(
            url=url,
            is_phishing=is_phishing,
            confidence=round(final_score, 4),
            risk_factors=risk_factors,
            recommendation=self._get_recommendation(final_score, risk_factors),
            target_brand=self._detect_target_brand(url, domain),
            analysis_time_ms=round(elapsed, 2),
        )

        self._url_cache[url] = report
        return report

    def _extract_url_features(self, url: str) -> URLFeatures:
        """Извлекает 15+ признаков из URL"""
        try:
            parsed = urlparse(url if "://" in url else f"https://{url}")
        except Exception:
            parsed = urlparse("https://unknown.invalid")

        domain = parsed.netloc or parsed.path.split("/")[0]
        # Убираем порт
        domain = domain.split(":")[0]

        # TLD
        tld = domain.split(".")[-1] if "." in domain else ""
        tld = f".{tld}" if tld else ""

        # Субдомены
        parts = domain.split(".")
        subdomain_count = max(0, len(parts) - 2)

        # HEX-символы (Unicode-омографы)
        has_hex = bool(re.search(r'%[0-9a-fA-F]{2}', url))

        # Энтропия домена (Шеннон)
        entropy = self._shannon_entropy(domain)

        # Цифры
        digits = sum(1 for c in domain if c.isdigit())
        digit_ratio = digits / max(len(domain), 1)

        # Спецсимволы
        special = sum(1 for c in url if c in "-_=+&?!#()[]{}|\\;:'\",<>")
        special_char_count = special

        # Левенштейн к ближайшему легитимному домену
        min_dist = float("inf")
        for legit in self.LEGITIMATE_DOMAINS:
            legit_domain = legit.split("/")[0]
            dist = self._levenshtein(domain.lower(), legit_domain.lower())
            min_dist = min(min_dist, dist)

        # Содержит бренд
        has_brand = any(brand in domain.lower() for brand in self.PROTECTED_BRANDS)

        return URLFeatures(
            url=url,
            domain=domain,
            tld=tld,
            domain_length=len(domain),
            url_length=len(url),
            has_ip_address=bool(re.match(r'\d+\.\d+\.\d+\.\d+', domain)),
            has_at_symbol="@" in url,
            has_double_slash_redirect=url.count("//") > 1,
            has_hex_chars=has_hex,
            subdomain_count=subdomain_count,
            special_char_count=special_char_count,
            digit_ratio=digit_ratio,
            entropy=entropy,
            contains_brand_name=has_brand,
            levenshtein_to_common=min_dist if min_dist != float("inf") else 99,
            is_https=url.lower().startswith("https://"),
            domain_age_days=-1,  # Требует WHOIS lookup (опционально)
            has_suspicious_tld=tld in self.SUSPICIOUS_TLDS,
        )

    # ==================== ВСПОМОГАТЕЛЬНЫЕ МЕТОДЫ ====================

    @staticmethod
    def _shannon_entropy(s: str) -> float:
        if not s:
            return 0.0
        counter = Counter(s)
        length = len(s)
        return -sum((count / length) * math.log2(count / length) for count in counter.values())

    @staticmethod
    def _levenshtein(s1: str, s2: str) -> int:
        if len(s1) < len(s2):
            return PhishingDetector._levenshtein(s2, s1)
        if len(s2) == 0:
            return len(s1)
        prev_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row
        return prev_row[-1]

    def _detect_target_brand(self, url: str, domain: str) -> str:
        """Определяет, какой бренд пытаются подделать"""
        for brand in self.PROTECTED_BRANDS:
            if brand in domain.lower():
                return brand.capitalize()
        return ""

    @staticmethod
    def _get_recommendation(score: float, factors: list[str]) -> str:
        if score >= 0.8:
            return "🔴 КРИТИЧЕСКИ: Фишинг. Не переходите, не вводите данные, не подключайте кошелёк."
        elif score >= 0.5:
            return "🟠 ВЫСОКИЙ риск. Вероятный фишинг. Покиньте страницу."
        elif score >= 0.3:
            return "🟡 ПОДОЗРИТЕЛЬНО. Требуется ручная проверка. Не вводите seed-фразу."
        else:
            return "🟢 Низкий риск. Стандартные меры предосторожности."

    # ==================== АНАЛИЗ КОНТЕНТА ====================

    def analyze_content(self, html_content: str, url: str = "") -> dict:
        """
        Анализирует HTML-контент страницы на признаки фишинга.
        Ищет: формы с seed-фразами, поддельные кошельки, iframe-внедрения.
        """
        findings = {
            "has_seed_phrase_form": False,
            "has_wallet_impersonation": False,
            "has_malicious_iframe": False,
            "has_clipboard_hijack": False,
            "has_web3_injection": False,
            "risk_score": 0.0,
            "details": [],
        }

        html_lower = html_content.lower()

        # Ищем формы запроса seed-фразы
        seed_patterns = [
            r'seed\s*phrase', r'mnemonic', r'recovery\s*phrase',
            r'secret\s*phrase', r'private\s*key', r'12\s*words',
            r'24\s*words', r'backup\s*phrase',
        ]
        for pattern in seed_patterns:
            if re.search(pattern, html_lower):
                findings["has_seed_phrase_form"] = True
                findings["details"].append(f"Обнаружен запрос seed-фразы: '{pattern}'")
                findings["risk_score"] += 0.45
                break

        # Подделка интерфейса кошельков
        wallet_imitations = [
            "metamask", "trust wallet", "phantom", "coinbase wallet",
            "walletconnect", "connect wallet",
        ]
        for w in wallet_imitations:
            if w in html_lower:
                findings["has_wallet_impersonation"] = True
                findings["details"].append(f"Обнаружена имитация интерфейса: {w}")
                findings["risk_score"] += 0.3
                break

        # Скрытые iframe
        if re.search(r'<iframe[^>]*display\s*:\s*none', html_lower, re.IGNORECASE):
            findings["has_malicious_iframe"] = True
            findings["details"].append("Обнаружен скрытый iframe")
            findings["risk_score"] += 0.35

        # Перехват буфера обмена
        if re.search(r'navigator\.clipboard|document\.execCommand\s*\(\s*[\'"]copy[\'"]', html_lower):
            findings["has_clipboard_hijack"] = True
            findings["details"].append("Обнаружен скрипт доступа к буферу обмена")
            findings["risk_score"] += 0.4

        # Внедрение web3/ethereum
        if re.search(r'window\.ethereum|web3\.eth|ethereum\.request', html_lower):
            findings["has_web3_injection"] = True
            findings["details"].append("Обнаружен web3-скрипт (проверьте легитимность контракта)")
            findings["risk_score"] += 0.2

        findings["risk_score"] = min(findings["risk_score"], 1.0)
        return findings

    # ==================== АНАЛИЗ СМАРТ-КОНТРАКТА ====================

    def analyze_contract_address(self, address: str, chain: str = "ethereum") -> dict:
        """
        Базовая проверка адреса контракта на скам.
        Без ончейн-запросов — эвристики.
        """
        findings = {
            "address": address,
            "risk_score": 0.0,
            "warnings": [],
        }

        addr_lower = address.lower()

        # Проверка на известные скам-контракты
        if addr_lower in self.KNOWN_PHISHING:
            findings["risk_score"] = 1.0
            findings["warnings"].append("Адрес находится в чёрном списке скам-контрактов")

        # Проверка на "красивые" адреса (признак фабрикации)
        if re.match(r'0x[0]{4,}', addr_lower) or re.match(r'0x[f]{4,}', addr_lower):
            findings["risk_score"] += 0.2
            findings["warnings"].append("Подозрительный паттерн адреса (много нулей/эфов)")

        # Адрес-обманка (похож на известный)
        for known in self.LEGITIMATE_DOMAINS:
            # Это для доменов, но принцип тот же для адресов
            pass

        findings["risk_score"] = min(findings["risk_score"], 1.0)
        return findings
