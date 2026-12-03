"""Secrets Scanner: правила на зразок Gitleaks та оцінка ентропії Шеннона."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import List, Tuple

from .pii.engine import Finding, resolve_overlaps


@dataclass(frozen=True)
class SecretRule:
    entity_type: str
    pattern: re.Pattern
    score: float = 0.95
    group: int = 0          # група регулярного виразу, що містить сам секрет
    min_entropy: float = 0.0


def _r(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


RULES: Tuple[SecretRule, ...] = (
    SecretRule("PRIVATE_KEY", _r(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{20,}?-----END[^-]*-----")),
    SecretRule("API_KEY", _r(r"\bsk-(?:proj-|ant-|or-v1-)?[A-Za-z0-9_\-]{20,}\b")),            # OpenAI, Anthropic, OpenRouter
    SecretRule("API_KEY", _r(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),                                # AWS access key id
    SecretRule("API_KEY", _r(r"\bAIza[0-9A-Za-z_\-]{35}\b")),                                   # Google API key
    SecretRule("API_KEY", _r(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),                  # GitHub token
    SecretRule("API_KEY", _r(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    SecretRule("API_KEY", _r(r"\bglpat-[A-Za-z0-9_\-]{20}\b")),                                 # GitLab
    SecretRule("API_KEY", _r(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),                            # Slack
    SecretRule("API_KEY", _r(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),                          # Stripe
    SecretRule("API_KEY", _r(r"\bhf_[A-Za-z0-9]{30,}\b")),                                      # Hugging Face
    SecretRule("API_KEY", _r(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b")),                            # Telegram bot token
    SecretRule("JWT", _r(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), 0.9),
    SecretRule("CONNECTION_STRING", _r(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:([^\s@/]{4,})@[^\s]+"), 0.95, group=0),
    # пароль або ключ у вигляді "пароль: ..." / password=... / api_key = "..."
    # Значення пароля має містити цифру або спецсимвол: так відкидаються фрази на зразок
    # "пароль має містити 12 символів" чи "password reset".
    SecretRule(
        "PASSWORD",
        _r(r"(?i)(?:пароль|паролем|паролі|password|passwd|pwd|pass)\b"
           r"(?:\s+(?:від|для|до|у|в|for|to|of|on)\s+[\w.\-]{2,30})?"
           r"\s*(?:[:=—–\-]|\bis\b|\bє\b|\bце\b)?\s*[\"'«]?"
           r"(?=[^\s\"'»,;]*[\d!@#$%^&*_\-])([^\s\"'»,;]{6,64})"),
        0.85, group=1, min_entropy=2.2,
    ),
    SecretRule(
        "API_KEY",
        _r(r"(?i)(?:api[_\- ]?key|apikey|secret|token|токен|ключ(?:\s+api)?|access[_\- ]?key)\s*[:=]\s*[\"']?([A-Za-z0-9_\-./+=]{16,})"),
        0.8, group=1, min_entropy=3.2,
    ),
)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class SecretsScanner:
    def __init__(self, rules: Tuple[SecretRule, ...] = RULES):
        self.rules = rules

    def scan(self, text: str) -> List[Finding]:
        findings: List[Finding] = []
        for rule in self.rules:
            for m in rule.pattern.finditer(text):
                start, end = m.span(rule.group)
                value = text[start:end]
                if rule.min_entropy and shannon_entropy(value) < rule.min_entropy:
                    continue
                findings.append(Finding(rule.entity_type, start, end, rule.score, value, source="secrets"))
        return resolve_overlaps(findings)
