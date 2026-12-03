"""Детектори для порівняння конфігурацій К1–К4 (таблиця 4.1) на наборах Н1–Н3."""

from __future__ import annotations

import re
import time
from typing import List, Optional, Tuple

Span = Tuple[str, int, int]  # (тип розмітки, початок, кінець)

# Відповідність типів детекторів типам розмітки набору даних
LABEL_MAP = {
    "PERSON": "PERSON", "UA_RNOKPP": "RNOKPP", "RNOKPP": "RNOKPP", "IBAN_CODE": "IBAN", "IBAN": "IBAN",
    "CREDIT_CARD": "CARD", "CARD": "CARD", "PHONE_NUMBER": "PHONE", "PHONE": "PHONE",
    "EMAIL_ADDRESS": "EMAIL", "EMAIL": "EMAIL", "UA_PASSPORT": "PASSPORT", "US_PASSPORT": "PASSPORT",
    "UK_PASSPORT": "PASSPORT", "PASSPORT": "PASSPORT", "API_KEY": "API_KEY", "JWT": "API_KEY",
    "PRIVATE_KEY": "API_KEY", "SECRET": "API_KEY", "PASSWORD": "PASSWORD", "CONNECTION_STRING": "PASSWORD",
}
# Типи, що не належать до досліджуваних і не маскуються (локації, організації, дати, публічні коди)
IGNORED = {"LOCATION", "ORGANIZATION", "DATE_TIME", "NRP", "URL", "UA_EDRPOU", "IP_ADDRESS", "ORG", "GPE", "CUSTOM"}


def map_label(t: str) -> Optional[str]:
    if t in IGNORED:
        return None
    return LABEL_MAP.get(t, "OTHER")


class Detector:
    name = "base"

    def detect(self, text: str, lang: str) -> List[Span]:
        raise NotImplementedError


# ------------------------------------------------------------------ К1: регулярні вирази без контрольних сум
class RegexDetector(Detector):
    name = "К1 regex"
    RULES = [
        ("EMAIL", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
        ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b")),
        ("CARD", re.compile(r"(?<!\d)(?:\d{4}[ -]?){3}\d{4}(?!\d)")),
        ("PHONE", re.compile(r"(?<!\d)(?:\+?38[ -]?)?\(?0\d{2}\)?[ -]?\d{3}[ -]?\d{2}[ -]?\d{2}(?!\d)"
                             r"|\+\d{1,3}[ (]*\d{2,4}[) -]*\d{3,4}[ -]?\d{3,4}(?!\d)")),
        ("RNOKPP", re.compile(r"(?<!\d)\d{10}(?!\d)")),
        ("PASSPORT", re.compile(r"(?<![\w])[А-ЯІЇЄҐ]{2} ?№? ?\d{6}(?!\d)|(?<!\d)\d{9}(?!\d)")),
        ("API_KEY", re.compile(r"\b(?:sk-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|AIza[\w\-]{35}"
                               r"|xox[bp]-[\w\-]+|hf_[A-Za-z0-9]{30,}|sk_live_\w+)")),
        ("PASSWORD", re.compile(r"(?i)(?:password|passwd|pwd|пароль)\s*[:=]\s*(\S+)")),
    ]

    def detect(self, text: str, lang: str) -> List[Span]:
        out: List[Span] = []
        for label, rx in self.RULES:
            for m in rx.finditer(text):
                g = 1 if m.lastindex else 0
                s, e = m.span(g)
                if not any(s < oe and os < e for _, os, oe in out):
                    out.append((label, s, e))
        return out


# ------------------------------------------------------------------ К2: Presidio зі стандартними розпізнавачами
class PresidioDefaultDetector(Detector):
    name = "К2 Presidio"

    def __init__(self, threshold: float = 0.5):
        import spacy
        from presidio_analyzer import AnalyzerEngine

        if not spacy.util.is_package("en_core_web_lg"):
            raise RuntimeError("для К2 потрібна модель spaCy en_core_web_lg")
        # стандартна конфігурація: англійська модель і розпізнавачі за замовчуванням
        self.engine = AnalyzerEngine()
        self.threshold = threshold

    def detect(self, text: str, lang: str) -> List[Span]:
        res = self.engine.analyze(text=text, language="en", score_threshold=self.threshold)
        return [(r.entity_type, r.start, r.end) for r in res]


# ------------------------------------------------------------------ К3: LLM Guard
class LLMGuardDetector(Detector):
    """LLM Guard: сканери Anonymize і Secrets зі стандартними налаштуваннями (multilingual=True – модель mDeBERTa)."""

    name = "К3 LLM Guard"

    def __init__(self, multilingual: bool = False):
        from llm_guard.input_scanners import Anonymize, Secrets
        from llm_guard.input_scanners.anonymize_helpers import MDEBERTA_AI4PRIVACY_v2_CONF
        from llm_guard.vault import Vault

        self.anon = Anonymize(Vault(), recognizer_conf=MDEBERTA_AI4PRIVACY_v2_CONF if multilingual else None)
        self.secrets = Secrets(redact_mode="all")
        if multilingual:
            self.name = "К3 LLM Guard (mDeBERTa)"

    def detect(self, text: str, lang: str) -> List[Span]:
        # позиції знахідок беремо з аналізатора, який сканер Anonymize використовує всередині
        prepared = self.anon.remove_single_quotes(text)
        res = self.anon._analyzer.analyze(text=prepared, language=self.anon._language,
                                          entities=self.anon._entity_types, score_threshold=self.anon._threshold)
        spans: List[Span] = [(r.entity_type, r.start, r.end) for r in res]
        sanitized, valid, _ = self.secrets.scan(text)
        if not valid:
            spans.extend(_diff_spans(text, sanitized, "SECRET"))
        return spans


def _diff_spans(orig: str, redacted: str, label: str) -> List[Span]:
    """Позиції фрагментів, замінених сканером секретів (за порівнянням рядків)."""
    import difflib

    out: List[Span] = []
    sm = difflib.SequenceMatcher(None, orig, redacted, autojunk=False)
    for op, i1, i2, _, _ in sm.get_opcodes():
        if op in ("replace", "delete") and i2 - i1 >= 6:
            out.append((label, i1, i2))
    return out


# ------------------------------------------------------------------ К4: розроблений шлюз
class GatewayDetector(Detector):
    name = "К4 шлюз"

    def __init__(self, policy=None, pii=None):
        from gateway.pii.engine import PiiEngine, resolve_overlaps
        from gateway.policy import Policy
        from gateway.secrets_scanner import SecretsScanner
        from experiments.common import ROOT

        self.policy = policy or Policy.load(ROOT / "config/policy.yaml")
        self.pii = pii or PiiEngine(score_threshold=self.policy.pii_score_threshold)
        self.secrets = SecretsScanner()
        self._resolve = resolve_overlaps

    def detect(self, text: str, lang: str) -> List[Span]:
        sec = self.secrets.scan(text)
        pii = [f for f in self.pii.analyze(text) if not any(f.overlaps(s) for s in sec)
               and not self.policy.is_allowlisted(f.text)]
        out = []
        for f in self._resolve(sec + pii):
            if self.policy.entity(f.entity_type).action == "allow":
                continue
            out.append((f.entity_type, f.start, f.end))
        return out


def timed(det: Detector, text: str, lang: str) -> Tuple[List[Span], float]:
    t0 = time.perf_counter()
    spans = det.detect(text, lang)
    return spans, (time.perf_counter() - t0) * 1000
