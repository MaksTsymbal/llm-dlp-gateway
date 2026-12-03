"""PII Engine: Presidio + власні розпізнавачі українських ідентифікаторів + spaCy NER."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

import spacy
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NerModelConfiguration, SpacyNlpEngine
from presidio_analyzer.predefined_recognizers import EmailRecognizer, PhoneRecognizer, SpacyRecognizer

from .recognizers_ua import build_ua_recognizers

log = logging.getLogger(__name__)

NER_MAPPING = {
    "PER": "PERSON", "PERSON": "PERSON",
    "LOC": "LOCATION", "GPE": "LOCATION", "FAC": "LOCATION",
    "ORG": "ORGANIZATION", "NORP": "NRP",
    "DATE": "DATE_TIME", "TIME": "DATE_TIME",
}
NER_IGNORE = ["MISC", "CARDINAL", "ORDINAL", "QUANTITY", "PERCENT", "MONEY", "EVENT",
              "WORK_OF_ART", "LAW", "LANGUAGE", "PRODUCT"]

# Підсилення оцінки для знахідок стандартних розпізнавачів Presidio,
# у яких контекст перевіряється за лемами (для української недоступно).
GENERIC_CONTEXT = {
    "PHONE_NUMBER": (("тел", "моб", "phone", "call", "дзвон"), 0.3),
    "PERSON": (("пан ", "пані ", "mr", "ms", "клієнт", "client", "працівник"), 0.1),
}
PRESCAN_THRESHOLD = 0.25

_CYRILLIC = re.compile(r"[а-яіїєґА-ЯІЇЄҐ]")
_LATIN_NAME = re.compile(r"\b[A-Z][a-z]+(?:[ '-][A-Z][a-z]+)+\b|\b[A-Z]\. ?[A-Z][a-z]+\b")
_LETTERS = re.compile(r"[^\W\d_]")


@dataclass
class Finding:
    entity_type: str
    start: int
    end: int
    score: float
    text: str
    source: str = "pii"

    def overlaps(self, other: "Finding") -> bool:
        return self.start < other.end and other.start < self.end


class OfflineSpacyNlpEngine(SpacyNlpEngine):
    """SpacyNlpEngine, який не завантажує моделі з інтернету.

    Якщо модель не встановлена, використовується порожній конвеєр spaCy:
    розпізнавачі на основі шаблонів працюють, а NER (імена, адреси) – ні.
    """

    def load(self) -> None:
        self.nlp = {}
        for model in self.models:
            name, lang = model["model_name"], model["lang_code"]
            if spacy.util.is_package(name) or Path(name).exists():
                self.nlp[lang] = spacy.load(name)
            else:
                log.warning("spaCy model %s not installed, NER for '%s' disabled", name, lang)
                self.nlp[lang] = spacy.blank(lang)

    def ner_available(self, lang: str) -> bool:
        nlp = (self.nlp or {}).get(lang)
        return bool(nlp) and "ner" in nlp.pipe_names


def _is_toll_free(value: str) -> bool:
    d = re.sub(r"\D", "", value)
    return d.startswith(("0800", "380800", "800")) and len(d) in (10, 11, 12)


def detect_language(text: str) -> str:
    letters = _LETTERS.findall(text)
    if not letters:
        return "uk"
    cyr = sum(1 for ch in letters if _CYRILLIC.match(ch))
    return "uk" if cyr / len(letters) >= 0.3 else "en"


def resolve_overlaps(findings: Iterable[Finding]) -> List[Finding]:
    kept: List[Finding] = []
    for f in sorted(findings, key=lambda x: (-x.score, -(x.end - x.start))):
        if not any(f.overlaps(k) for k in kept):
            kept.append(f)
    return sorted(kept, key=lambda x: x.start)


class PiiEngine:
    def __init__(
        self,
        uk_model: str = "uk_core_news_lg",
        en_model: str = "en_core_web_lg",
        entities: Optional[Sequence[str]] = None,
        score_threshold: float = 0.5,
    ):
        self.nlp_engine = OfflineSpacyNlpEngine(
            models=[{"lang_code": "uk", "model_name": uk_model}, {"lang_code": "en", "model_name": en_model}],
            ner_model_configuration=NerModelConfiguration(
                model_to_presidio_entity_mapping=NER_MAPPING,
                labels_to_ignore=NER_IGNORE,
            ),
        )
        self.nlp_engine.load()
        registry = RecognizerRegistry(supported_languages=["uk", "en"])
        for lang in ("uk", "en"):
            for rec in build_ua_recognizers(lang):
                registry.add_recognizer(rec)
            registry.add_recognizer(EmailRecognizer(supported_language=lang))
            registry.add_recognizer(PhoneRecognizer(
                supported_language=lang, supported_regions=("UA", "US", "GB", "DE", "PL"),
                context=["phone", "тел", "моб"]))
            registry.add_recognizer(SpacyRecognizer(
                supported_language=lang, supported_entities=["PERSON", "LOCATION", "ORGANIZATION"]))
        self.analyzer = AnalyzerEngine(
            registry=registry, nlp_engine=self.nlp_engine, supported_languages=["uk", "en"])
        self.entities = list(entities) if entities else None
        self.score_threshold = score_threshold

    def ner_available(self, lang: str) -> bool:
        return self.nlp_engine.ner_available(lang)

    def analyze(self, text: str, language: Optional[str] = None,
                entities: Optional[Sequence[str]] = None) -> List[Finding]:
        if not text.strip():
            return []
        lang = language or detect_language(text)
        results = self.analyzer.analyze(
            text=text, language=lang,
            entities=list(entities or self.entities) if (entities or self.entities) else None,
            score_threshold=PRESCAN_THRESHOLD,
        )
        # імена латиницею в україномовному тексті (Ivan Petrenko) розпізнає лише англійська модель NER
        if lang == "uk" and self.ner_available("en") and _LATIN_NAME.search(text) and \
                (not (entities or self.entities) or "PERSON" in (entities or self.entities)):
            extra = self.analyzer.analyze(text=text, language="en", entities=["PERSON"],
                                          score_threshold=PRESCAN_THRESHOLD)
            results = list(results) + [r for r in extra if _LATIN_NAME.fullmatch(text[r.start:r.end])]
        findings = []
        for r in results:
            score = float(r.score)
            ctx = GENERIC_CONTEXT.get(r.entity_type)
            if ctx and score < self.score_threshold:
                window = text[max(0, r.start - 60):r.start].lower()
                if any(stem in window for stem in ctx[0]):
                    score = min(1.0, score + ctx[1])
            if score >= self.score_threshold:
                value = text[r.start:r.end]
                if r.entity_type == "PHONE_NUMBER" and _is_toll_free(value):
                    continue  # безкоштовні номери організацій (0 800 ...) персональними даними не є
                findings.append(Finding(r.entity_type, r.start, r.end, score, value))
        return resolve_overlaps(findings)
