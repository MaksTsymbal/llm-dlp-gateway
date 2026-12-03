"""Розпізнавачі українських ідентифікаторів для Presidio.

Кожен розпізнавач поєднує регулярний вираз, перевірку контрольної суми
та контекстні слова. Контекст перевіряється за основами слів у вікні
навколо знахідки, бо для української мови лематизатор spaCy може бути
недоступний, а відмінювання ("паспорт", "паспорта", "паспортом") змінює закінчення.
"""

from __future__ import annotations

import re
from typing import Callable, Iterable, List, Optional

from presidio_analyzer import Pattern, PatternRecognizer, RecognizerResult

from . import validators as v

CONTEXT_BEFORE = 70
CONTEXT_AFTER = 30
NEGATIVE_BEFORE = 25
# ознаки службових номерів, які за форматом схожі на ідентифікатори особи
NEGATIVE_STEMS = ("замовлен", "order", "ттн", "накладн", "рахунок-фактур", "invoice", "артикул", "sku",
                  "трек", "track", "parcel", "посилк", "відправлен", "табельн", "парті", "batch",
                  "№ договор", "договір №", "contract no")


class UaPatternRecognizer(PatternRecognizer):
    """PatternRecognizer з перевіркою контрольної суми та контекстом за основами слів."""

    def __init__(
        self,
        entity: str,
        patterns: List[Pattern],
        context_stems: Iterable[str] = (),
        validator: Optional[Callable[[str], bool]] = None,
        context_boost: float = 0.35,
        require_context: bool = False,
        negative_stems: Iterable[str] = (),
        negative_penalty: float = 0.4,
        language: str = "uk",
        name: Optional[str] = None,
    ):
        self._validator = validator
        self.context_stems = tuple(s.lower() for s in context_stems)
        self.context_boost = context_boost
        self.require_context = require_context
        self.negative_stems = tuple(s.lower() for s in negative_stems)
        self.negative_penalty = negative_penalty
        super().__init__(
            supported_entity=entity,
            name=name or f"Ua{entity.title().replace('_', '')}Recognizer",
            supported_language=language,
            patterns=patterns,
            # без IGNORECASE: шаблон паспорта розраховано на великі літери серії
            global_regex_flags=re.DOTALL | re.MULTILINE,
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        if self._validator is None:
            return None
        # None – залишити оцінку шаблону, False – відкинути знахідку
        return None if self._validator(pattern_text) else False

    def has_context(self, text: str, start: int, end: int) -> bool:
        window = (text[max(0, start - CONTEXT_BEFORE):start] + " " + text[end:end + CONTEXT_AFTER]).lower()
        return any(stem in window for stem in self.context_stems)

    def has_negative_context(self, text: str, start: int) -> bool:
        """Ознаки службового номера перед значенням (замовлення, накладна тощо)."""
        window = text[max(0, start - NEGATIVE_BEFORE):start].lower()
        return any(stem in window for stem in self.negative_stems)

    def analyze(self, text, entities, nlp_artifacts=None, regex_flags=None) -> List[RecognizerResult]:
        results = super().analyze(text, entities, nlp_artifacts, regex_flags)
        kept = []
        for r in results:
            if self.has_context(text, r.start, r.end):
                r.score = min(1.0, r.score + self.context_boost)
            elif self.require_context:
                continue
            if self.negative_stems and self.has_negative_context(text, r.start):
                r.score = max(0.0, r.score - self.negative_penalty)
            kept.append(r)
        return kept


SEP = r"[ \-]?"


def build_ua_recognizers(language: str = "uk") -> List[PatternRecognizer]:
    return [
        UaPatternRecognizer(
            "UA_RNOKPP",
            [Pattern("rnokpp", r"(?<![\d\w])\d{3}" + SEP + r"\d{3}" + SEP + r"\d{4}(?![\d\w])", 0.6)],
            context_stems=("рнокпп", "іпн", "інн", "ідентифікаційн", "податков", "реєстраційн номер", "tax id", "taxpayer"),
            validator=v.rnokpp_is_valid,
            negative_stems=NEGATIVE_STEMS,
            language=language,
        ),
        UaPatternRecognizer(
            "UA_EDRPOU",
            [Pattern("edrpou", r"(?<![\d\w])\d{8}(?![\d\w])", 0.45)],
            context_stems=("єдрпоу", "едрпоу", "код за", "ідентифікаційний код", "edrpou", "юридичн"),
            validator=v.edrpou_is_valid,
            context_boost=0.45,
            language=language,
        ),
        UaPatternRecognizer(
            "IBAN_CODE",
            [Pattern("iban", r"(?<![\w])[A-ZАВСЕНІКМОРТХ]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?(?![\w])", 0.85)],
            context_stems=("iban", "рахун", "account", "реквізит"),
            validator=v.iban_is_valid,
            context_boost=0.1,
            language=language,
            name="UaIbanRecognizer",
        ),
        UaPatternRecognizer(
            "CREDIT_CARD",
            [Pattern("card", r"(?<![\d])(?:\d{4}[ \-]?){3}\d{1,4}(?:[ \-]?\d{3})?(?![\d])", 0.8)],
            context_stems=("карт", "card", "visa", "mastercard", "cvv"),
            validator=v.luhn_is_valid,
            context_boost=0.15,
            negative_stems=NEGATIVE_STEMS,
            language=language,
            name="UaCardRecognizer",
        ),
        UaPatternRecognizer(
            "UA_PASSPORT",
            [Pattern("passport_book", r"(?<![\w])[А-ЯІЇЄҐ]{2}[ №]{0,2}\d{6}(?![\d\w])", 0.55)],
            context_stems=("паспорт", "passport", "серія", "серії"),
            context_boost=0.4,
            language=language,
            name="UaPassportBookRecognizer",
        ),
        UaPatternRecognizer(
            "UA_PASSPORT",
            # серія латинськими літерами, схожими на кириличні: лише за наявності контексту
            [Pattern("passport_book_latin", r"(?<![\w])[ABCEHIKMOPTX]{2}[ №]{0,2}\d{6}(?![\d\w])", 0.35)],
            context_stems=("паспорт", "passport", "серія", "серії", "series"),
            context_boost=0.4,
            require_context=True,
            language=language,
            name="UaPassportBookLatinRecognizer",
        ),
        UaPatternRecognizer(
            "UA_PASSPORT",
            [Pattern("passport_id", r"(?<![\d\w])\d{9}(?![\d\w])", 0.45)],
            context_stems=("паспорт", "id-карт", "id карт", "ід-карт", "документ", "passport", "id card"),
            context_boost=0.45,
            require_context=True,
            negative_stems=NEGATIVE_STEMS,
            language=language,
            name="UaPassportIdRecognizer",
        ),
        UaPatternRecognizer(
            "PHONE_NUMBER",
            [Pattern(
                "ua_phone",
                r"(?<![\d\w])(?:\+?38[ \-]?)?\(?0[ \-]?\d{2}\)?[ \-]?\d{3}[ \-]?\d{2}[ \-]?\d{2}(?![\d\w])",
                0.6,
            )],
            context_stems=("тел", "моб", "phone", "дзвон", "номер"),
            validator=v.ua_phone_is_valid,
            context_boost=0.25,
            negative_stems=NEGATIVE_STEMS,
            language=language,
            name="UaPhoneRecognizer",
        ),
    ]
