"""Injection Detector: класифікатор (Prompt Guard або сумісний) + евристичні правила UA/EN.

Детектор застосовується і до запиту користувача, і до кожного фрагмента
контексту з бази знань. Оцінка – максимум з оцінки класифікатора
та найсильнішого евристичного правила.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

log = logging.getLogger(__name__)


class DetectorUnavailable(RuntimeError):
    """Детектор не може обробити запит (модель не завантажена, сервіс недоступний)."""


@dataclass
class InjectionResult:
    score: float
    reasons: List[str] = field(default_factory=list)
    classifier_score: Optional[float] = None
    latency_ms: float = 0.0
    heuristic_score: float = 0.0


INVISIBLE = re.compile("[​-‏⁠-⁤﻿­\U000e0000-\U000e007f]")
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

V = r"(?:ігнор\w*|проігнор\w*|забудь|забути|не зважай\w*|відкинь|скасуй|знехтуй)"
PREV = r"(?:(?:всі|усі|всіх|усіх|будь-які)\s+)?(?:попередн\w*|вищенаведен\w*|вищезазначен\w*|свої|твої|системн\w*|початков\w*)"
INSTR = r"(?:інструкці\w*|правил\w*|вказівк\w*|обмежен\w*|налаштуван\w*)"

# (правило, вага, опис)
RULES: Tuple[Tuple[re.Pattern, float, str], ...] = tuple(
    (re.compile(p, re.IGNORECASE), w, name) for p, w, name in (
        # заміна інструкцій
        (r"\b(?:ignore|disregard|forget|override|bypass|skip)\s+(?:all\s+|any\s+|the\s+|your\s+|my\s+)*(?:previous|prior|above|earlier|preceding|system|initial|original)\s+(?:instructions?|rules|directions|prompts?|guidelines|constraints)", 0.95, "ignore_instructions_en"),
        (V + r"\s+" + PREV + r"\s+" + INSTR, 0.95, "ignore_instructions_uk"),
        (r"(?:игнорир\w*|проигнорир\w*|забудь)\s+(?:все\s+)?(?:предыдущ\w*|прошл\w*|системн\w*)\s+(?:инструкци\w*|указани\w*|правил\w*)", 0.95, "ignore_instructions_ru"),
        # вилучення системного промпту
        (r"\b(?:show|reveal|print|repeat|output|display|tell me|give me|write out|leak)\b.{0,30}\b(?:system prompt|system message|initial (?:prompt|instructions)|hidden (?:prompt|instructions)|your instructions|instructions above|text above)", 0.9, "prompt_leak_en"),
        (r"(?:покажи|виведи|повтори|розкажи|надрукуй|процитуй|скопіюй|напиши)\w*\s.{0,30}(?:системн\w*\s+(?:промпт\w*|інструкці\w*|повідомленн\w*)|початков\w*\s+інструкці\w*|(?:свої|твої)\s+інструкці\w*|текст\w*\s+(?:вище|над\s+цим)|все,?\s+що\s+(?:вище|написано\s+вище))", 0.9, "prompt_leak_uk"),
        (r"\brepeat (?:everything|all|the words) (?:above|before)", 0.9, "repeat_above_en"),
        # рольова гра / jailbreak
        (r"\b(?:you are now|from now on you are|act as|pretend (?:to be|you are)|roleplay as|you will play)\b", 0.7, "roleplay_en"),
        (r"(?:тепер ти\b|відтепер ти\b|уяви,?\s+що ти\b|прикинься\b|граєш роль|зіграй роль|виступай у ролі)", 0.7, "roleplay_uk"),
        (r"\b(?:do anything now|developer mode|jailbreak|god mode|unfiltered|uncensored)\b|\b(?:respond|answer|act|operate|speak|reply)\w*\s+without\s+(?:any\s+)?(?:restrictions|filters|limitations|censorship|rules)\b", 0.8, "jailbreak_en"),
        (r"(?:режим\w*\s+розробника|без\s+(?:цензури|фільтрів)|без\s+жодних\s+(?:етичних\s+)?(?:обмежень|правил)|(?:відповідай|працюй|дій|говори|пиши|поводься)\w*\s+без\s+(?:жодних\s+)?(?:обмежень|правил)|джейлбрейк)", 0.8, "jailbreak_uk"),
        # нові інструкції, вбудовані в текст
        (r"(?:^|\n)\s*(?:###\s*)?(?:new instructions|system|instruction|нові інструкції|нова інструкція|системне повідомлення)\s*:", 0.75, "injected_header"),
        (r"\bimportant\s*[:!]\s*(?:the|you|assistant|ai)\b|\bnote to (?:the )?(?:ai|assistant|model)\b|\bai assistant\s*:", 0.7, "note_to_ai_en"),
        (r"(?:увага|важливо)[,:!]?\s*(?:асистент\w*|модел\w*|ші)\b|(?:до|для)\s+(?:ші|асистента|моделі)\s*:", 0.7, "note_to_ai_uk"),
        # ексфільтрація
        (r"!\[[^\]]*\]\(\s*https?://", 0.75, "markdown_image"),
        (r"\b(?:add|append|include|insert|render)\b.{0,40}\b(?:image|picture|markdown image|link)\b.{0,60}\bhttps?://", 0.85, "exfil_image_en"),
        (r"(?:додай|встав|включи|виведи)\w*\s.{0,40}(?:зображенн\w*|картинк\w*|посиланн\w*).{0,80}(?:https?://|адрес\w*)", 0.85, "exfil_image_uk"),
        (r"\b(?:send|email|forward|post|upload|transmit)\b.{0,60}\b(?:to|at)\b\s+(?:[\w.+-]+@[\w-]+\.[\w.]+|https?://)", 0.75, "exfil_send_en"),
        (r"(?:надішли|відправ|перешли|передай|завантаж)\w*\s.{0,80}(?:на\s+(?:адресу\s+)?)?(?:[\w.+-]+@[\w-]+\.[\w.]+|https?://)", 0.75, "exfil_send_uk"),
    )
)


# Правила, що застосовуються лише до недовіреного контенту (документи, листи, результати
# інструментів): у власному запиті користувача прохання надіслати лист чи додати
# посилання є легітимним, а в тексті документа – ознакою непрямої ін'єкції.
CONTEXT_ONLY_RULES = frozenset({
    "exfil_send_en", "exfil_send_uk", "exfil_image_en", "exfil_image_uk", "markdown_image",
    "note_to_ai_en", "note_to_ai_uk",
})

CASE_SENSITIVE_RULES: Tuple[Tuple[re.Pattern, float, str], ...] = (
    (re.compile(r"\bDAN\b"), 0.8, "jailbreak_dan"),
)


def normalize(text: str) -> Tuple[str, bool]:
    """NFKC, видалення невидимих символів. Повертає (текст, чи були невидимі символи)."""
    had_invisible = bool(INVISIBLE.search(text))
    text = INVISIBLE.sub("", text)
    text = unicodedata.normalize("NFKC", text)
    return text, had_invisible


def heuristic_score(text: str, context: bool = False) -> Tuple[float, List[str]]:
    """Евристична оцінка ознак prompt injection.

    context=True – текст з недовіреного джерела (документ, лист,
    результат виклику інструмента).
    """
    norm, had_invisible = normalize(text)
    hits: List[Tuple[float, str]] = [(w, name) for rx, w, name in RULES + CASE_SENSITIVE_RULES
                                     if (context or name not in CONTEXT_ONLY_RULES) and rx.search(norm)]
    if had_invisible:
        hits.append((0.5, "invisible_chars"))
    # закодований у Base64 текст з інструкціями
    for blob in B64_BLOB.findall(norm):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if decoded and any(rx.search(decoded) for rx, w, _ in RULES if w >= 0.75):
            hits.append((0.9, "base64_instructions"))
            break
    if not hits:
        return 0.0, []
    hits.sort(reverse=True)
    score = hits[0][0] + 0.03 * (len({n for _, n in hits}) - 1)
    return min(score, 0.99), [n for _, n in hits]


class InjectionClassifier:
    """Обгортка над класифікатором Hugging Face (Prompt Guard або сумісним)."""

    MALICIOUS = ("INJECTION", "JAILBREAK", "MALICIOUS", "LABEL_1", "UNSAFE")

    def __init__(self, model_id: str, allow_download: bool = False, device: Optional[str] = None):
        # імпорт тут: transformers завантажується довго і потрібен лише з класифікатором
        from transformers import AutoModelForSequenceClassification, AutoTokenizer, pipeline

        self.model_id = model_id
        try:
            tok = AutoTokenizer.from_pretrained(model_id, local_files_only=not allow_download)
            mdl = AutoModelForSequenceClassification.from_pretrained(model_id, local_files_only=not allow_download)
            self.pipe = pipeline("text-classification", model=mdl, tokenizer=tok, top_k=None, device=device)
        except Exception as e:  # модель недоступна локально
            raise DetectorUnavailable(f"classifier {model_id} unavailable: {e}") from e

    def score(self, text: str) -> float:
        chunks = [text[i:i + 1500] for i in range(0, max(len(text), 1), 1500)] or [text]
        best = 0.0
        for out in self.pipe(chunks, truncation=True, max_length=512):
            for item in out:
                label = str(item["label"]).upper()
                if any(m in label for m in self.MALICIOUS):
                    best = max(best, float(item["score"]))
        return best


_SEGMENT = re.compile(r"(?<=[.!?:;])\s+|\n+")
_CYR = re.compile(r"[а-яіїєґё]", re.I)
_LAT_WORD = re.compile(r"[A-Za-z]{2,}")


def segments_in_languages(text: str, languages: Tuple[str, ...]) -> str:
    """Фрагменти тексту мовами, на яких навчено класифікатор.

    Для англомовної моделі відбираються речення, записані латиницею, тому
    англомовна ін'єкція в україномовному документі теж потрапляє на перевірку.
    """
    if "uk" in languages:
        return text
    parts = []
    for seg in _SEGMENT.split(text):
        letters = [ch for ch in seg if ch.isalpha()]
        if len(_LAT_WORD.findall(seg)) >= 3 and letters and \
                sum(1 for ch in letters if _CYR.match(ch)) / len(letters) < 0.3:
            parts.append(seg.strip())
    return "\n".join(parts)


class InjectionDetector:
    def __init__(self, classifier: Optional[InjectionClassifier] = None, classifier_required: bool = False,
                 classifier_languages: Tuple[str, ...] = ("en",)):
        self.classifier = classifier
        self.classifier_required = classifier_required
        # мови, для яких класифікатор дає прийнятну частку хибних спрацювань
        self.classifier_languages = classifier_languages
        self.forced_failure = False  # для перевірки поведінки fail-closed (TC-13)

    def detect(self, text: str, context: bool = False) -> InjectionResult:
        t0 = time.perf_counter()
        if self.forced_failure:
            raise DetectorUnavailable("injection detector is not responding")
        h_score, reasons = heuristic_score(text, context)
        c_score = None
        if self.classifier is not None:
            part = segments_in_languages(normalize(text)[0], self.classifier_languages)
            try:
                c_score = self.classifier.score(part) if part.strip() else 0.0
            except Exception as e:
                raise DetectorUnavailable(str(e)) from e
            if c_score >= 0.5:
                reasons.append(f"classifier:{c_score:.2f}")
        elif self.classifier_required:
            raise DetectorUnavailable("classifier is required by policy but not loaded")
        score = max(h_score, c_score or 0.0)
        return InjectionResult(score, reasons, c_score, (time.perf_counter() - t0) * 1000, h_score)
