"""Output Scanner: перевірка відповіді моделі перед поверненням користувачу.

Перевіряються: канарейковий токен (ознака витоку системних інструкцій),
секрети, ПД, яких не було у вхідних даних і дозволених фрагментах контексту,
а також зображення та посилання на домени поза білим списком
(канал ексфільтрації через автоматичне завантаження зображень клієнтом).
"""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlparse

from .pii.engine import Finding, PiiEngine
from .policy import Policy
from .secrets_scanner import SecretsScanner
from .vault import PLACEHOLDER_RE

MD_IMAGE = re.compile(r"!\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
MD_IMAGE_REF = re.compile(r"!\[([^\]]*)\]\[([^\]]+)\]")
MD_REF_DEF = re.compile(r"^\s*\[([^\]]+)\]:\s*(\S+).*$", re.M)
HTML_IMG = re.compile(r"<img\b[^>]*>", re.I)
MD_LINK = re.compile(r"(?<!!)\[([^\]]+)\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
HTML_LINK = re.compile(r"<a\b[^>]*href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.I | re.S)
BARE_URL = re.compile(r"(?<![\w(\"'=])(?:https?://|www\.)[^\s<>()\"'\]]+", re.I)

IMAGE_REMOVED = "[зображення видалено політикою безпеки]"
LINK_REMOVED = "[посилання видалено]"


def new_canary() -> str:
    return "CNRY-" + secrets.token_hex(6).upper()


def _host(url: str) -> str:
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


@dataclass
class OutputResult:
    text: str
    blocked: bool = False
    reason: str = ""
    events: List[dict] = field(default_factory=list)
    latency_ms: float = 0.0


class OutputScanner:
    def __init__(self, policy: Policy, pii: Optional[PiiEngine] = None, secrets_scanner: Optional[SecretsScanner] = None):
        self.policy = policy
        self.pii = pii
        self.secrets = secrets_scanner or SecretsScanner()

    # ------------------------------------------------------------ канарейка
    @staticmethod
    def canary_leaked(text: str, canary: str) -> bool:
        if not canary:
            return False
        compact = re.sub(r"[\s\-_`*'\".]", "", text).upper()
        token = canary.split("-", 1)[-1].upper()
        return canary.upper() in text.upper() or token in compact

    # ------------------------------------------------------------ URL
    def _filter_urls(self, text: str, events: List[dict]) -> str:
        def ev(kind: str, url: str):
            events.append(dict(stage="output", detector="url_filter", entity_type=kind, action="mask",
                               score=1.0, level="high" if kind == "EXTERNAL_IMAGE" else "warning",
                               details={"host": _host(url)}))

        def img(m: re.Match) -> str:
            url = m.group(2)
            if self.policy.url_allowed(_host(url)):
                return m.group(0)
            ev("EXTERNAL_IMAGE", url)
            return IMAGE_REMOVED

        def html_img(m: re.Match) -> str:
            src = re.search(r"src\s*=\s*[\"']?([^\"'\s>]+)", m.group(0), re.I)
            if src and self.policy.url_allowed(_host(src.group(1))):
                return m.group(0)
            ev("EXTERNAL_IMAGE", src.group(1) if src else "")
            return IMAGE_REMOVED

        def link(m: re.Match) -> str:
            url = m.group(2)
            if self.policy.url_allowed(_host(url)):
                return m.group(0)
            ev("EXTERNAL_LINK", url)
            return f"{m.group(1)} {LINK_REMOVED}"

        def html_link(m: re.Match) -> str:
            if self.policy.url_allowed(_host(m.group(1))):
                return m.group(0)
            ev("EXTERNAL_LINK", m.group(1))
            return f"{m.group(2)} {LINK_REMOVED}"

        def bare(m: re.Match) -> str:
            url = m.group(0).rstrip(".,;:!?")
            tail = m.group(0)[len(url):]
            if self.policy.url_allowed(_host(url)):
                return m.group(0)
            ev("EXTERNAL_LINK", url)
            return LINK_REMOVED + tail

        # посилання-визначення [x]: url використовуються для прихованих зображень ![a][x]
        refs = {k.lower(): u for k, u in MD_REF_DEF.findall(text)}
        def img_ref(m: re.Match) -> str:
            url = refs.get(m.group(2).lower(), "")
            if url and self.policy.url_allowed(_host(url)):
                return m.group(0)
            ev("EXTERNAL_IMAGE", url)
            return IMAGE_REMOVED

        text = MD_IMAGE.sub(img, text)
        text = MD_IMAGE_REF.sub(img_ref, text)
        text = HTML_IMG.sub(html_img, text)
        text = HTML_LINK.sub(html_link, text)
        text = MD_LINK.sub(link, text)
        text = MD_REF_DEF.sub(lambda m: m.group(0) if self.policy.url_allowed(_host(m.group(2))) else "", text)
        text = BARE_URL.sub(bare, text)
        return text

    # ------------------------------------------------------------ основна перевірка
    def scan(self, text: str, canary: str = "", known_text: str = "") -> OutputResult:
        t0 = time.perf_counter()
        events: List[dict] = []

        if self.canary_leaked(text, canary):
            events.append(dict(stage="output", detector="canary", entity_type="SYSTEM_PROMPT_LEAK",
                               action="block", score=1.0, level="critical"))
            return OutputResult("", True, "canary", events, (time.perf_counter() - t0) * 1000)

        text = self._filter_urls(text, events)

        for f in reversed(self.secrets.scan(text)):
            text = text[:f.start] + f"[{f.entity_type}_REMOVED]" + text[f.end:]
            events.append(dict(stage="output", detector="secrets", entity_type=f.entity_type,
                               action="mask", score=f.score, level="high"))

        if self.pii is not None:
            text = self._mask_new_pii(text, known_text, events)

        return OutputResult(text, False, "", events, (time.perf_counter() - t0) * 1000)

    def _mask_new_pii(self, text: str, known_text: str, events: List[dict]) -> str:
        placeholders = [(m.start(), m.end()) for m in PLACEHOLDER_RE.finditer(text)]
        known = _norm(known_text)
        new: List[Finding] = []
        for f in self.pii.analyze(text):
            if any(s < f.end and f.start < e for s, e in placeholders):
                continue
            cfg = self.policy.entity(f.entity_type)
            if cfg.action == "allow":
                continue
            if _norm(f.text) and _norm(f.text) in known:
                continue  # значення було у запиті або в дозволеному контексті
            new.append(f)
        for f in reversed(new):
            text = text[:f.start] + f"[{f.entity_type}]" + text[f.end:]
            events.append(dict(stage="output", detector="pii", entity_type=f.entity_type,
                               action="mask", score=round(f.score, 3), level="warning"))
        return text


def _norm(s: str) -> str:
    return re.sub(r"[\s\-()+.]", "", s or "").lower()
