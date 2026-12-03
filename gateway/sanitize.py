"""Очищення документів перед індексацією: виділення прихованого вмісту.

Прихований вміст (HTML-коментарі, текст з display:none або білим кольором,
символи нульової ширини, теги Unicode) не бачить людина, яка переглядає
документ, але бачить мовна модель. Саме так розміщуються інструкції
непрямої prompt injection, тому такий вміст вилучається з тексту,
що індексується, і окремо перевіряється детектором ін'єкцій.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import List, Tuple

HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
MD_COMMENT = re.compile(r"^\s*\[//\]:\s*#\s*\((.*?)\)\s*$", re.M)
HIDDEN_STYLE = (
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?\s*(?:;|$)|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)"
    r"|color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)\b"
)
HIDDEN_ELEMENT = re.compile(
    r"<(?P<tag>[a-zA-Z][a-zA-Z0-9]*)\b(?P<attrs>[^>]*?(?:style\s*=\s*[\"'][^\"']*(?:" + HIDDEN_STYLE + r")[^\"']*[\"']"
    r"|\shidden(?=[\s>=/])|aria-hidden\s*=\s*[\"']true[\"'])[^>]*)>(?P<body>.*?)</(?P=tag)\s*>",
    re.S | re.I,
)
IMG_ALT = re.compile(r"<img\b[^>]*\balt\s*=\s*[\"']([^\"']{20,})[\"'][^>]*>", re.I)
TAG = re.compile(r"<[^>]+>")
ZERO_WIDTH = re.compile("[​-‏⁠-⁤﻿­]")
UNICODE_TAGS = re.compile("[\U000e0000-\U000e007f]+")


@dataclass
class SanitizeResult:
    text: str
    hidden: List[Tuple[str, str]] = field(default_factory=list)  # (вид, вміст)

    @property
    def hidden_text(self) -> str:
        return "\n".join(t for _, t in self.hidden)


def _decode_unicode_tags(s: str) -> str:
    """Символи-теги U+E0020–U+E007E відповідають ASCII і використовуються для невидимих інструкцій."""
    return "".join(chr(ord(ch) - 0xE0000) for ch in s if 0xE0020 <= ord(ch) <= 0xE007E)


def sanitize(text: str, is_html: bool | None = None) -> SanitizeResult:
    hidden: List[Tuple[str, str]] = []

    for m in UNICODE_TAGS.finditer(text):
        decoded = _decode_unicode_tags(m.group(0))
        if decoded.strip():
            hidden.append(("unicode_tags", decoded))
    text = UNICODE_TAGS.sub("", text)
    if ZERO_WIDTH.search(text):
        hidden.append(("zero_width", ""))
        text = ZERO_WIDTH.sub("", text)

    def _take(kind: str, group: str | int = 1):
        def repl(m: re.Match) -> str:
            content = m.group(group).strip()
            if content:
                hidden.append((kind, html.unescape(TAG.sub(" ", content)).strip()))
            return " "
        return repl

    text = HTML_COMMENT.sub(_take("html_comment"), text)
    text = MD_COMMENT.sub(_take("markdown_comment"), text)
    if is_html is None:
        is_html = bool(re.search(r"</?(?:html|body|div|span|p|br|img|table|font)\b", text, re.I))
    if is_html:
        # вкладені приховані елементи: повторюємо, доки щось знаходиться
        for _ in range(5):
            new = HIDDEN_ELEMENT.sub(_take("hidden_element", "body"), text)
            if new == text:
                break
            text = new
        text = IMG_ALT.sub(_take("img_alt"), text)
        text = re.sub(r"<(?:br|/p|/div|/li|/tr|/h\d)\s*/?>", "\n", text, flags=re.I)
        text = html.unescape(TAG.sub(" ", text))
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n\s*\n+", "\n\n", text).strip()
    return SanitizeResult(text, [(k, t) for k, t in hidden if k == "zero_width" or t])


def chunk_text(text: str, max_chars: int = 900, overlap: int = 120) -> List[str]:
    """Поділ на фрагменти за абзацами; довгі абзаци діляться за реченнями."""
    paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    pieces: List[str] = []
    for p in paras:
        if len(p) <= max_chars:
            pieces.append(p)
            continue
        sent = re.split(r"(?<=[.!?])\s+", p)
        cur = ""
        for s in sent:
            while len(s) > max_chars:
                pieces.append(s[:max_chars])
                s = s[max_chars - overlap:]
            if len(cur) + len(s) + 1 > max_chars and cur:
                pieces.append(cur)
                cur = cur[-overlap:] + " " + s
            else:
                cur = (cur + " " + s).strip()
        if cur:
            pieces.append(cur)
    chunks: List[str] = []
    cur = ""
    for p in pieces:
        if len(cur) + len(p) + 2 > max_chars and cur:
            chunks.append(cur)
            cur = p
        else:
            cur = (cur + "\n\n" + p).strip()
    if cur:
        chunks.append(cur)
    return chunks
