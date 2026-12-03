"""Pseudonymization Vault: заміна ПД псевдонімами та зворотна підстановка.

Відповідність псевдонімів реальним значенням зберігається в межах сесії.
Реальні значення шифруються AES-256-GCM (кожен запис – власний nonce,
ідентифікатор сесії використовується як додаткові автентифіковані дані),
записи видаляються після завершення сесії або спливання TTL.
"""

from __future__ import annotations

import base64
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .pii.engine import Finding

PLACEHOLDER_RE = re.compile(r"\[?\b([A-Z][A-Z_]*?)_(\d{1,4})\b\]?")


@dataclass
class VaultEntry:
    placeholder: str
    entity_type: str
    nonce: bytes
    ciphertext: bytes
    expires_at: float


class PseudonymVault:
    def __init__(self, key: Optional[bytes] = None, ttl_seconds: int = 3600, store=None):
        self.key = key or AESGCM.generate_key(bit_length=256)
        if len(self.key) != 32:
            raise ValueError("AES-256 key must be 32 bytes")
        self._aes = AESGCM(self.key)
        self.ttl = ttl_seconds
        self.store = store  # необов'язкове сховище в БД (таблиця pseudonym_map)
        self._sessions: Dict[str, Dict[str, VaultEntry]] = {}
        self._by_value: Dict[Tuple[str, str], str] = {}
        self._lock = threading.Lock()

    @staticmethod
    def key_from_env(var: str = "GUARD_VAULT_KEY") -> Optional[bytes]:
        raw = os.environ.get(var)
        return base64.b64decode(raw) if raw else None

    def _encrypt(self, session_id: str, value: str) -> Tuple[bytes, bytes]:
        nonce = os.urandom(12)
        return nonce, self._aes.encrypt(nonce, value.encode("utf-8"), session_id.encode("utf-8"))

    def _decrypt(self, session_id: str, entry: VaultEntry) -> str:
        return self._aes.decrypt(entry.nonce, entry.ciphertext, session_id.encode("utf-8")).decode("utf-8")

    def placeholder_for(self, session_id: str, entity_type: str, value: str) -> str:
        norm = re.sub(r"\s+", " ", value.strip())
        with self._lock:
            key = (session_id, entity_type + "\x00" + norm.lower())
            if key in self._by_value and self._by_value[key] in self._sessions.get(session_id, {}):
                return self._by_value[key]
            entries = self._sessions.setdefault(session_id, {})
            n = 1 + sum(1 for e in entries.values() if e.entity_type == entity_type)
            placeholder = f"[{entity_type}_{n}]"
            nonce, ct = self._encrypt(session_id, value)
            entry = VaultEntry(placeholder, entity_type, nonce, ct, time.time() + self.ttl)
            entries[placeholder] = entry
            self._by_value[key] = placeholder
        if self.store is not None:
            self.store.save_pseudonym(session_id, placeholder, nonce + ct, entry.expires_at)
        return placeholder

    def pseudonymize(self, session_id: str, text: str, findings: Iterable[Finding]) -> Tuple[str, List[Tuple[Finding, str]]]:
        """Замінює знахідки псевдонімами. Повертає новий текст і пари (знахідка, псевдонім)."""
        # нумерація псевдонімів – у порядку появи в тексті, заміна – з кінця,
        # щоб не зсувалися позиції ще не замінених знахідок
        ordered = sorted(findings, key=lambda x: x.start)
        replaced = [(f, self.placeholder_for(session_id, f.entity_type, f.text)) for f in ordered]
        out = text
        for f, ph in reversed(replaced):
            out = out[:f.start] + ph + out[f.end:]
        return out, replaced

    def deanonymize(self, session_id: str, text: str) -> str:
        entries = self._sessions.get(session_id) or {}
        if not entries:
            return text

        def repl(m: re.Match) -> str:
            ph = f"[{m.group(1)}_{m.group(2)}]"
            entry = entries.get(ph)
            if entry is None or entry.expires_at < time.time():
                return m.group(0)
            return self._decrypt(session_id, entry)

        return PLACEHOLDER_RE.sub(repl, text)

    def known_values(self, session_id: str) -> List[str]:
        return [self._decrypt(session_id, e) for e in (self._sessions.get(session_id) or {}).values()]

    def end_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
            for k in [k for k in self._by_value if k[0] == session_id]:
                self._by_value.pop(k, None)
        if self.store is not None:
            self.store.delete_pseudonyms(session_id)

    def purge_expired(self) -> int:
        now, removed = time.time(), 0
        with self._lock:
            for sid in list(self._sessions):
                entries = self._sessions[sid]
                for ph in [ph for ph, e in entries.items() if e.expires_at < now]:
                    entries.pop(ph)
                    removed += 1
                if not entries:
                    self._sessions.pop(sid)
        return removed
