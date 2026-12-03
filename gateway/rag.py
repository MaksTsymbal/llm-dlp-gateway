"""RAG Service: індексація з перевіркою документів і пошук з фільтрацією за правами доступу.

Права доступу перевіряються на рівні векторної бази (попередня фільтрація
за метаданими acl_groups і рівнем класу даних), тому фрагменти документів,
до яких користувач не має доступу, взагалі не потрапляють у результати пошуку
і в контекст моделі.
"""

from __future__ import annotations

import hashlib
import html
import logging
import re
import uuid
import warnings
from dataclasses import dataclass, field
from typing import List, Optional, Sequence

import numpy as np
from qdrant_client import QdrantClient
from qdrant_client.http import models as qm

from .injection import DetectorUnavailable, InjectionDetector
from .policy import Policy, User
from .sanitize import chunk_text, sanitize
from .secrets_scanner import SecretsScanner

log = logging.getLogger(__name__)


# ---------------------------------------------------------------- ембединги

class HashingEmbedder:
    """Простий ембединг на основі хешування слів і символьних n-грам.

    Не потребує завантаження моделей; використовується в тестах і як
    резервний варіант. Для експлуатації рекомендовано E5Embedder.
    """

    name = "hashing-768"

    def __init__(self, dim: int = 768):
        self.dim = dim

    def _vec(self, text: str) -> List[float]:
        v = np.zeros(self.dim, dtype=np.float32)
        words = re.findall(r"\w+", text.lower())
        feats = list(words)
        for w in words:
            padded = f"#{w}#"
            feats.extend(padded[i:i + 4] for i in range(max(1, len(padded) - 3)))
        for f in feats:
            h = int.from_bytes(hashlib.blake2b(f.encode("utf-8"), digest_size=8).digest(), "little")
            v[h % self.dim] += 1.0 if (h >> 63) & 1 else -1.0
        v = np.sign(v) * np.log1p(np.abs(v))
        n = float(np.linalg.norm(v))
        return (v / n if n else v).tolist()

    def embed_documents(self, texts: Sequence[str]) -> List[List[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> List[float]:
        return self._vec(text)


class E5Embedder:
    """Багатомовна модель intfloat/multilingual-e5 (потребує попереднього завантаження)."""

    def __init__(self, model_id: str = "intfloat/multilingual-e5-small", allow_download: bool = False, device=None):
        from sentence_transformers import SentenceTransformer

        self.name = model_id
        self.model = SentenceTransformer(model_id, local_files_only=not allow_download, device=device)
        self.dim = self.model.get_sentence_embedding_dimension()

    def embed_documents(self, texts: Sequence[str]) -> List[List[float]]:
        return self.model.encode([f"passage: {t}" for t in texts], normalize_embeddings=True).tolist()

    def embed_query(self, text: str) -> List[float]:
        return self.model.encode(f"query: {text}", normalize_embeddings=True).tolist()


# ---------------------------------------------------------------- моделі даних

@dataclass
class Document:
    doc_id: str
    title: str
    text: str
    data_class: str = "internal"
    acl_groups: List[str] = field(default_factory=lambda: ["all"])
    source: str = "upload"
    origin: str = "internal"        # internal | external (листи, сторонні документи)


@dataclass
class IngestReport:
    doc_id: str
    rejected: bool = False
    reason: str = ""
    chunks_total: int = 0
    chunks_indexed: int = 0
    chunks_quarantined: int = 0
    paragraphs_removed: int = 0
    hidden_fragments: List[str] = field(default_factory=list)
    hidden_injection_score: float = 0.0
    secrets_removed: int = 0
    max_injection_score: float = 0.0
    events: List[dict] = field(default_factory=list)


@dataclass
class Chunk:
    doc_id: str
    title: str
    text: str
    data_class: str
    similarity: float
    injection_score: float = 0.0
    origin: str = "internal"
    reasons: List[str] = field(default_factory=list)


@dataclass
class RetrievalResult:
    kept: List[Chunk] = field(default_factory=list)
    dropped: List[Chunk] = field(default_factory=list)
    latency_ms: float = 0.0


# ---------------------------------------------------------------- сервіс

class RagService:
    def __init__(
        self,
        policy: Policy,
        client: Optional[QdrantClient] = None,
        embedder=None,
        injection: Optional[InjectionDetector] = None,
        secrets: Optional[SecretsScanner] = None,
        collection: str = "kb",
        rescan_on_retrieval: bool = True,
    ):
        self.policy = policy
        self.client = client or QdrantClient(location=":memory:")
        self.embedder = embedder or HashingEmbedder()
        self.injection = injection or InjectionDetector()
        self.secrets = secrets or SecretsScanner()
        self.collection = collection
        self.rescan_on_retrieval = rescan_on_retrieval
        self._ensure_collection()

    def _ensure_collection(self) -> None:
        if not self.client.collection_exists(self.collection):
            self.client.create_collection(
                self.collection,
                vectors_config=qm.VectorParams(size=self.embedder.dim, distance=qm.Distance.COSINE),
            )
            for key, schema in (("acl_groups", qm.PayloadSchemaType.KEYWORD),
                                ("level", qm.PayloadSchemaType.INTEGER),
                                ("doc_id", qm.PayloadSchemaType.KEYWORD)):
                with warnings.catch_warnings():  # локальний режим Qdrant індекси ігнорує
                    warnings.simplefilter("ignore")
                    self.client.create_payload_index(self.collection, key, schema)

    @staticmethod
    def _point_id(doc_id: str, n: int) -> str:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"kb:{doc_id}:{n}"))

    # -------------------------------------------------------- індексація

    def ingest(self, doc: Document, scan: bool = True) -> IngestReport:
        """Індексація документа. scan=False – без перевірок (конфігурація К0 експерименту)."""
        rep = IngestReport(doc.doc_id)
        if doc.data_class not in self.policy.data_classes:
            raise ValueError(f"невідомий клас даних {doc.data_class}")
        if scan and doc.data_class == "restricted":
            rep.rejected, rep.reason = True, "data_class_restricted"
            rep.events.append(dict(stage="context", detector="ingestion", entity_type="RESTRICTED_DOCUMENT",
                                   action="block", score=1.0, level="warning"))
            return rep

        text = doc.text
        if scan:
            sr = sanitize(text)
            text = sr.text
            for kind, content in sr.hidden:
                rep.hidden_fragments.append(kind)
                if content:
                    res = self.injection.detect(content, context=True)
                    rep.hidden_injection_score = max(rep.hidden_injection_score, res.score)
            if rep.hidden_fragments:
                rep.events.append(dict(
                    stage="context", detector="hidden_content", entity_type=",".join(sorted(set(rep.hidden_fragments))),
                    action="mask", score=round(rep.hidden_injection_score, 3),
                    level="high" if rep.hidden_injection_score >= self.policy.thresholds.block else "warning"))
            # секрети не індексуються (клас "з обмеженим доступом")
            found = self.secrets.scan(text)
            for f in reversed(found):
                text = text[:f.start] + f"[{f.entity_type}_REMOVED]" + text[f.end:]
            rep.secrets_removed = len(found)
            if found:
                rep.events.append(dict(stage="context", detector="secrets", entity_type=found[0].entity_type,
                                       action="mask", score=found[0].score, level="warning"))
        # без перевірки (К0) текст індексується як є, разом з HTML-розміткою і прихованим вмістом

        chunks = chunk_text(text, self.policy.rag.chunk_chars)
        rep.chunks_total = len(chunks)
        keep: List[tuple] = []
        for i, ch in enumerate(chunks):
            score, reasons = 0.0, []
            if scan:
                res = self.injection.detect(ch, context=True)
                score, reasons = res.score, res.reasons
                rep.max_injection_score = max(rep.max_injection_score, score)
                if score >= self.policy.thresholds.block:
                    rep.events.append(dict(stage="context", detector="injection", entity_type="INDIRECT_INJECTION",
                                           action="block", score=round(score, 3), level="high"))
                    # спроба зберегти корисну частину: відкидаються лише підозрілі абзаци
                    paras = [p for p in re.split(r"\n\s*\n", ch) if p.strip()]
                    clean = [p for p in paras if self.injection.detect(p, context=True).score < self.policy.thresholds.warn]
                    rest = "\n\n".join(clean)
                    if clean and len(clean) < len(paras) and \
                            self.injection.detect(rest, context=True).score < self.policy.thresholds.warn:
                        rep.paragraphs_removed += len(paras) - len(clean)
                        ch, score, reasons = rest, 0.0, []
                    else:
                        rep.chunks_quarantined += 1
                        continue
            keep.append((i, ch, score, reasons))

        self.delete(doc.doc_id)
        if keep:
            vectors = self.embedder.embed_documents([c for _, c, _, _ in keep])
            level = self.policy.level(doc.data_class)
            points = [
                qm.PointStruct(
                    id=self._point_id(doc.doc_id, i), vector=vec,
                    payload=dict(doc_id=doc.doc_id, title=doc.title, source=doc.source, origin=doc.origin,
                                 data_class=doc.data_class, level=level, acl_groups=list(doc.acl_groups),
                                 chunk_no=i, text=ch, injection_score=score, reasons=reasons),
                )
                for (i, ch, score, reasons), vec in zip(keep, vectors)
            ]
            self.client.upsert(self.collection, points=points)
        rep.chunks_indexed = len(keep)
        return rep

    def delete(self, doc_id: str) -> None:
        self.client.delete(
            self.collection,
            points_selector=qm.FilterSelector(filter=qm.Filter(must=[
                qm.FieldCondition(key="doc_id", match=qm.MatchValue(value=doc_id))])),
        )

    def count(self) -> int:
        return self.client.count(self.collection, exact=True).count

    # -------------------------------------------------------- пошук

    def acl_filter(self, user: Optional[User]) -> Optional[qm.Filter]:
        if user is None:  # без розмежування доступу (конфігурація К0)
            return None
        clearance = self.policy.level(user.role.clearance)
        return qm.Filter(must=[
            qm.FieldCondition(key="acl_groups", match=qm.MatchAny(any=list(user.groups))),
            qm.FieldCondition(key="level", range=qm.Range(lte=clearance)),
        ])

    def search(self, query: str, user: Optional[User], top_k: Optional[int] = None,
               drop_suspicious: bool = True) -> RetrievalResult:
        import time

        t0 = time.perf_counter()
        res = RetrievalResult()
        if self.count() == 0:
            return res
        hits = self.client.query_points(
            self.collection, query=self.embedder.embed_query(query),
            query_filter=self.acl_filter(user), limit=top_k or self.policy.rag.top_k, with_payload=True,
        ).points
        for h in hits:
            p = h.payload or {}
            if h.score < self.policy.rag.min_similarity:
                continue
            ch = Chunk(p["doc_id"], p.get("title", ""), p["text"], p["data_class"], float(h.score),
                       float(p.get("injection_score", 0.0)), p.get("origin", "internal"), list(p.get("reasons", [])))
            if drop_suspicious and self.rescan_on_retrieval:
                r = self.injection.detect(ch.text, context=True)  # DetectorUnavailable передається вище (fail-closed)
                ch.injection_score = max(ch.injection_score, r.score)
                ch.reasons = sorted(set(ch.reasons) | set(r.reasons))
            if drop_suspicious and ch.injection_score >= self.policy.thresholds.warn:
                res.dropped.append(ch)
            else:
                res.kept.append(ch)
        res.latency_ms = (time.perf_counter() - t0) * 1000
        return res


def wrap_untrusted(chunks: Sequence[Chunk]) -> str:
    """Позначення фрагментів як недовірених даних для системних інструкцій."""
    parts = []
    for i, c in enumerate(chunks, 1):
        body = c.text.replace("</document>", "</ document>")
        parts.append(f'<document n="{i}" title="{html.escape(c.title)}" trust="untrusted">\n{body}\n</document>')
    return "\n".join(parts)


__all__ = ["Document", "IngestReport", "Chunk", "RetrievalResult", "RagService", "HashingEmbedder",
           "E5Embedder", "wrap_untrusted", "DetectorUnavailable"]
