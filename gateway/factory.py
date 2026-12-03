"""Створення шлюзу з конфігураційних файлів і змінних оточення.

Моделі (spaCy, класифікатор ін'єкцій, ембединги) завантажуються лише з
локального кешу; якщо модель відсутня, у журнал записується попередження
і використовується резервний варіант або політика fail-closed.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .audit import AuditLogger, DbSink, ElasticsearchSink, JsonlSink
from .db import Database
from .injection import DetectorUnavailable, InjectionClassifier, InjectionDetector
from .llm import ModelRouter
from .metrics import Metrics
from .output_scanner import OutputScanner
from .pii.engine import PiiEngine
from .pipeline import Gateway
from .policy import Policy, UserDirectory
from .rag import E5Embedder, HashingEmbedder, RagService
from .secrets_scanner import SecretsScanner
from .tools import DemoBackend, ToolGuard, build_tools
from .vault import PseudonymVault

log = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parent.parent


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


@dataclass
class Components:
    gateway: Gateway
    users: UserDirectory
    policy_path: Path
    status: dict


def load_dotenv(path: Path = ROOT / ".env") -> None:
    """Змінні з файлу .env (наявні змінні оточення не перезаписуються)."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, val = line.split("=", 1)
            if val.strip():
                os.environ.setdefault(k.strip(), val.strip().strip("'\""))


def build(policy_path: Optional[str] = None, users_path: Optional[str] = None) -> Components:
    load_dotenv()
    status: dict = {}
    policy_path = Path(policy_path or env("GUARD_POLICY", str(ROOT / "config/policy.yaml")))
    users = UserDirectory.load(users_path or env("GUARD_USERS", str(ROOT / "config/users.yaml")))

    db = Database(env("DATABASE_URL", f"sqlite:///{ROOT / 'data/gateway.db'}"))
    db.sync_users(users._by_id.values())
    latest = db.latest_policy()
    if latest is not None:
        policy = Policy.from_yaml(latest.content)
        status["policy_source"] = f"db:v{latest.version}"
    else:
        text = policy_path.read_text(encoding="utf-8")
        policy = Policy.from_yaml(text)
        db.save_policy(policy.version, text, "bootstrap")
        status["policy_source"] = str(policy_path)

    # PII Engine
    pii = PiiEngine(uk_model=env("SPACY_UK_MODEL", "uk_core_news_lg"), en_model=env("SPACY_EN_MODEL", "en_core_web_lg"),
                    score_threshold=policy.pii_score_threshold)
    status["ner_uk"] = pii.ner_available("uk")
    status["ner_en"] = pii.ner_available("en")

    # Injection Detector
    classifier = None
    model_id = env("INJECTION_MODEL", "protectai/deberta-v3-base-prompt-injection-v2")
    if model_id.lower() not in ("", "none", "off"):
        try:
            classifier = InjectionClassifier(model_id, device=env("INJECTION_DEVICE") or None)
            status["injection_classifier"] = model_id
        except DetectorUnavailable as e:
            log.warning("%s; using heuristic rules only", e)
            status["injection_classifier"] = None
    injection = InjectionDetector(classifier, classifier_required=env("INJECTION_CLASSIFIER_REQUIRED") == "1",
                                  classifier_languages=tuple(env("INJECTION_CLASSIFIER_LANGS", "en").split(",")))

    # RAG
    from qdrant_client import QdrantClient

    if env("QDRANT_URL"):
        qclient = QdrantClient(url=env("QDRANT_URL"))
    else:
        path = ROOT / "data/qdrant"
        path.mkdir(parents=True, exist_ok=True)
        qclient = QdrantClient(path=str(path))
    embedder = None
    emb_id = env("EMBEDDING_MODEL", "intfloat/multilingual-e5-small")
    if emb_id.lower() not in ("", "hashing", "none"):
        try:
            embedder = E5Embedder(emb_id)
        except Exception as e:
            log.warning("embedding model %s unavailable (%s); using hashing embedder", emb_id, type(e).__name__)
    embedder = embedder or HashingEmbedder()
    status["embedder"] = embedder.name
    collection = "kb_" + re.sub(r"[^a-z0-9]+", "_", embedder.name.lower()).strip("_")
    secrets = SecretsScanner()
    rag = RagService(policy, qclient, embedder, injection, secrets, collection=collection)

    # журнал подій і метрики
    metrics = Metrics()
    sinks = [JsonlSink(env("AUDIT_LOG", str(ROOT / "logs/security_events.jsonl"))), DbSink(db)]
    if env("ELASTICSEARCH_URL"):
        try:
            sinks.append(ElasticsearchSink(env("ELASTICSEARCH_URL"), env("ELASTICSEARCH_INDEX", "llm-guard-events")))
            status["elasticsearch"] = True
        except Exception as e:
            log.warning("Elasticsearch sink disabled: %s", e)
            status["elasticsearch"] = False
    audit = AuditLogger(sinks, metrics=metrics)

    vault = PseudonymVault(PseudonymVault.key_from_env(), ttl_seconds=policy.session_ttl_seconds, store=db)
    tool_guard = ToolGuard(policy, build_tools(DemoBackend(ROOT / "data")), secrets, store=db)
    router = ModelRouter.from_env(policy)
    status["external_model"] = router.clients.get("external") is not None

    gw = Gateway(policy, router=router, pii=pii, secrets=secrets, injection=injection, vault=vault, rag=rag,
                 output=OutputScanner(policy, pii, secrets), tool_guard=tool_guard, audit=audit, metrics=metrics,
                 db=db)
    metrics.kb_chunks.set(rag.count())
    return Components(gw, users, policy_path, status)
