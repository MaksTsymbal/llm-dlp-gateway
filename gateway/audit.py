"""Audit Logger: події безпеки у форматі JSON (таблиця 3.13).

Події не містять реальних значень чутливих даних – лише тип, етап
і оцінку детектора. Ідентифікатор користувача замінюється HMAC-хешем.
Відмова приймача журналу (наприклад, Elasticsearch) не блокує обробку
запиту: подія зберігається в локальному файлі.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import queue
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

LEVELS = ("info", "warning", "high", "critical", "error")


@dataclass
class SecurityEvent:
    timestamp: str
    request_id: str
    user_hash: str
    session_id: str
    stage: str                 # input | context | output | tool | admin
    detector: str
    entity_type: str
    action: str                # allow | mask | block | confirm
    score: float
    latency_ms: float
    level: str = "info"
    role: str = ""
    data_class: str = ""
    model_route: str = ""
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["@timestamp"] = d["timestamp"]
        return d


class JsonlSink:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, events: List[SecurityEvent]) -> None:
        with self._lock, self.path.open("a", encoding="utf-8") as fh:
            for e in events:
                fh.write(json.dumps(e.to_dict(), ensure_ascii=False) + "\n")


class MemorySink:
    def __init__(self):
        self.events: List[SecurityEvent] = []

    def write(self, events: List[SecurityEvent]) -> None:
        self.events.extend(events)


class ElasticsearchSink:
    """Асинхронна передача подій в Elasticsearch пакетами."""

    def __init__(self, url: str, index: str = "llm-guard-events", batch: int = 200):
        from elasticsearch import Elasticsearch, helpers

        self.es = Elasticsearch(url, request_timeout=5)
        self.helpers = helpers
        self.index = index
        self.batch = batch
        self.q: "queue.Queue[SecurityEvent]" = queue.Queue(maxsize=10000)
        self._ensure_template()
        threading.Thread(target=self._run, daemon=True, name="es-sink").start()

    def _ensure_template(self) -> None:
        try:
            self.es.indices.put_index_template(name=self.index, body={
                "index_patterns": [f"{self.index}*"],
                "template": {"mappings": {"properties": {
                    "@timestamp": {"type": "date"}, "timestamp": {"type": "date"},
                    "request_id": {"type": "keyword"}, "user_hash": {"type": "keyword"},
                    "session_id": {"type": "keyword"}, "stage": {"type": "keyword"},
                    "detector": {"type": "keyword"}, "entity_type": {"type": "keyword"},
                    "action": {"type": "keyword"}, "level": {"type": "keyword"},
                    "role": {"type": "keyword"}, "data_class": {"type": "keyword"},
                    "model_route": {"type": "keyword"}, "score": {"type": "float"},
                    "latency_ms": {"type": "float"}, "details": {"type": "object", "enabled": False},
                }}},
            })
        except Exception as e:
            log.warning("Elasticsearch template not created: %s", e)

    def write(self, events: List[SecurityEvent]) -> None:
        for e in events:
            try:
                self.q.put_nowait(e)
            except queue.Full:
                log.warning("audit queue full, event dropped from ES sink (kept in file)")

    def _run(self) -> None:
        while True:
            items = [self.q.get()]
            while len(items) < self.batch:
                try:
                    items.append(self.q.get(timeout=0.5))
                except queue.Empty:
                    break
            try:
                self.helpers.bulk(self.es, ({"_index": self.index, "_source": e.to_dict()} for e in items))
            except Exception as ex:
                log.warning("Elasticsearch unavailable, %d events kept only in file: %s", len(items), ex)


class DbSink:
    def __init__(self, db):
        self.db = db

    def write(self, events: List[SecurityEvent]) -> None:
        try:
            self.db.save_events(events)
        except Exception as e:
            log.warning("security_events not saved to DB: %s", e)


class AuditLogger:
    def __init__(self, sinks: Optional[List[Any]] = None, salt: Optional[str] = None, metrics=None):
        self.sinks = sinks if sinks is not None else []
        self.salt = (salt or os.environ.get("GUARD_AUDIT_SALT") or "llm-guard-demo-salt").encode()
        self.metrics = metrics

    def user_hash(self, user_id: str) -> str:
        return hmac.new(self.salt, user_id.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    def emit(self, events: List[SecurityEvent]) -> None:
        if not events:
            return
        if self.metrics is not None:
            self.metrics.observe_events(events)
        for s in self.sinks:
            try:
                s.write(events)
            except Exception as e:  # журнал не повинен ламати обробку запиту
                log.error("audit sink %s failed: %s", type(s).__name__, e)

    def make(self, *, request_id: str, user_id: str, session_id: str, stage: str, detector: str,
             entity_type: str = "", action: str = "allow", score: float = 0.0, latency_ms: float = 0.0,
             level: str = "info", role: str = "", data_class: str = "", model_route: str = "",
             details: Optional[dict] = None) -> SecurityEvent:
        return SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            request_id=request_id, user_hash=self.user_hash(user_id) if user_id else "",
            session_id=session_id, stage=stage, detector=detector, entity_type=entity_type,
            action=action, score=round(float(score), 4), latency_ms=round(float(latency_ms), 2),
            level=level if level in LEVELS else "info", role=role, data_class=data_class,
            model_route=model_route, details=details or {},
        )
