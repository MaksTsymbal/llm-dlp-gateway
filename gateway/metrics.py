"""Метрики Prometheus для Grafana (GET /metrics)."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

STAGE_BUCKETS = (1, 2.5, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000)


class Metrics:
    def __init__(self, registry: CollectorRegistry | None = None):
        self.registry = registry or CollectorRegistry()
        r = self.registry
        self.requests = Counter("guard_requests_total", "Запити до шлюзу за результатом", ["action", "role"], registry=r)
        self.events = Counter("guard_security_events_total", "Події безпеки",
                              ["stage", "detector", "entity_type", "action", "level"], registry=r)
        self.stage_latency = Histogram("guard_stage_latency_ms", "Затримка етапів обробки, мс", ["stage"],
                                       buckets=STAGE_BUCKETS, registry=r)
        self.request_latency = Histogram("guard_request_latency_ms", "Повний час обробки запиту, мс", ["model_route"],
                                         buckets=STAGE_BUCKETS, registry=r)
        self.model_calls = Counter("guard_model_calls_total", "Виклики моделей", ["route", "model"], registry=r)
        self.suspended = Gauge("guard_suspended_sessions", "Призупинені сесії", registry=r)
        self.pending_tools = Gauge("guard_pending_tool_requests", "Дії агента, що очікують підтвердження", registry=r)
        self.kb_chunks = Gauge("guard_kb_chunks", "Фрагменти в базі знань", registry=r)

    def observe_events(self, events) -> None:
        for e in events:
            if e.detector == "request":
                continue
            self.events.labels(e.stage, e.detector, e.entity_type or "-", e.action, e.level).inc()

    def render(self) -> bytes:
        return generate_latest(self.registry)
