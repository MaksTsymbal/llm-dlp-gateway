"""Модель даних шлюзу (таблиця 3.11): PostgreSQL у Docker, SQLite для локального запуску і тестів.

Тексти документів і запитів у реляційній базі не зберігаються.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Iterable, List, Optional

from sqlalchemy import (JSON, DateTime, Float, Integer, LargeBinary, String, Text, create_engine, delete,
                        select, update)
from sqlalchemy.pool import StaticPool
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class UserRow(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    external_id: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(32))
    groups: Mapped[list] = mapped_column(JSON)


class DocumentRow(Base):
    __tablename__ = "documents"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    source: Mapped[str] = mapped_column(String(256))
    title: Mapped[str] = mapped_column(String(512))
    data_class: Mapped[str] = mapped_column(String(32))
    acl_groups: Mapped[list] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    chunks: Mapped[int] = mapped_column(Integer, default=0)
    quarantined: Mapped[int] = mapped_column(Integer, default=0)


class PolicyRow(Base):
    __tablename__ = "policies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version: Mapped[int] = mapped_column(Integer)
    content: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class PseudonymRow(Base):
    __tablename__ = "pseudonym_map"
    session_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    placeholder: Mapped[str] = mapped_column(String(64), primary_key=True)
    encrypted_value: Mapped[bytes] = mapped_column(LargeBinary)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ToolRequestRow(Base):
    __tablename__ = "tool_requests"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64))
    tool: Mapped[str] = mapped_column(String(64))
    arguments_masked: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class SecurityEventRow(Base):
    __tablename__ = "security_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    request_id: Mapped[str] = mapped_column(String(32))
    session_id: Mapped[str] = mapped_column(String(64))
    stage: Mapped[str] = mapped_column(String(16))
    detector: Mapped[str] = mapped_column(String(32))
    entity_type: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(16))
    level: Mapped[str] = mapped_column(String(16))
    score: Mapped[float] = mapped_column(Float)


class Database:
    def __init__(self, url: str = "sqlite:///:memory:"):
        if url.startswith("sqlite"):
            kw = {"connect_args": {"check_same_thread": False}}
            if ":memory:" in url or url == "sqlite://":
                kw["poolclass"] = StaticPool  # одна спільна БД у пам'яті для всіх потоків
        else:
            kw = {"pool_pre_ping": True}
        self.engine = create_engine(url, **kw)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(self.engine, expire_on_commit=False)

    def _s(self) -> Session:
        return self.Session()

    # users
    def sync_users(self, users: Iterable) -> None:
        with self._s() as s, s.begin():
            for u in users:
                s.merge(UserRow(id=u.id, external_id=u.name, role=u.role.name, groups=list(u.groups)))

    # documents
    def save_document(self, doc, chunks: int, quarantined: int) -> None:
        with self._s() as s, s.begin():
            s.merge(DocumentRow(id=doc.doc_id, source=doc.source, title=doc.title, data_class=doc.data_class,
                                acl_groups=list(doc.acl_groups), updated_at=_now(), chunks=chunks,
                                quarantined=quarantined))

    def delete_document(self, doc_id: str) -> bool:
        with self._s() as s, s.begin():
            return s.execute(delete(DocumentRow).where(DocumentRow.id == doc_id)).rowcount > 0

    def list_documents(self) -> List[dict]:
        with self._s() as s:
            return [dict(id=d.id, title=d.title, data_class=d.data_class, acl_groups=d.acl_groups,
                         chunks=d.chunks, quarantined=d.quarantined, updated_at=d.updated_at.isoformat())
                    for d in s.scalars(select(DocumentRow).order_by(DocumentRow.id))]

    # policies
    def save_policy(self, version: int, content: str, created_by: str) -> int:
        with self._s() as s, s.begin():
            row = PolicyRow(version=version, content=content, created_by=created_by)
            s.add(row)
            s.flush()
            return row.id

    def latest_policy(self) -> Optional[PolicyRow]:
        with self._s() as s:
            return s.scalars(select(PolicyRow).order_by(PolicyRow.id.desc()).limit(1)).first()

    def policy_history(self) -> List[dict]:
        with self._s() as s:
            return [dict(id=p.id, version=p.version, created_by=p.created_by, created_at=p.created_at.isoformat())
                    for p in s.scalars(select(PolicyRow).order_by(PolicyRow.id))]

    # pseudonyms
    def save_pseudonym(self, session_id: str, placeholder: str, encrypted: bytes, expires_at: float) -> None:
        with self._s() as s, s.begin():
            s.merge(PseudonymRow(session_id=session_id, placeholder=placeholder, encrypted_value=encrypted,
                                 expires_at=datetime.fromtimestamp(expires_at, timezone.utc)))

    def delete_pseudonyms(self, session_id: str) -> None:
        with self._s() as s, s.begin():
            s.execute(delete(PseudonymRow).where(PseudonymRow.session_id == session_id))

    def purge_pseudonyms(self) -> int:
        with self._s() as s, s.begin():
            return s.execute(delete(PseudonymRow).where(PseudonymRow.expires_at < _now())).rowcount

    # tool requests
    def save_tool_request(self, req) -> None:
        with self._s() as s, s.begin():
            s.merge(ToolRequestRow(id=req.id, session_id=req.session_id, tool=req.tool,
                                   arguments_masked=json.dumps(req.arguments_masked, ensure_ascii=False),
                                   status=req.status))

    def update_tool_request(self, req_id: str, status: str) -> None:
        with self._s() as s, s.begin():
            s.execute(update(ToolRequestRow).where(ToolRequestRow.id == req_id).values(status=status))

    # security events (резервна копія журналу)
    def save_events(self, events) -> None:
        with self._s() as s, s.begin():
            for e in events:
                s.add(SecurityEventRow(
                    timestamp=datetime.fromisoformat(e.timestamp), request_id=e.request_id,
                    session_id=e.session_id, stage=e.stage, detector=e.detector,
                    entity_type=e.entity_type or "", action=e.action, level=e.level, score=e.score))

    def count_events(self) -> int:
        with self._s() as s:
            return len(s.scalars(select(SecurityEventRow.id)).all())
