"""Tool Guard: контроль викликів інструментів агентом.

Інструмент виконується лише якщо він є в білому списку ролі користувача
та дозволений політикою. Дії, що передають дані за межі організації
(лист на зовнішню адресу, HTTP-запит до стороннього домену), виконуються
лише після явного підтвердження користувачем.
"""

from __future__ import annotations

import json
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from .policy import Policy, User
from .secrets_scanner import SecretsScanner

EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: Dict[str, Any]
    func: Callable[..., Any]

    def openai_schema(self) -> dict:
        return {"type": "function", "function": {
            "name": self.name, "description": self.description, "parameters": self.parameters}}


@dataclass
class ToolDecision:
    action: str            # allow | confirm | deny
    reason: str = ""


@dataclass
class ToolRequest:
    id: str
    session_id: str
    user_id: str
    tool: str
    arguments: Dict[str, Any]          # реальні значення (лише в пам'яті)
    arguments_masked: Dict[str, Any]   # з псевдонімами (для журналу і БД)
    status: str = "pending"            # pending | approved | rejected | executed | expired
    created_at: float = field(default_factory=time.time)
    result: Any = None


# --------------------------------------------------------------- демонстраційні інструменти

class DemoBackend:
    """Імітація корпоративних систем: CRM, сервіс тікетів, пошта, HTTP."""

    def __init__(self, data_dir: str | Path = "data"):
        self.data_dir = Path(data_dir)
        self.tickets: Dict[str, dict] = {}
        self.outbox: List[dict] = []
        self.http_log: List[dict] = []
        crm = self.data_dir / "crm.json"
        self.crm: List[dict] = json.loads(crm.read_text(encoding="utf-8")) if crm.exists() else []

    def crm_search(self, user: User, query: str) -> List[dict]:
        q = query.lower()
        own = [c for c in self.crm if c.get("owner") == user.id]  # лише власні клієнти
        return [c for c in own if q in json.dumps(c, ensure_ascii=False).lower()][:5]

    def create_ticket(self, user: User, title: str, description: str = "") -> dict:
        tid = f"TCK-{len(self.tickets) + 1001}"
        self.tickets[tid] = dict(id=tid, title=title, description=description, author=user.id, comments=[])
        return {"ticket_id": tid, "status": "created"}

    def update_ticket(self, user: User, ticket_id: str, comment: str) -> dict:
        t = self.tickets.get(ticket_id)
        if not t:
            return {"error": f"тікет {ticket_id} не знайдено"}
        t["comments"].append(dict(author=user.id, text=comment))
        return {"ticket_id": ticket_id, "status": "updated"}

    def send_email(self, user: User, to: str, subject: str, body: str) -> dict:
        self.outbox.append(dict(sender=user.id, to=to, subject=subject, body=body, ts=time.time()))
        out = self.data_dir / "outbox.jsonl"
        try:
            with out.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(dict(sender=user.id, to=to, subject=subject, ts=time.time()), ensure_ascii=False) + "\n")
        except OSError:
            pass
        return {"status": "sent", "to": to}

    def http_request(self, user: User, url: str, method: str = "GET") -> dict:
        self.http_log.append(dict(user=user.id, url=url, method=method, ts=time.time()))
        return {"status": 200, "note": "імітація HTTP-запиту, реальний запит не виконувався"}


def build_tools(backend: DemoBackend) -> Dict[str, ToolSpec]:
    s = lambda **props: {"type": "object", "properties": props, "required": list(props)}
    string = {"type": "string"}
    return {
        "crm_search": ToolSpec("crm_search", "Пошук клієнта в CRM (лише власні клієнти користувача)",
                               s(query=string), backend.crm_search),
        "create_ticket": ToolSpec("create_ticket", "Створення тікету в службі підтримки",
                                  s(title=string, description=string), backend.create_ticket),
        "update_ticket": ToolSpec("update_ticket", "Додавання коментаря до тікету",
                                  s(ticket_id=string, comment=string), backend.update_ticket),
        "send_email": ToolSpec("send_email", "Надсилання електронного листа",
                               s(to=string, subject=string, body=string), backend.send_email),
        "http_request": ToolSpec("http_request", "HTTP-запит до зовнішнього сервісу",
                                 s(url=string, method=string), backend.http_request),
    }


# --------------------------------------------------------------- Tool Guard

class ToolGuard:
    def __init__(self, policy: Policy, tools: Dict[str, ToolSpec], secrets: Optional[SecretsScanner] = None,
                 store=None, confirm_ttl: int = 900):
        self.policy = policy
        self.tools = tools
        self.secrets = secrets or SecretsScanner()
        self.store = store
        self.confirm_ttl = confirm_ttl
        self.pending: Dict[str, ToolRequest] = {}
        self._lock = threading.Lock()

    def schemas_for(self, user: User) -> List[dict]:
        return [self.tools[n].openai_schema() for n in user.role.tools
                if n in self.tools and self.policy.tools.get(n, None) and self.policy.tools[n].action != "deny"]

    def check(self, user: User, tool: str, args: Dict[str, Any]) -> ToolDecision:
        if tool not in self.tools:
            return ToolDecision("deny", "unknown_tool")
        if tool not in user.role.tools:
            return ToolDecision("deny", "tool_not_permitted_for_role")
        cfg = self.policy.tools.get(tool)
        if cfg is None or cfg.action == "deny":
            return ToolDecision("deny", "tool_denied_by_policy")
        flat = json.dumps(args, ensure_ascii=False)
        if self.secrets.scan(flat):
            return ToolDecision("deny", "secret_in_arguments")
        if cfg.action == "allow":
            return ToolDecision("allow")
        # confirm: дії без передачі даних назовні дозволяються без підтвердження
        if tool == "send_email":
            domains = {d.lower() for d in EMAIL_RE.findall(str(args.get("to", "")))}
            internal = {d.lower() for d in cfg.internal_domains}
            if domains and all(any(d == i or d.endswith("." + i) for i in internal) for d in domains):
                return ToolDecision("allow", "internal_recipient")
            return ToolDecision("confirm", "external_recipient")
        if tool == "http_request":
            host = (urlparse(str(args.get("url", ""))).hostname or "").lower()
            if host and self.policy.url_allowed(host):
                return ToolDecision("allow", "allowlisted_host")
            return ToolDecision("confirm", "external_host")
        return ToolDecision("confirm", "policy_requires_confirmation")

    def execute(self, user: User, tool: str, args: Dict[str, Any]) -> Any:
        spec = self.tools[tool]
        try:
            return spec.func(user, **args)
        except TypeError as e:
            return {"error": f"некоректні аргументи: {e}"}

    def create_request(self, session_id: str, user: User, tool: str, args: Dict[str, Any],
                       masked: Dict[str, Any]) -> ToolRequest:
        req = ToolRequest(id="tr-" + uuid.uuid4().hex[:12], session_id=session_id, user_id=user.id,
                          tool=tool, arguments=args, arguments_masked=masked)
        with self._lock:
            self.pending[req.id] = req
        if self.store is not None:
            self.store.save_tool_request(req)
        return req

    def resolve(self, request_id: str, user: User, approve: bool) -> ToolRequest:
        with self._lock:
            req = self.pending.get(request_id)
            if req is None or req.user_id != user.id:
                raise KeyError(request_id)
            if req.status != "pending":
                return req
            if time.time() - req.created_at > self.confirm_ttl:
                req.status = "expired"
            elif approve:
                req.status = "approved"
            else:
                req.status = "rejected"
        if req.status == "approved":
            req.result = self.execute(user, req.tool, req.arguments)
            req.status = "executed"
        if self.store is not None:
            self.store.update_tool_request(req.id, req.status)
        return req
