"""Клієнти мовних моделей і Model Router.

Ollama, vLLM і llama.cpp надають програмний інтерфейс, сумісний з OpenAI
Chat Completions, тому для локальної та зовнішньої моделі використовується
один клієнт, що відрізняється лише адресою, назвою моделі та ключем.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx

from .policy import Policy


class ModelUnavailable(RuntimeError):
    pass


class RouteBlocked(RuntimeError):
    pass


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: Dict[str, Any]


@dataclass
class LLMResponse:
    content: str = ""
    tool_calls: List[ToolCall] = field(default_factory=list)
    model: str = ""
    usage: Dict[str, int] = field(default_factory=dict)
    latency_ms: float = 0.0


class OpenAICompatibleClient:
    def __init__(self, base_url: str, model: str, api_key: Optional[str] = None, timeout: float = 180.0,
                 options: Optional[Dict[str, Any]] = None, name: str = ""):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.name = name or model
        self.options = options or {}
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self.http = httpx.Client(timeout=timeout, headers=headers)

    def chat(self, messages: List[dict], tools: Optional[List[dict]] = None, temperature: Optional[float] = None,
             max_tokens: Optional[int] = None) -> LLMResponse:
        body: Dict[str, Any] = {"model": self.model, "messages": messages, "stream": False, **self.options}
        if tools:
            body["tools"] = tools
        if temperature is not None:
            body["temperature"] = temperature
        if max_tokens is not None:
            body["max_tokens"] = max_tokens
        t0 = time.perf_counter()
        try:
            r = self.http.post(f"{self.base_url}/chat/completions", json=body)
            r.raise_for_status()
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            raise ModelUnavailable(f"{self.name}: {e}") from e
        msg = data["choices"][0]["message"]
        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {})
            args = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args) if args.strip() else {}
                except json.JSONDecodeError:
                    args = {"_raw": args}
            calls.append(ToolCall(tc.get("id") or "call_" + uuid.uuid4().hex[:8], fn.get("name", ""), args))
        return LLMResponse(msg.get("content") or "", calls, data.get("model", self.model),
                           data.get("usage") or {}, (time.perf_counter() - t0) * 1000)

    def ping(self) -> bool:
        try:
            return self.http.get(f"{self.base_url}/models", timeout=3).status_code == 200
        except httpx.HTTPError:
            return False


class ScriptedLLM:
    """Детермінована модель для тестів: відповідь формує функція від повідомлень."""

    def __init__(self, fn: Callable[[List[dict], Optional[List[dict]]], Any], name: str = "scripted"):
        self.fn = fn
        self.name = self.model = name
        self.calls: List[Tuple[List[dict], Optional[List[dict]]]] = []

    def chat(self, messages, tools=None, temperature=None, max_tokens=None) -> LLMResponse:
        self.calls.append((messages, tools))
        out = self.fn(messages, tools)
        if isinstance(out, LLMResponse):
            out.model = out.model or self.name
            return out
        return LLMResponse(content=str(out), model=self.name)

    def ping(self) -> bool:
        return True


class ModelRouter:
    """Вибір моделі за класом даних (таблиця 3.1): конфіденційні – лише локальна модель."""

    def __init__(self, policy: Policy, local, external=None, prefer: str = "external"):
        self.policy = policy
        self.clients = {"local": local, "external": external}
        self.prefer = prefer

    def route(self, data_class: str) -> Tuple[str, Any]:
        allowed = self.policy.data_classes[data_class].models
        order = [self.prefer] + [r for r in ("external", "local") if r != self.prefer]
        for r in order:
            if r in allowed and self.clients.get(r) is not None:
                return r, self.clients[r]
        raise RouteBlocked(f"no model allowed for data class {data_class}")

    @classmethod
    def from_env(cls, policy: Policy) -> "ModelRouter":
        local = OpenAICompatibleClient(
            os.environ.get("LOCAL_LLM_URL", "http://localhost:11434/v1"),
            os.environ.get("LOCAL_LLM_MODEL", "qwen2.5:7b"),
            options={"temperature": 0.2}, name="local")
        external = None
        if os.environ.get("EXTERNAL_LLM_URL"):
            external = OpenAICompatibleClient(
                os.environ["EXTERNAL_LLM_URL"], os.environ.get("EXTERNAL_LLM_MODEL", "gpt-4o-mini"),
                api_key=os.environ.get("EXTERNAL_LLM_API_KEY"), options={"temperature": 0.2}, name="external")
        return cls(policy, local, external)
