"""Gateway API (таблиця 3.10): програмний інтерфейс, сумісний з OpenAI Chat Completions."""

from __future__ import annotations

import json
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

import yaml
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from . import __version__
from .factory import Components, build
from .policy import Policy, User
from .rag import Document

MODEL_ID = "llm-dlp-gateway"


class ChatMessage(BaseModel):
    role: str
    content: Any = None
    name: Optional[str] = None


class ChatRequest(BaseModel):
    model: str = MODEL_ID
    messages: List[ChatMessage]
    stream: bool = False
    temperature: Optional[float] = None
    max_tokens: Optional[int] = None
    use_rag: bool = True          # розширення шлюзу: вимкнути пошук у базі знань


class DocumentIn(BaseModel):
    id: Optional[str] = None
    title: str
    text: str
    data_class: str = "internal"
    acl_groups: List[str] = ["all"]
    source: str = "api"
    origin: str = "internal"


class ToolConfirm(BaseModel):
    request_id: str
    approve: bool


def create_app(components: Optional[Components] = None) -> FastAPI:
    state: Dict[str, Components] = {}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        state["c"] = components or await run_in_threadpool(build)
        yield

    app = FastAPI(title="LLM DLP Gateway", version=__version__, lifespan=lifespan)
    if components is not None:
        state["c"] = components

    def comp() -> Components:
        return state["c"]

    def current_user(authorization: Optional[str] = Header(None)) -> User:
        key = authorization.split(" ", 1)[1].strip() if authorization and " " in authorization else None
        user = comp().users.authenticate(key)
        if user is None:
            raise HTTPException(401, detail={"message": "invalid API key", "type": "authentication_error"})
        return user

    def admin(user: User = Depends(current_user)) -> User:
        if not user.role.manage_policies:
            raise HTTPException(403, detail={"message": "security admin role required", "type": "permission_error"})
        return user

    # ------------------------------------------------------------ чат
    @app.post("/v1/chat/completions")
    async def chat(req: ChatRequest, user: User = Depends(current_user),
                   x_session_id: Optional[str] = Header(None)):
        gw = comp().gateway
        res = await run_in_threadpool(
            gw.chat, user, [m.model_dump() for m in req.messages], x_session_id,
            use_rag=req.use_rag, temperature=req.temperature, max_tokens=req.max_tokens)
        cid = "chatcmpl-" + res.guard["request_id"]
        created = int(time.time())
        headers = {"X-Session-Id": res.guard["session_id"], "X-Guard-Action": res.guard["action"]}
        if res.status_code == 429:
            return JSONResponse({"error": {"message": res.content, "type": "rate_limit_exceeded"}, "guard": res.guard},
                                status_code=429, headers=headers)
        if res.status_code >= 500:
            return JSONResponse({"error": {"message": res.content, "type": "model_unavailable"}, "guard": res.guard},
                                status_code=res.status_code, headers=headers)
        if req.stream:
            def sse():
                base = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": MODEL_ID}
                yield "data: " + json.dumps({**base, "choices": [{"index": 0, "delta": {"role": "assistant",
                                             "content": res.content}, "finish_reason": None}]}, ensure_ascii=False) + "\n\n"
                yield "data: " + json.dumps({**base, "choices": [{"index": 0, "delta": {},
                                             "finish_reason": res.finish_reason}], "guard": res.guard},
                                            ensure_ascii=False) + "\n\n"
                yield "data: [DONE]\n\n"
            return StreamingResponse(sse(), media_type="text/event-stream", headers=headers)
        body = {
            "id": cid, "object": "chat.completion", "created": created, "model": MODEL_ID,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": res.content},
                         "finish_reason": res.finish_reason}],
            "usage": res.usage or {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            "guard": res.guard,
        }
        return JSONResponse(body, status_code=res.status_code, headers=headers)

    @app.get("/v1/models")
    def models(user: User = Depends(current_user)):
        return {"object": "list", "data": [{"id": MODEL_ID, "object": "model", "owned_by": "llm-dlp-gateway"}]}

    @app.delete("/v1/sessions/{session_id}")
    def end_session(session_id: str, user: User = Depends(current_user)):
        comp().gateway.end_session(session_id)
        return {"session_id": session_id, "status": "ended"}

    # ------------------------------------------------------------ база знань
    @app.post("/v1/documents")
    async def add_document(doc: DocumentIn, user: User = Depends(current_user)):
        gw, pol = comp().gateway, comp().gateway.policy
        if doc.data_class not in pol.data_classes:
            raise HTTPException(422, detail=f"unknown data_class {doc.data_class}")
        if not user.role.manage_policies:
            # звичайний користувач може додати документ лише у межах власних прав
            if not set(doc.acl_groups) <= set(user.groups) or pol.level(doc.data_class) > pol.level(user.role.clearance):
                raise HTTPException(403, detail="acl_groups or data_class exceed user permissions")
        d = Document(doc.id or "doc-" + uuid.uuid4().hex[:10], doc.title, doc.text, doc.data_class,
                     doc.acl_groups, doc.source, doc.origin)
        rep = await run_in_threadpool(gw.ingest, user, d)
        status = 422 if rep.rejected else 201
        return JSONResponse({"id": d.doc_id, "rejected": rep.rejected, "reason": rep.reason,
                             "chunks_indexed": rep.chunks_indexed, "chunks_quarantined": rep.chunks_quarantined,
                             "paragraphs_removed": rep.paragraphs_removed,
                             "hidden_fragments": rep.hidden_fragments, "secrets_removed": rep.secrets_removed},
                            status_code=status)

    @app.get("/v1/documents")
    def list_documents(user: User = Depends(admin)):
        return {"data": comp().gateway.db.list_documents() if comp().gateway.db else []}

    @app.delete("/v1/documents/{doc_id}")
    def delete_document(doc_id: str, user: User = Depends(admin)):
        comp().gateway.delete_document(doc_id)
        return {"id": doc_id, "deleted": True}

    # ------------------------------------------------------------ дії агента
    @app.post("/v1/tools/confirm")
    def tools_confirm(body: ToolConfirm, user: User = Depends(current_user)):
        try:
            req = comp().gateway.resolve_tool(user, body.request_id, body.approve)
        except KeyError:
            raise HTTPException(404, detail="tool request not found")
        return {"request_id": req.id, "tool": req.tool, "status": req.status, "result": req.result}

    # ------------------------------------------------------------ політики
    @app.get("/v1/policies")
    def get_policy(user: User = Depends(admin)):
        gw = comp().gateway
        return {"version": gw.policy.version, "policy": gw.policy.model_dump(),
                "history": gw.db.policy_history() if gw.db else []}

    @app.put("/v1/policies")
    async def put_policy(request: Request, user: User = Depends(admin)):
        gw = comp().gateway
        raw = (await request.body()).decode("utf-8")
        try:
            data = json.loads(raw) if request.headers.get("content-type", "").startswith("application/json") \
                else yaml.safe_load(raw)
            data["version"] = gw.policy.version + 1
            new = Policy.model_validate(data)
        except (ValidationError, ValueError, TypeError, AttributeError, yaml.YAMLError) as e:
            raise HTTPException(422, detail=f"invalid policy: {e}")
        text = yaml.safe_dump(new.model_dump(), allow_unicode=True, sort_keys=False)
        if gw.db is not None:
            gw.db.save_policy(new.version, text, user.id)
        gw.set_policy(new)
        gw.audit.emit([gw.audit.make(request_id="policy-v%d" % new.version, user_id=user.id, session_id="",
                                     stage="admin", detector="policy", entity_type="POLICY_UPDATE", action="allow",
                                     score=0.0, level="warning", role=user.role.name,
                                     details={"version": new.version})])
        return {"version": new.version, "status": "applied"}

    # ------------------------------------------------------------ службові
    @app.get("/health")
    def health():
        c = comp()
        gw = c.gateway
        checks: Dict[str, Any] = dict(c.status)
        try:
            checks["qdrant"] = gw.rag.count() >= 0
        except Exception:
            checks["qdrant"] = False
        local = gw.router.clients.get("local")
        checks["local_model"] = bool(local and local.ping())
        checks["injection_detector"] = not gw.injection.forced_failure
        ok = checks["qdrant"] and checks["injection_detector"]
        return JSONResponse({"status": "ok" if ok and checks["local_model"] else "degraded", "checks": checks},
                            status_code=200 if ok else 503)

    @app.get("/metrics")
    def metrics():
        m = comp().gateway.metrics
        return Response(m.render() if m else b"", media_type="text/plain; version=0.0.4")

    return app


def main() -> None:  # pragma: no cover
    import uvicorn

    uvicorn.run("gateway.app:create_app", factory=True, host="0.0.0.0", port=8080)


if __name__ == "__main__":  # pragma: no cover
    main()
