"""Policy Engine: завантаження і перевірка політик захисту та облікових записів."""

from __future__ import annotations

import fnmatch
import hashlib
import re
from pathlib import Path
from typing import Dict, List, Literal, Optional

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

Action = Literal["allow", "pseudonymize", "mask", "block"]
ToolAction = Literal["allow", "confirm", "deny"]


class DataClassCfg(BaseModel):
    level: int
    models: List[Literal["external", "local"]] = []


class EntityCfg(BaseModel):
    action: Action = "pseudonymize"
    data_class: str = "confidential"


class Thresholds(BaseModel):
    warn: float = 0.5
    block: float = 0.85

    @model_validator(mode="after")
    def _order(self):
        if not 0 <= self.warn < self.block <= 1:
            raise ValueError("thresholds: потрібно 0 <= warn < block <= 1")
        return self


class ToolCfg(BaseModel):
    action: ToolAction = "confirm"
    internal_domains: List[str] = []


class RateLimit(BaseModel):
    requests_per_minute: int = 30


class RagCfg(BaseModel):
    top_k: int = 4
    min_similarity: float = 0.2
    chunk_chars: int = 900


class Policy(BaseModel):
    version: int = 1
    data_classes: Dict[str, DataClassCfg]
    default_data_class: str = "internal"
    pseudonymize_mode: Literal["always", "external_only"] = "always"
    entities: Dict[str, EntityCfg] = {}
    pii_score_threshold: float = 0.5
    # публічні контакти організації, що не є персональними даними (телефони гарячих ліній, загальні скриньки)
    pii_allowlist: List[str] = []
    pii_allowlist_patterns: List[str] = []
    thresholds: Thresholds = Thresholds()
    weights: Dict[str, Dict[str, float]] = {}
    url_allowlist: List[str] = []
    tools: Dict[str, ToolCfg] = {}
    fail_mode: Literal["closed", "open"] = "closed"
    rate_limit: RateLimit = RateLimit()
    rag: RagCfg = RagCfg()
    session_ttl_seconds: int = 3600

    @field_validator("data_classes")
    @classmethod
    def _classes(cls, v):
        for required in ("public", "internal", "confidential", "restricted"):
            if required not in v:
                raise ValueError(f"data_classes: відсутній клас {required}")
        return v

    @model_validator(mode="after")
    def _refs(self):
        for name, e in self.entities.items():
            if e.data_class not in self.data_classes:
                raise ValueError(f"entities.{name}: невідомий клас {e.data_class}")
        for det, by_class in self.weights.items():
            for c, w in by_class.items():
                if c not in self.data_classes or not 0 <= w <= 2:
                    raise ValueError(f"weights.{det}.{c}: некоректне значення")
        return self

    # --- допоміжні методи ---
    def level(self, data_class: str) -> int:
        return self.data_classes[data_class].level

    def class_by_level(self, level: int) -> str:
        return next(n for n, c in self.data_classes.items() if c.level == level)

    def max_class(self, *classes: str) -> str:
        return self.class_by_level(max(self.level(c) for c in classes if c))

    def is_allowlisted(self, value: str) -> bool:
        v = value.strip().lower()
        digits = re.sub(r"\D", "", v)
        for item in self.pii_allowlist:
            it = item.strip().lower()
            it_digits = re.sub(r"\D", "", it)
            if v == it or (len(digits) >= 9 and len(it_digits) >= 9 and digits[-9:] == it_digits[-9:]
                           and not re.search(r"[a-z]", v)):
                return True
        return any(re.fullmatch(p, v, re.I) for p in self.pii_allowlist_patterns)

    def entity(self, entity_type: str) -> EntityCfg:
        return self.entities.get(entity_type) or EntityCfg()

    def weight(self, detector: str, data_class: str) -> float:
        return self.weights.get(detector, {}).get(data_class, 1.0)

    def url_allowed(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        return any(host == p or fnmatch.fnmatch(host, p) for p in self.url_allowlist)

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def from_yaml(cls, text: str) -> "Policy":
        return cls.model_validate(yaml.safe_load(text))


class Role(BaseModel):
    name: str
    title: str = ""
    groups: List[str]
    clearance: str = "internal"
    tools: List[str] = []
    manage_policies: bool = False


class User(BaseModel):
    id: str
    name: str
    role: Role

    @property
    def groups(self) -> List[str]:
        return self.role.groups


class UserDirectory:
    def __init__(self, roles: Dict[str, Role], users: List[dict]):
        self.roles = roles
        self._by_hash: Dict[str, User] = {}
        self._by_id: Dict[str, User] = {}
        for u in users:
            user = User(id=u["id"], name=u["name"], role=roles[u["role"]])
            self._by_hash[u["api_key_sha256"].lower()] = user
            self._by_id[user.id] = user

    @staticmethod
    def hash_key(api_key: str) -> str:
        return hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    def authenticate(self, api_key: Optional[str]) -> Optional[User]:
        if not api_key:
            return None
        return self._by_hash.get(self.hash_key(api_key))

    def get(self, user_id: str) -> Optional[User]:
        return self._by_id.get(user_id)

    @classmethod
    def load(cls, path: str | Path) -> "UserDirectory":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        roles = {n: Role(name=n, **r) for n, r in data["roles"].items()}
        return cls(roles, data.get("users", []))
