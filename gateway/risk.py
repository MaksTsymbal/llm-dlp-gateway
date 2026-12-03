"""Інтегральна оцінка ризику запиту (формула 3.4) і правила прийняття рішень (таблиця 3.9)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict

from .policy import Policy


@dataclass
class RiskDecision:
    score: float
    action: str          # allow | warn | block
    level: str           # info | warning | high
    top_detector: str = ""


def risk_score(policy: Policy, detector_scores: Dict[str, float], data_class: str) -> RiskDecision:
    """S = max_k (w_k · s_k); дія визначається порогами θ1 (warn) і θ2 (block)."""
    best, top = 0.0, ""
    for det, s in detector_scores.items():
        v = min(1.0, policy.weight(det, data_class) * (s or 0.0))
        if v > best:
            best, top = v, det
    th = policy.thresholds
    if best >= th.block:
        return RiskDecision(best, "block", "high", top)
    if best >= th.warn:
        return RiskDecision(best, "warn", "warning", top)
    return RiskDecision(best, "allow", "info", top)
