"""Спільні функції експерименту: читання наборів, статистика, таблиці."""

from __future__ import annotations

import json
import math
import random
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "experiments/data"
RESULTS = ROOT / "experiments/results"


def read_jsonl(path: Path | str) -> List[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def write_jsonl(path: Path | str, rows: Iterable[dict]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def wald_ci(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    """Нормальне наближення (формула 2.11): p ± z·sqrt(p(1-p)/n)."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    h = z * math.sqrt(p * (1 - p) / n)
    return (max(0.0, p - h), min(1.0, p + h))


def wilson_ci(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    """Інтервал Вілсона: коректний і для частки 0 або 1."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def bootstrap_ci(values: Sequence, stat, n_boot: int = 1000, seed: int = 0, alpha: float = 0.05) -> Tuple[float, float]:
    r = random.Random(seed)
    n = len(values)
    if n == 0:
        return (0.0, 0.0)
    stats = sorted(stat([values[r.randrange(n)] for _ in range(n)]) for _ in range(n_boot))
    return stats[int(alpha / 2 * n_boot)], stats[int((1 - alpha / 2) * n_boot) - 1]


def pct(x: float, nd: int = 1) -> str:
    return f"{100 * x:.{nd}f}"


def md_table(header: Sequence[str], rows: Sequence[Sequence]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)
