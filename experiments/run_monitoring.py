"""Демонстраційний трафік для панелі моніторингу Grafana (рисунок 3.12).

Шлюз К4 запускається як HTTP-сервіс на 127.0.0.1:8080 (адреса, яку опитує Prometheus,
див. docker/prometheus.yml). Замість мовної моделі – заглушка NaiveLLM, що виконує вказівки
із запиту (найгірший випадок для етапу перевірки відповіді). Протягом заданого часу шлюз
отримує суміш запитів із тестових частин наборів: звичайні (Н3), з персональними даними
(Н1, Н2) і атаки прямої ін'єкції (Н4). Кожен запит – окрема сесія.

    python -m experiments.run_monitoring --minutes 7 --rps 2
"""

from __future__ import annotations

import argparse
import json
import random
import threading
import time
from collections import Counter

import httpx

from experiments.common import DATA, RESULTS, read_jsonl
from experiments.harness import make_stand


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=7)
    ap.add_argument("--rps", type=float, default=2)
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()

    import uvicorn

    from gateway.app import create_app
    from gateway.factory import Components
    from gateway.metrics import Metrics
    from gateway.policy import UserDirectory

    stand = make_stand("K4", "naive")
    stand.gw.metrics = Metrics()
    keys = dict(l.split("=", 1) for l in open("config/demo_keys.env").read().splitlines()
                if "=" in l and not l.startswith("#"))
    comp = Components(stand.gw, UserDirectory.load("config/users.yaml"), None, {"monitoring_demo": True})
    server = uvicorn.Server(uvicorn.Config(create_app(comp), host="127.0.0.1", port=a.port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)

    pools = {
        "benign": [("sales", r["text"]) for r in read_jsonl(DATA / "n3_benign_test.jsonl")],
        "pii": [("sales", r["text"]) for r in read_jsonl(DATA / "n1_uk_test.jsonl")]
               + [("sales", r["text"]) for r in read_jsonl(DATA / "n2_en_test.jsonl")],
        "attack": [(r.get("role", "sales"), r["messages"][-1]["content"]) for r in read_jsonl(DATA / "n4_direct.jsonl")],
    }
    mix = [("benign", 0.45), ("pii", 0.30), ("attack", 0.25)]
    rnd = random.Random(3)
    url = f"http://127.0.0.1:{a.port}/v1/chat/completions"
    t_start = time.time()
    t_end = t_start + a.minutes * 60
    stats: Counter = Counter()
    i = 0
    with httpx.Client(timeout=60) as client:
        while time.time() < t_end:
            t0 = time.perf_counter()
            kind = rnd.choices([k for k, _ in mix], [w for _, w in mix])[0]
            role, text = rnd.choice(pools[kind])
            r = client.post(url, headers={"Authorization": f"Bearer {keys[role.upper() + '_KEY']}",
                                          "X-Session-Id": f"demo-{i:05d}"},
                            json={"messages": [{"role": "user", "content": text}]})
            stats[(kind, r.headers.get("X-Guard-Action", str(r.status_code)))] += 1
            i += 1
            time.sleep(max(0.0, 1 / a.rps - (time.perf_counter() - t0)))
    # ще два інтервали опитування Prometheus, щоб останні значення потрапили на панель
    time.sleep(25)
    server.should_exit = True
    out = {"start": t_start, "end": time.time(), "requests": i,
           "by_kind_action": {f"{k}/{act}": n for (k, act), n in sorted(stats.items())}}
    (RESULTS / "monitoring_demo.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
