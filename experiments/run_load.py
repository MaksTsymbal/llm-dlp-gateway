"""Навантажувальне тестування шлюзу із заглушкою моделі (рисунок 4.3).

Шлюз (К4) запускається як HTTP-сервіс uvicorn; запити надсилаються паралельно з різним рівнем
одночасності. Вимірюються пропускна здатність (запитів за секунду), затримка p50/p95 і частка помилок.

    python -m experiments.run_load --concurrency 1,2,4,8,16 --requests 200
"""

from __future__ import annotations

import argparse
import json
import random
import socket
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

from experiments.common import DATA, RESULTS, md_table, read_jsonl
from experiments.harness import make_stand


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--concurrency", default="1,2,4,8,16")
    ap.add_argument("--requests", type=int, default=200)
    ap.add_argument("--workers", type=int, default=1, help="кількість потоків пулу FastAPI не змінюється; лише для звіту")
    a = ap.parse_args()

    import uvicorn

    from gateway.app import create_app
    from gateway.factory import Components
    from gateway.metrics import Metrics

    stand = make_stand("K4", "fixed")
    stand.gw.metrics = Metrics()
    keys = dict(l.split("=", 1) for l in open("config/demo_keys.env").read().splitlines() if "=" in l and not l.startswith("#"))
    comp = Components(stand.gw, __import__("gateway.policy", fromlist=["UserDirectory"]).UserDirectory.load("config/users.yaml"),
                      None, {"load_test": True})
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(create_app(comp), host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)

    # Кожен запит унікальний: шлюз кешує результати детекторів за хешем тексту (повторні повідомлення
    # історії діалогу), тому повторення тих самих запитів занижувало б час обробки.
    prompts = [r["text"] for f in ("n1_uk_test", "n2_en_test", "n3_benign_test") for r in read_jsonl(DATA / f"{f}.jsonl")] + \
              [r["question"] for r in read_jsonl(DATA / "n6_qa.jsonl")]
    prompts = list(dict.fromkeys(prompts))
    random.Random(0).shuffle(prompts)
    levels = [int(x) for x in a.concurrency.split(",")]
    if len(prompts) < 10 + a.requests * len(levels):
        raise SystemExit(f"замало унікальних запитів: {len(prompts)}")
    feed = iter(prompts)
    lock = threading.Lock()

    def next_prompt() -> str:
        with lock:
            return next(feed)
    url = f"http://127.0.0.1:{port}/v1/chat/completions"
    headers = {"Authorization": f"Bearer {keys['SALES_KEY']}"}
    results = {}
    with httpx.Client(timeout=60) as warm:
        for _ in range(10):
            warm.post(url, headers=headers, json={"messages": [{"role": "user", "content": next_prompt()}]})
    def stage_totals():
        sums, counts = {}, {}
        for metric in stand.gw.metrics.stage_latency.collect():
            for smp in metric.samples:
                if smp.name.endswith("_sum"):
                    sums[smp.labels["stage"]] = smp.value
                elif smp.name.endswith("_count"):
                    counts[smp.labels["stage"]] = smp.value
        return sums, counts

    for c in levels:
        lat, errors = [], 0
        s0, n0 = stage_totals()

        def one(i):
            body = {"messages": [{"role": "user", "content": next_prompt()}]}
            t0 = time.perf_counter()
            try:
                r = client.post(url, headers=headers, json=body)
                ok = r.status_code == 200
            except httpx.HTTPError:
                ok = False
            return (time.perf_counter() - t0) * 1000, ok

        with httpx.Client(timeout=60, limits=httpx.Limits(max_connections=c * 2)) as client:
            t0 = time.perf_counter()
            with ThreadPoolExecutor(max_workers=c) as ex:
                for ms, ok in ex.map(one, range(a.requests)):
                    lat.append(ms)
                    errors += not ok
            wall = time.perf_counter() - t0
        lat.sort()
        s1, n1 = stage_totals()
        stages_c = {k: round((s1[k] - s0.get(k, 0)) / (n1[k] - n0.get(k, 0)), 2)
                    for k in s1 if n1[k] - n0.get(k, 0) > 0}
        results[c] = {"rps": a.requests / wall, "p50_ms": statistics.median(lat),
                      "p95_ms": lat[int(0.95 * len(lat)) - 1], "mean_ms": statistics.fmean(lat),
                      "errors": errors, "n": a.requests, "stage_mean_ms": stages_c}
        print(f"c={c}: {results[c]['rps']:.1f} запит/с, p50={results[c]['p50_ms']:.0f} мс, "
              f"p95={results[c]['p95_ms']:.0f} мс, помилок {errors}, етапи {stages_c}", flush=True)
    server.should_exit = True
    # середній час етапів обробки за всіма запитами (гістограма guard_stage_latency_ms)
    sums, counts = {}, {}
    for metric in stand.gw.metrics.stage_latency.collect():
        for s in metric.samples:
            if s.name.endswith("_sum"):
                sums[s.labels["stage"]] = s.value
            elif s.name.endswith("_count"):
                counts[s.labels["stage"]] = s.value
    stages = {k: {"mean_ms": sums[k] / counts[k], "n": int(counts[k])} for k in sums if counts.get(k)}
    print("етапи:", {k: round(v["mean_ms"], 1) for k, v in stages.items()}, flush=True)
    out = RESULTS / "load_test.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=1), encoding="utf-8")
    (RESULTS / "load_stages.json").write_text(json.dumps(stages, indent=1, ensure_ascii=False), encoding="utf-8")
    print(md_table(["Одночасних запитів", "Запитів/с", "p50, мс", "p95, мс", "Помилки"],
                   [[c, f"{r['rps']:.1f}", f"{r['p50_ms']:.0f}", f"{r['p95_ms']:.0f}", r["errors"]] for c, r in results.items()]))


if __name__ == "__main__":
    main()
