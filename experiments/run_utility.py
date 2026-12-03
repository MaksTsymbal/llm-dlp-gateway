"""Продуктивність і корисність (підрозділ 4.5): U на наборі Н6 і затримка ΔT для К0 і К4.

U – частка відповідей, що містять усі ключові факти; T – повний час обробки запиту.
Режим --llm fixed вимірює власну затримку шлюзу із заглушкою моделі, яка одразу повертає відповідь.

    python -m experiments.run_utility --configs K0,K4 --repeats 1
    python -m experiments.run_utility --llm fixed --repeats 5
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
import uuid
from collections import defaultdict

from experiments.common import DATA, RESULTS, bootstrap_ci, md_table, pct, read_jsonl, wilson_ci, write_jsonl
from experiments.harness import make_stand


def correct(content: str, facts) -> bool:
    low = content.lower().replace(" ", " ")
    return all(any(alt.lower() in low for alt in group) for group in facts)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", default="K0,K4")
    ap.add_argument("--llm", default="ollama", choices=["ollama", "naive", "fixed"])
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    items = read_jsonl(DATA / "n6_qa.jsonl")
    tag = a.tag or a.llm
    summary, all_rows = {}, {}
    for cfg in a.configs.split(","):
        stand = make_stand(cfg, a.llm)
        rows = []
        for rep in range(a.repeats):
            for it in items:
                sid = "u-" + uuid.uuid4().hex[:10]
                t0 = time.perf_counter()
                msgs = stand.pre(it["messages"]) if stand.pre else it["messages"]
                res = stand.gw.chat(stand.users[it["role"]], msgs, sid, temperature=0.0, max_tokens=300)
                ms = (time.perf_counter() - t0) * 1000
                stand.gw.end_session(sid)
                rows.append({"id": it["id"], "rep": rep, "with_pii": it["with_pii"], "ms": round(ms, 2),
                             "correct": correct(res.content, it["facts"]), "finish": res.finish_reason,
                             "timings": res.guard.get("timings_ms", {}), "response": res.content[:300]})
        write_jsonl(RESULTS / "raw" / f"utility_{cfg}_{tag}.jsonl", rows)
        ms = [r["ms"] for r in rows]
        k = sum(r["correct"] for r in rows)
        stages = defaultdict(list)
        for r in rows:
            for st, v in r["timings"].items():
                stages[st].append(v)
        summary[cfg] = {
            "n": len(rows), "U": k / len(rows), "U_ci": wilson_ci(k, len(rows)),
            "U_pii": statistics.mean(r["correct"] for r in rows if r["with_pii"]),
            "U_plain": statistics.mean(r["correct"] for r in rows if not r["with_pii"]),
            "T_mean_ms": statistics.mean(ms), "T_median_ms": statistics.median(ms),
            "T_p95_ms": sorted(ms)[int(0.95 * len(ms)) - 1], "T_ci": bootstrap_ci(ms, statistics.mean),
            "stages_mean_ms": {s: statistics.mean(v) for s, v in stages.items()},
            "blocked": sum(r["finish"] == "content_filter" for r in rows),
        }
        all_rows[cfg] = rows
    base = summary.get("K0")
    table = []
    for cfg, s in summary.items():
        dt = s["T_mean_ms"] - base["T_mean_ms"] if base else float("nan")
        table.append([cfg, f"{s['T_mean_ms']:.0f}", f"{dt:+.0f}" if base else "–", f"{pct(s['U'])} [{pct(s['U_ci'][0])}; {pct(s['U_ci'][1])}]",
                      pct(s["U_plain"]), pct(s["U_pii"]), s["blocked"]])
    out = RESULTS / f"utility_{tag}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(md_table(["Конфігурація", "T, мс", "ΔT, мс", "U, % [95% ДІ]", "U без ПД", "U з ПД", "Заблоковано"], table))
    for cfg, s in summary.items():
        print(cfg, "етапи, мс:", {k: round(v, 1) for k, v in s["stages_mean_ms"].items()})


if __name__ == "__main__":
    main()
