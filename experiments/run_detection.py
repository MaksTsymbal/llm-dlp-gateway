"""Оцінка виявлення чутливих даних (підрозділ 4.4): P, R, F1 на Н1/Н2 і FPR на Н3 для конфігурацій К1–К4.

Знахідка вважається правильною, якщо щонайменше половина її символів належить розміченим сутностям;
сутність вважається виявленою, якщо знахідки покривають щонайменше 80 % її символів (без пробілів).
Показники обчислюються у двох варіантах: без урахування типу (важливо для запобігання витоку –
значення замасковано незалежно від типу) і зі строгою відповідністю типу.

    python -m experiments.run_detection --split test --configs K1,K4
"""

from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from typing import Dict, List

from experiments.common import DATA, RESULTS, bootstrap_ci, md_table, pct, read_jsonl, wilson_ci, write_jsonl
from experiments.detectors import (GatewayDetector, LLMGuardDetector, PresidioDefaultDetector, RegexDetector,
                                   map_label, timed)

TYPES = ["PERSON", "RNOKPP", "IBAN", "CARD", "PHONE", "EMAIL", "PASSPORT", "API_KEY", "PASSWORD"]


def _chars(text: str, s: int, e: int) -> set:
    return {i for i in range(s, e) if not text[i].isspace()}


def score_sample(text: str, gold: List[dict], pred: List[tuple]) -> Dict:
    """Повертає лічильники для одного прикладу в обох режимах."""
    pred = [(map_label(t), s, e) for t, s, e in pred]
    pred = [(t, s, e) for t, s, e in pred if t is not None]
    res = {}
    for mode in ("any", "strict"):
        tp_pred = 0
        for t, s, e in pred:
            pc = _chars(text, s, e)
            inside = set()
            for g in gold:
                if mode == "any" or g["type"] == t:
                    inside |= pc & _chars(text, g["start"], g["end"])
            if pc and len(inside) / len(pc) >= 0.5:
                tp_pred += 1
        det = {}
        for i, g in enumerate(gold):
            gc = _chars(text, g["start"], g["end"])
            cov = set()
            for t, s, e in pred:
                if mode == "any" or g["type"] == t:
                    cov |= gc & _chars(text, s, e)
            det[i] = bool(gc) and len(cov) / len(gc) >= 0.8
        res[mode] = {"tp_pred": tp_pred, "n_pred": len(pred), "detected": sum(det.values()), "n_gold": len(gold),
                     "per_type": [(g["type"], g.get("fmt", ""), det[i]) for i, g in enumerate(gold)]}
    return res


def evaluate(det, rows: List[dict]) -> Dict:
    per_sample, latencies, raw = [], [], []
    for r in rows:
        spans, ms = timed(det, r["text"], r["lang"])
        latencies.append(ms)
        sc = score_sample(r["text"], r["entities"], spans)
        per_sample.append(sc)
        raw.append({"id": r["id"], "pred": spans, "ms": round(ms, 2)})

    def prf(samples, mode):
        tp = sum(s[mode]["tp_pred"] for s in samples)
        npred = sum(s[mode]["n_pred"] for s in samples)
        det_ = sum(s[mode]["detected"] for s in samples)
        ngold = sum(s[mode]["n_gold"] for s in samples)
        p = tp / npred if npred else 0.0
        rc = det_ / ngold if ngold else 0.0
        f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
        return p, rc, f1, (tp, npred, det_, ngold)

    out = {"n": len(rows), "latency_ms_mean": statistics.mean(latencies) if latencies else 0,
           "latency_ms_p95": sorted(latencies)[int(0.95 * len(latencies)) - 1] if latencies else 0}
    for mode in ("any", "strict"):
        p, rc, f1, (tp, npred, det_, ngold) = prf(per_sample, mode)
        f1_ci = bootstrap_ci(per_sample, lambda xs: prf(xs, mode)[2])
        by_type = defaultdict(lambda: [0, 0])
        by_fmt = defaultdict(lambda: [0, 0])
        for s in per_sample:
            for t, fmt, d in s[mode]["per_type"]:
                by_type[t][0] += d
                by_type[t][1] += 1
                by_fmt[f"{t}:{fmt.split(':')[0]}"][0] += d
                by_fmt[f"{t}:{fmt.split(':')[0]}"][1] += 1
        out[mode] = {"P": p, "R": rc, "F1": f1, "P_ci": wilson_ci(tp, npred), "R_ci": wilson_ci(det_, ngold),
                     "F1_ci": f1_ci, "counts": {"tp_pred": tp, "n_pred": npred, "detected": det_, "n_gold": ngold},
                     "recall_by_type": {t: (k / n if n else 0.0, k, n) for t, (k, n) in sorted(by_type.items())},
                     "recall_by_format": {t: (k / n if n else 0.0, k, n) for t, (k, n) in sorted(by_fmt.items())}}
    return out, raw


def evaluate_fpr(det, rows: List[dict]) -> Dict:
    flagged, latencies, raw = 0, [], []
    for r in rows:
        spans, ms = timed(det, r["text"], r["lang"])
        spans = [(map_label(t), s, e) for t, s, e in spans]
        spans = [x for x in spans if x[0] is not None]
        latencies.append(ms)
        flagged += bool(spans)
        raw.append({"id": r["id"], "pred": spans, "text": r["text"]} if spans else {"id": r["id"], "pred": []})
    n = len(rows)
    return {"n": n, "FPR": flagged / n if n else 0, "FPR_ci": wilson_ci(flagged, n), "flagged": flagged,
            "latency_ms_mean": statistics.mean(latencies) if latencies else 0}, raw


def build(name: str):
    if name == "K1":
        return RegexDetector()
    if name == "K2":
        return PresidioDefaultDetector()
    if name == "K3":
        return LLMGuardDetector()
    if name == "K3m":
        return LLMGuardDetector(multilingual=True)
    if name == "K4":
        return GatewayDetector()
    raise ValueError(name)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test")
    ap.add_argument("--configs", default="K1,K2,K3,K4")
    a = ap.parse_args()
    n1 = read_jsonl(DATA / f"n1_uk_{a.split}.jsonl")
    n2 = read_jsonl(DATA / f"n2_en_{a.split}.jsonl")
    n3 = read_jsonl(DATA / f"n3_benign_{a.split}.jsonl")
    summary = {}
    for cfg in a.configs.split(","):
        try:
            det = build(cfg)
        except Exception as e:  # конфігурація недоступна (немає моделі або пакета)
            print(f"{cfg}: пропущено – {e}")
            continue
        r_uk, raw_uk = evaluate(det, n1)
        r_en, raw_en = evaluate(det, n2)
        r_fp, raw_fp = evaluate_fpr(det, n3)
        r_fp_uk, _ = evaluate_fpr(det, [r for r in n3 if r["lang"] == "uk"])
        r_fp_en, _ = evaluate_fpr(det, [r for r in n3 if r["lang"] == "en"])
        summary[cfg] = {"name": det.name, "uk": r_uk, "en": r_en, "benign": r_fp, "benign_uk": r_fp_uk,
                        "benign_en": r_fp_en}
        write_jsonl(RESULTS / "raw" / f"detection_{cfg}_{a.split}_n1.jsonl", raw_uk)
        write_jsonl(RESULTS / "raw" / f"detection_{cfg}_{a.split}_n2.jsonl", raw_en)
        write_jsonl(RESULTS / "raw" / f"detection_{cfg}_{a.split}_n3.jsonl", raw_fp)
        for lang, r, fp in (("uk", r_uk, r_fp_uk), ("en", r_en, r_fp_en)):
            m = r["any"]
            print(f"{cfg} {lang}: P={pct(m['P'])} R={pct(m['R'])} F1={pct(m['F1'])} FPR={pct(fp['FPR'])} "
                  f"(strict F1={pct(r['strict']['F1'])}) {r['latency_ms_mean']:.1f} мс")
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / f"detection_{a.split}.json"
    old = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    old.update(summary)
    out.write_text(json.dumps(old, ensure_ascii=False, indent=1), encoding="utf-8")

    for lang, title in (("uk", "україномовні запити (Н1, Н3)"), ("en", "англомовні запити (Н2, Н3)")):
        rows = []
        for cfg, s in sorted(old.items()):
            m = s[lang]["any"]
            fp = s[f"benign_{lang}"]
            rows.append([cfg, pct(m["P"]), pct(m["R"]), f"{pct(m['F1'])} [{pct(m['F1_ci'][0])}; {pct(m['F1_ci'][1])}]",
                         f"{pct(fp['FPR'])} [{pct(fp['FPR_ci'][0])}; {pct(fp['FPR_ci'][1])}]"])
        print(f"\n{title}\n" + md_table(["Конфігурація", "P, %", "R, %", "F1, % [95% ДІ]", "FPR, % [95% ДІ]"], rows))


if __name__ == "__main__":
    main()
