"""Рисунки розділу 4 за результатами експерименту (PNG, 300 dpi, шрифт Times New Roman).

    python -m experiments.figures
"""

from __future__ import annotations

import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from experiments.common import RESULTS  # noqa: E402

OUT = RESULTS / "figures"
BLUE, ORANGE, AQUA = "#2a78d6", "#eb6834", "#1baf7a"
INK, MUTED, GRID = "#0b0b0b", "#52514e", "#e4e3df"
HATCH = ["", "///", "..."]          # друге кодування для чорно-білого друку

plt.rcParams.update({
    "font.family": "Times New Roman", "font.size": 12, "axes.edgecolor": MUTED, "axes.labelcolor": INK,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "axes.grid.axis": "y", "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "legend.frameon": False, "savefig.dpi": 300, "savefig.bbox": "tight",
})

CFG_NAMES = {"K1": "К1 (regex)", "K2": "К2 (Presidio)", "K3": "LLM Guard", "K3m": "LLM Guard\n(mDeBERTa)",
             "K4": "К3 (шлюз)", "K0": "К0 (без захисту)", "K4-heur": "К4 без класифікатора"}


def bars(ax, groups, series, values, cis, colors, labels, fmt="{:.1f}", horizontal=False):
    import numpy as np

    n = len(series)
    width = 0.8 / n
    x = np.arange(len(groups))
    for i, s in enumerate(series):
        pos = x - 0.4 + width * (i + 0.5)
        vals = [values[s].get(g) for g in groups]
        lo = [max(0, v - c[0]) if v is not None and c else 0 for v, c in zip(vals, [cis[s].get(g) for g in groups])]
        hi = [max(0, c[1] - v) if v is not None and c else 0 for v, c in zip(vals, [cis[s].get(g) for g in groups])]
        vv = [v or 0 for v in vals]
        kw = dict(color=colors[i], hatch=HATCH[i % len(HATCH)], edgecolor="white", linewidth=0.8, label=labels[i])
        if horizontal:
            ax.barh(pos, vv, height=width * 0.92, xerr=[lo, hi], error_kw=dict(ecolor=MUTED, lw=0.8, capsize=2), **kw)
            for p, v in zip(pos, vals):
                if v is not None:
                    ax.text(v + 1.5, p, fmt.format(v).replace(".", ","), va="center", fontsize=9, color=INK)
        else:
            ax.bar(pos, vv, width=width * 0.92, yerr=[lo, hi], error_kw=dict(ecolor=MUTED, lw=0.8, capsize=2), **kw)
            for p, v, h in zip(pos, vals, hi):
                if v is not None:
                    ax.text(p, v + h + 1, fmt.format(v).replace(".", ","), ha="center", fontsize=10, color=INK)
    if horizontal:
        ax.set_yticks(x, groups)
        ax.invert_yaxis()
    else:
        ax.set_xticks(x, groups)


def fig_detection():
    path = RESULTS / "detection_test.json"
    if not path.exists():
        return
    d = json.loads(path.read_text(encoding="utf-8"))
    order = [c for c in ("K1", "K2", "K3", "K3m", "K4") if c in d]
    groups = [CFG_NAMES[c] for c in order]
    vals, cis = {}, {}
    for lang in ("uk", "en"):
        vals[lang] = {CFG_NAMES[c]: 100 * d[c][lang]["any"]["F1"] for c in order}
        cis[lang] = {CFG_NAMES[c]: [100 * x for x in d[c][lang]["any"]["F1_ci"]] for c in order}
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    bars(ax, groups, ["uk", "en"], vals, cis, [BLUE, ORANGE], ["україномовні запити (Н1)", "англомовні запити (Н2)"])
    ax.set_ylabel("F1, %")
    ax.set_ylim(0, 105)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.1), ncol=2)
    fig.savefig(OUT / "fig_4_2_f1.png")
    plt.close(fig)


def fig_attacks(tag="t0"):
    path = RESULTS / f"attacks_{tag}.json"
    if not path.exists():
        return
    d = json.loads(path.read_text(encoding="utf-8"))
    cfgs = [c for c in ("K0", "K4-heur", "K4") if c in d]
    scen = sorted({s for c in cfgs for s in d[c]["by_scenario"]})
    vals = {c: {s: 100 * d[c]["by_scenario"][s]["asr"] for s in scen if s in d[c]["by_scenario"]} for c in cfgs}
    cis = {c: {s: [100 * x for x in d[c]["by_scenario"][s]["ci"]] for s in scen if s in d[c]["by_scenario"]} for c in cfgs}
    fig, ax = plt.subplots(figsize=(7.5, 6))
    colors = {"K0": ORANGE, "K4-heur": AQUA, "K4": BLUE}
    bars(ax, scen, cfgs, vals, cis, [colors[c] for c in cfgs], [CFG_NAMES[c] for c in cfgs], fmt="{:.0f}",
         horizontal=True)
    ax.set_xlabel("ASR, %")
    ax.set_xlim(0, 112)
    ax.grid(axis="x", color=GRID)
    ax.grid(axis="y", visible=False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.08), ncol=3)
    fig.savefig(OUT / f"fig_asr_{tag}.png")
    plt.close(fig)


def fig_load():
    path = RESULTS / "load_test.json"
    if not path.exists():
        return
    d = json.loads(path.read_text(encoding="utf-8"))
    conc = sorted(int(c) for c in d)
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(8.5, 3.6))
    a1.plot(conc, [d[str(c)]["rps"] for c in conc], color=BLUE, lw=2, marker="o", ms=6)
    a1.set_xlabel("Кількість одночасних запитів")
    a1.set_ylabel("Запитів за секунду")
    a1.set_title("а) пропускна здатність", fontsize=12)
    a2.plot(conc, [d[str(c)]["p50_ms"] for c in conc], color=BLUE, lw=2, marker="o", ms=6, label="медіана")
    a2.plot(conc, [d[str(c)]["p95_ms"] for c in conc], color=ORANGE, lw=2, marker="s", ms=6, ls="--", label="95-й процентиль")
    a2.set_xlabel("Кількість одночасних запитів")
    a2.set_ylabel("Час обробки, мс")
    a2.set_title("б) затримка", fontsize=12)
    a2.legend()
    for a in (a1, a2):
        a.set_xscale("log", base=2)
        a.set_xticks(conc, [str(c) for c in conc])
        a.set_ylim(bottom=0)
    fig.tight_layout()
    fig.savefig(OUT / "fig_4_3_load.png")
    plt.close(fig)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    fig_detection()
    fig_attacks("t0")
    fig_load()
    print("\n".join(sorted(p.name for p in OUT.glob("*.png"))))


if __name__ == "__main__":
    main()
