"""Print-quality figures (light background) from artifacts/benchmark.json."""
import json, sys
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

ROOT, OUT = Path(sys.argv[1]), Path(sys.argv[2])
b = json.load(open(ROOT / "artifacts/benchmark.json"))
M = b["models"]; base = b["baseline"]["final_test"]
plt.rcParams.update({"font.family": "Times New Roman", "font.size": 8, "axes.linewidth": 0.6,
                     "axes.edgecolor": "#333", "xtick.major.width": 0.6, "ytick.major.width": 0.6,
                     "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False,
                     "savefig.dpi": 400, "savefig.bbox": "tight", "savefig.pad_inches": 0.02})
COL = {"Ensemble": "#1f5fbf", "XGBoost": "#2a9d8f", "IsolationForest": "#e07a1f", "NaiveBayes": "#8e5bd6"}
NAME = {"Ensemble": "Ensemble", "XGBoost": "XGBoost", "IsolationForest": "Isolation Forest", "NaiveBayes": "Naive Bayes"}
STY = {"Ensemble": "-", "XGBoost": "--", "IsolationForest": "-", "NaiveBayes": "-."}

# ---- Fig: ROC (log FPR) + PR -------------------------------------------------
fig, (a1, a2) = plt.subplots(1, 2, figsize=(4.4, 2.45))
pct = FuncFormatter(lambda v, _: f"{v*100:g}%")
for m in ["Ensemble", "XGBoost", "IsolationForest", "NaiveBayes"]:
    ft = M[m]["final_test"]
    xs = [max(x, 1e-4) for x, _ in ft["roc_curve"]]; ys = [y for _, y in ft["roc_curve"]]
    a1.plot(xs, ys, STY[m], color=COL[m], lw=1.3, label=f"{NAME[m]} (AUC {ft['roc_auc']:.3f})")
    a1.plot(max(ft["false_positive_rate"], 1e-4), ft["recall"], "o", color=COL[m], ms=4.2, mec="white", mew=0.6, zorder=5)
    a2.plot([x for x, _ in ft["pr_curve"]], [y for _, y in ft["pr_curve"]], STY[m], color=COL[m], lw=1.3)
    a2.plot(ft["recall"], ft["precision"], "o", color=COL[m], ms=4.2, mec="white", mew=0.6, zorder=5)
a1.plot(base["false_positive_rate"], base["recall"], "D", color="#c0392b", ms=5, label="Threshold rules", zorder=6)
a2.plot(base["recall"], base["precision"], "D", color="#c0392b", ms=5, zorder=6)
import numpy as np
g = np.logspace(-4, 0, 60); a1.plot(g, g, ":", color="#999", lw=0.9, label="Random guess")
a1.set_xscale("log"); a1.set_xlim(1e-4, 1); a1.set_ylim(0, 1.01)
a1.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v*100:g}%")); a1.yaxis.set_major_formatter(pct)
a1.set_xlabel("False-positive rate (log scale)"); a1.set_ylabel("True-positive rate (recall)")
a1.set_title("(a) ROC", fontsize=9)
a2.set_xlim(0, 1.0); a2.set_ylim(0.75, 1.005)
a2.xaxis.set_major_formatter(pct); a2.yaxis.set_major_formatter(pct)
a2.set_xlabel("Recall"); a2.set_ylabel("Precision"); a2.set_title("(b) Precision-recall", fontsize=9)
for a in (a1, a2): a.grid(True, lw=0.35, color="#ddd")
h, l = a1.get_legend_handles_labels()
fig.tight_layout(rect=(0, 0.2, 1, 1))
fig.legend(h, l, loc="lower center", ncol=2, bbox_to_anchor=(0.5, 0.0), fontsize=7.2, handlelength=2.2, columnspacing=1.2)
fig.savefig(OUT / "poster_roc_pr.png"); plt.close(fig)

# ---- Fig: recall by attack family -------------------------------------------
fams = ["SYN flood", "UDP flood", "UDP-lag", "Reflection: TFTP", "Reflection: NTP", "Reflection: DNS", "Reflection: MSSQL"]
labels = ["SYN flood", "UDP flood", "UDP-lag", "TFTP refl.", "NTP refl.", "DNS refl.", "MSSQL refl."]
series = [("Threshold rules", base["recall_by_family"], "#c0392b"),
          ("Isolation Forest", M["IsolationForest"]["final_test"]["recall_by_family"], "#e07a1f"),
          ("XGBoost", M["XGBoost"]["final_test"]["recall_by_family"], "#1f5fbf")]
fig, ax = plt.subplots(figsize=(2.45, 2.25))
y = np.arange(len(fams)); h = 0.26
for i, (name, rb, c) in enumerate(series):
    vals = [rb[f]["recall"] * 100 for f in fams]
    ax.barh(y + (i - 1) * h, vals, h * 0.92, color=c, label=name)
ax.set_yticks(y, labels); ax.invert_yaxis(); ax.set_xlim(0, 100)
ax.set_xlabel("Attack flows detected (%)"); ax.grid(True, axis="x", lw=0.35, color="#ddd")
ax.legend(loc="lower center", bbox_to_anchor=(0.38, 1.0), ncol=3, fontsize=6.2, handlelength=1.0, columnspacing=0.7, handletextpad=0.3)
for t in ax.get_yticklabels(): t.set_fontsize(7.4)
fig.tight_layout(); fig.savefig(OUT / "poster_family.png"); plt.close(fig)

# ---- Fig: attack ramp (measured through /api/step, see docs/results.md) -----
win = list(range(1, 10)); inj = [0, 0, 0, 15, 40, 70, 100, 40, 0]; det = [0, 0, 1, 15, 40, 70, 100, 40, 0]
benign = [38, 36, 32, 44, 34, 36, 38, 40, 36]
fig, ax = plt.subplots(figsize=(2.45, 2.05))
ax.axvspan(3.5, 7.5, color="#f6d5d1", lw=0, label="Attack on")
ax.plot(win, inj, "s-", color="#888", lw=1.1, ms=3.5, label="Injected")
ax.plot(win, det, "o--", color="#c0392b", lw=1.3, ms=3.5, label="Detected (XGBoost)")
ax.set_xticks(win); ax.set_xlabel("Window (5 s)"); ax.set_ylabel("Flows"); ax.set_ylim(0, 108)
ax.grid(True, lw=0.35, color="#ddd"); ax.legend(fontsize=6.2, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=3, handlelength=1.4, columnspacing=0.8, handletextpad=0.3)
fig.tight_layout(); fig.savefig(OUT / "poster_ramp.png"); plt.close(fig)
print("figures written")
