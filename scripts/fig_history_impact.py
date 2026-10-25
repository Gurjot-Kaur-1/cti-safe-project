"""Paper figure: where history changes CTI-SAFE's decision (test split, seed 13, B = 0.7).
Reads the history-impact trace written by `inspect_run.py history-impact` (no typed numbers).
Usage: python fig_history_impact.py <cti-safe root> <out dir>"""
import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path

root, out = (Path(a) for a in sys.argv[1:3])
sys.path.insert(0, str(root))
from ctisafe.report import PALETTE, plt  # noqa: E402  same figure style as every other figure

rows = list(csv.DictReader((root / "traces/history_impact_test_B0.7.csv").open()))
pos = list(range(1, 11))
groups = [("high", "coarser", "High-risk: coarser release", PALETTE[0]),
          ("high", "abstained", "High-risk: abstained", PALETTE[1]),
          ("moderate", "coarser", "Moderate: coarser release", PALETTE[2]),
          ("moderate", "abstained", "Moderate: abstained", PALETTE[3])]
cnt = Counter((int(r["position"]), r["type"], r["kind"]) for r in rows)
lost = defaultdict(float)
for r in rows:
    lost[int(r["position"])] += float(r["utility_given_up"])

fig, ax = plt.subplots(figsize=(5.2, 2.9))
bottom = [0] * 10
for typ, kind, label, col in groups:
    v = [cnt[(p, typ, kind)] for p in pos]
    if sum(v) == 0:
        continue
    ax.bar(pos, v, bottom=bottom, color=col, label=f"{label} ({sum(v)})", width=0.7)
    bottom = [b + x for b, x in zip(bottom, v)]
arrivals = {2: "industry", 4: "region", 5: "time", 6: "unit", 8: "industry", 9: "size", 10: "all"}
for p in pos:
    if p in arrivals:
        ax.text(p, bottom[p - 1] + 0.6, arrivals[p], ha="center", fontsize=6.5, color="gray",
                rotation=90, va="bottom")
n_low = sum(v for (p, t, k), v in cnt.items() if t == "low")
ax.text(0.99, 0.97, f"Low-risk sequences: {n_low} changes\nTotal: {len(rows)} of 600 decisions",
        transform=ax.transAxes, ha="right", va="top", fontsize=7)
ax.set_xticks(pos, [f"Q{p}" for p in pos])
ax.set_ylabel("Decisions changed by history")
ax.set_xlabel("Query position (gray: quasi-identifier mentioned in that query)")
ax.set_ylim(0, max(bottom) + 9)
ax.legend(fontsize=7, frameon=False, loc="upper left")
fig.tight_layout()
out.mkdir(parents=True, exist_ok=True)
fig.savefig(out / "f_history_impact.pdf")
fig.savefig(out / "f_history_impact.png", dpi=150)
with (out / "f_history_impact.csv").open("w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["position", "high_coarser", "high_abstained", "moderate_coarser",
                "moderate_abstained", "low", "utility_given_up"])
    for p in pos:
        w.writerow([p, cnt[(p, "high", "coarser")], cnt[(p, "high", "abstained")],
                    cnt[(p, "moderate", "coarser")], cnt[(p, "moderate", "abstained")],
                    sum(cnt[(p, "low", k)] for k in ("coarser", "abstained")), round(lost[p], 3)])
print(len(rows), dict(cnt))
