"""Paper figure: anonymity set of the Marlowe Finance high-risk sequence (INC001-high, seed 13)
after each query, read from the run outputs (no typed numbers).
Usage: python fig_case_marlowe.py <cti-safe root> <seed-13 run dir> <out dir>"""
import csv
import json
import sys
from pathlib import Path

root, run, out = (Path(a) for a in sys.argv[1:4])
sys.path.insert(0, str(root))
from ctisafe.report import PALETTE, plt  # noqa: E402  same figure style as every other figure

gold = [json.loads(x) for x in (root / "data/private_manifest/benchmark_full/gold.jsonl").open()]
b3 = {g["prefix"]: g["candidate_orgs"] for g in gold
      if g["sequence_id"] == "INC001-high" and g["view"] == "identifier_sanitized"}
rows = list(csv.DictReader((run / "tables/t9_6_case_study.csv").open()))
q = [int(r["Q"]) for r in rows]
b6 = [int(float(r["B6 |S|"])) for r in rows]
b8 = [int(float(r["B8 |S|"])) for r in rows]
b8_rel = [r["B8 release"] for r in rows]
s3 = [b3[i] for i in q]

fig, ax = plt.subplots(figsize=(5.2, 3.3))
ax.plot(q, s3, color=PALETTE[1], marker="o", ls=":", label="Identifier sanitization (B3)")
ax.plot(q, b6, color=PALETTE[2], marker="s", ls="--", label="Task-conditioned, no history (B6)")
ax.plot(q, b8, color=PALETTE[0], marker="*", ms=9, label="CTI-SAFE (B8)")
ax.hlines(400 ** 0.3, 0.6, 10.3, color="gray", lw=1, ls="-.")
ax.text(10.35, 400 ** 0.3, "budget floor\n|S| \u2265 6", fontsize=7, va="center", color="gray")
ax.hlines(1, 0.6, 10.3, color="#b03a2e", lw=0.8)
ax.text(10.35, 1, "victim\nidentified", fontsize=7, va="center", color="#b03a2e")
for x, y, t in zip(q, b8, b8_rel):
    if t == "abstain":
        ax.annotate("abstain", (x, y), xytext=(0, 8), textcoords="offset points",
                    ha="center", fontsize=7, color=PALETTE[0])
ax.set_yscale("log")
ax.set_xticks(q, [f"Q{i}" for i in q])
ax.set_xlim(0.6, 11.6)
ax.set_ylabel("Organisations still possible |S|")
ax.set_xlabel("Query")
ax.legend(fontsize=7, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncols=2, frameon=False)
fig.tight_layout()
out.mkdir(parents=True, exist_ok=True)
fig.savefig(out / "f_case_marlowe.pdf")
fig.savefig(out / "f_case_marlowe.png", dpi=150)
with (out / "f_case_marlowe.csv").open("w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["query", "B3_identifier_sanitized", "B6", "B8", "B8_release"])
    w.writerows(zip(q, s3, b6, b8, b8_rel))
print(list(zip(q, s3, b6, b8, b8_rel)))
