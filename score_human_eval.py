"""Score the blinded human evaluation exported by Phase 10.

Usage:
  python score_human_eval.py <run folder> rater1.csv rater2.csv [...]

Each rater file is a filled copy of <run>/human_eval_sheet.csv. Prints and writes
<run>/tables/t10_6_human_eval.md|csv: mean rating per method with a 95% bootstrap CI over
queries, the share of answers rated usable (>= 4), and inter-rater agreement (quadratic-
weighted Cohen's kappa for every pair of raters, and its mean).
"""

from __future__ import annotations

import csv
import itertools
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np


def weighted_kappa(a: list[int], b: list[int], k: int = 5) -> float:
    o = np.zeros((k, k))
    for x, y in zip(a, b, strict=True):
        o[x - 1, y - 1] += 1
    w = np.array([[(i - j) ** 2 / (k - 1) ** 2 for j in range(k)] for i in range(k)])
    e = np.outer(o.sum(1), o.sum(0)) / o.sum()
    return float(1 - (w * o).sum() / (w * e).sum())


def main() -> None:
    run = Path(sys.argv[1])
    key = {r["item"]: r for r in csv.DictReader((run / "human_eval_key.csv").open(encoding="utf-8"))}
    raters = [{r["item"]: int(r["rating"]) for r in csv.DictReader(Path(p).open(encoding="utf-8"))
               if r["rating"].strip()} for p in sys.argv[2:]]
    per = defaultdict(lambda: defaultdict(list))  # method -> query -> ratings
    for rt in raters:
        for item, s in rt.items():
            per[key[item]["method"]][key[item]["query_id"]].append(s)
    rng = np.random.default_rng(13)
    rows = []
    for m in sorted(per):
        q = sorted(per[m])
        x = np.array([np.mean(per[m][k]) for k in q])
        boots = [x[rng.integers(0, len(x), len(x))].mean() for _ in range(2000)]
        lo, hi = np.percentile(boots, [2.5, 97.5])
        usable = np.mean([s >= 4 for k in q for s in per[m][k]])
        rows.append({"Method": m, "Queries": len(q), "Mean rating (1-5)": round(float(x.mean()), 2),
                     "95% CI": f"[{lo:.2f}, {hi:.2f}]", "Usable (>=4)": round(float(usable), 3)})
    kappas = []
    for a, b in itertools.combinations(range(len(raters)), 2):
        common = sorted(set(raters[a]) & set(raters[b]))
        if common:
            kappas.append(weighted_kappa([raters[a][i] for i in common],
                                         [raters[b][i] for i in common]))
    for r in rows:
        r["Mean weighted kappa"] = round(float(np.mean(kappas)), 3) if kappas else "n/a"
    out = run / "tables"
    out.mkdir(exist_ok=True)
    with (out / "t10_6_human_eval.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    md = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(rows[0])]
    md += ["| " + " | ".join(str(v) for v in r.values()) + " |" for r in rows]
    (out / "t10_6_human_eval.md").write_text(
        f"**Blinded practitioner ratings ({len(raters)} raters).**\n\n" + "\n".join(md) + "\n",
        encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
