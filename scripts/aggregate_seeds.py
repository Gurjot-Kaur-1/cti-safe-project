"""Aggregate the completed CTI-SAFE runs (one per seed) into the paper's multi-seed table.

Reads only the CSV tables each run already wrote; writes multiseed.tex and multiseed.csv.
Usage: python aggregate_seeds.py <runs_dir> <out_dir>
"""

import csv
import statistics as st
import sys
from pathlib import Path

runs_dir, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
out_dir.mkdir(parents=True, exist_ok=True)


def rows(path):
    with open(path, newline="") as f:
        return {r[next(iter(r))]: r for r in csv.DictReader(f)}


seeds = {}
for run in sorted(runs_dir.iterdir()):
    if not ("phase9_full" in run.name or "replicate_seed" in run.name):
        continue
    t1, t7 = list(run.glob("tables/t9_1_*.csv")), list(run.glob("tables/t9_7_*.csv"))
    if not (t1 and t7):
        continue  # run not finished
    seed = int(next(line for line in (run / "config.yaml").read_text().splitlines()
                    if line.startswith("seed:")).split(":")[1])
    m, f = rows(t1[0]), rows(t7[0])
    b3, b5, b6, b8 = (m[k] for k in ("B3 Pseudonymization", "B5 History, fixed ladder",
                                     "B6 Task-conditioned, no history", "B8 CTI-SAFE"))
    seeds[seed] = {
        "B8 utility": b8["Utility"], "B8 P@1": b8["Victim P@1"],
        "B8 identified (A4)": b8["Victim identified (A4)"],
        "B3 utility": b3["Utility"], "B3 P@1": b3["Victim P@1"],
        "B3 identified (A4)": b3["Victim identified (A4)"],
        "B5 utility": b5["Utility"], "B5 P@1": b5["Victim P@1"],
        "B6 utility": b6["Utility"], "B6 P@1": b6["Victim P@1"],
        "B8 U at P@1<=0.05": f["B8 CTI-SAFE"]["U at P@1<=0.05"],
        "B5 U at P@1<=0.05": f["B5 History, fixed ladder"]["U at P@1<=0.05"],
        "B6 U at P@1<=0.05": f["B6 Task-conditioned, no history"]["U at P@1<=0.05"],
    }

keys = list(next(iter(seeds.values())))
order = sorted(seeds)
with open(out_dir / "multiseed.csv", "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["Metric", *[f"seed {s}" for s in order], "mean", "sd"])
    for k in keys:
        v = [float(seeds[s][k]) for s in order]
        sd = st.stdev(v) if len(v) > 1 else 0.0
        w.writerow([k, *v, round(st.mean(v), 4), round(sd, 4)])

LABEL = {"B8": r"\textbf{B8 CTI-SAFE}", "B3": "B3 Pseudonymization",
         "B5": "B5 History, fixed ladder", "B6": "B6 Task-cond., no history"}
lines = [r"\begin{tabular}{lcccc}", r"\toprule",
         r"Method & Utility & P@1 & Identified & $U$ at P@1$\le$0.05 \\", r"\midrule"]


def ms(k):
    v = [float(seeds[s][k]) for s in order]
    sd = st.stdev(v) if len(v) > 1 else 0.0
    return f"{st.mean(v):.3f}$\\pm${sd:.3f}"


for b in ("B3", "B5", "B6", "B8"):
    ident = ms(f"{b} identified (A4)") if f"{b} identified (A4)" in keys else "0.000$\\pm$0.000"
    frontier = ms(f"{b} U at P@1<=0.05") if f"{b} U at P@1<=0.05" in keys else "--"
    lines.append(f"{LABEL[b]} & {ms(f'{b} utility')} & {ms(f'{b} P@1')} & {ident} & {frontier} \\\\")
lines += [r"\bottomrule", r"\end{tabular}"]
(out_dir / "multiseed.tex").write_text("\n".join(lines) + "\n")
(out_dir / "nseeds.tex").write_text(
    f"\\newcommand{{\\nseeds}}{{{len(order)}}}\\newcommand{{\\seedlist}}{{{', '.join(map(str, order))}}}\n")
print(f"seeds aggregated: {order}")
print((out_dir / "multiseed.tex").read_text())
