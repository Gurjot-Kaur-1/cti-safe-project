"""All data figures of the paper, drawn from the run outputs only (no typed numbers).
Usage: python make_paper_figures.py <cti-safe root> <seed-13 run dir> <out dir> <phase-11 run dir>
Writes, next to each PDF, the CSV of the plotted values."""
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

root, run, out, p11 = (Path(a) for a in sys.argv[1:5])
sys.path.insert(0, str(root))
from ctisafe.report import PALETTE, plt  # noqa: E402  same style as every run figure

out.mkdir(parents=True, exist_ok=True)
BLUE, ORANGE, GREEN, GOLD = PALETTE
GRAY, INK, RED = "#8a8f98", "#222222", "#b03a2e"
COL = {"B3": ORANGE, "B5": GREEN, "B6": GOLD, "B8": BLUE}
NAME = {"B1": "B1 Original", "B2": "B2 Redaction", "B3": "B3 Pseudonymization",
        "B4": "B4 Uniform gen.", "B5": "B5 History, fixed ladder",
        "B6": "B6 Task-aware, no history", "B8": "B8 CTI-SAFE"}
MK = {"B3": "o", "B5": "s", "B6": "D", "B8": "*"}
FLOOR = 400 ** 0.3


def rows(p):
    return list(csv.DictReader(Path(p).open()))


def save(fig, name, header, data):
    fig.savefig(out / f"{name}.pdf")
    fig.savefig(out / f"{name}.png", dpi=170)
    with (out / f"{name}.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(data)
    plt.close(fig)


# ---------- Fig. 1: the Marlowe investigation ----------
case = rows(out / "f_case_marlowe.csv")  # written by fig_case_marlowe.py
q = [int(r["query"]) for r in case]
b3 = [int(r["B3_identifier_sanitized"]) for r in case]
b6 = [int(r["B6"]) for r in case]
b8 = [int(r["B8"]) for r in case]
rel = [r["B8_release"] for r in case]
clue = {2: ("+sector", (2, -13)), 4: ("+country", (5, -12)), 5: ("+month", (6, -2)),
        6: ("+unit", (4, 5))}
fig, ax = plt.subplots(figsize=(5.0, 2.9))
ax.axhspan(0.8, FLOOR, color=RED, alpha=0.07, lw=0)
ax.text(7.0, 3.0, "below the budget floor", fontsize=7, color=RED)
ax.plot(q, b3, color=ORANGE, marker="o", ls=":", label="Identifier sanitization (B3)")
ax.plot(q, b6, color=GOLD, marker="D", ls="--", ms=4, label="Task-aware, no history (B6)")
ax.plot(q, b8, color=BLUE, marker="*", ms=10, label="CTI-SAFE (B8)")
for x, y in zip(q, b3):
    if x in clue:
        ax.annotate(clue[x][0], (x, y), xytext=clue[x][1], textcoords="offset points",
                    fontsize=7, color=ORANGE)
ax.text(7.0, 1.6, "victim identified from Q6", fontsize=7.5, color=RED)
ax.annotate("abstains", (5, 15), xytext=(4.1, 34), fontsize=7.5, color=BLUE,
            arrowprops=dict(arrowstyle="->", color=BLUE, lw=0.7))
ax.axhline(FLOOR, color=GRAY, lw=0.9, ls="-.")
ax.text(0.75, FLOOR * 1.12, "budget floor $|S_0|^{1-B}\\approx6$", fontsize=7, color=GRAY)
ax.set_yscale("log")
ax.set_ylim(0.8, 600)
ax.set_xticks(q, [f"Q{i}" for i in q])
ax.set_xlim(0.6, 10.5)
ax.set_ylabel("Organisations still possible $|S|$")
ax.legend(fontsize=7, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncols=3, frameon=False,
          handletextpad=0.3, columnspacing=0.8)
fig.tight_layout()
save(fig, "fig1_teaser", ["query", "B3", "B6", "B8", "B8_release"], zip(q, b3, b6, b8, rel))

# ---------- Fig. 3: anatomy of two decisions ----------
dec = {}
for line in (run / "decisions.jsonl").open():
    d = json.loads(line)
    if d["method"] == "B8" and d["sequence_id"] == "INC001-high" and d["position"] in (5, 6):
        dec[d["position"]] = d
LAB = {"orig": "original", "redact": "redacted", "pseudo": "pseudonymized", "gen": "generalized",
       "tc-fine-step": "task-fine, ctx coarser", "tc-fine-drop": "task-fine, ctx dropped",
       "tc-suff-keep": "task-suff., ctx kept", "tc-suff-step": "task-suff., ctx coarser",
       "tc-suff-drop": "task-suff., ctx dropped"}
fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.75), sharey=True)
data = []
for ax, pos in zip(axes, (5, 6)):
    d = dec[pos]
    ax.fill_between([0.25, 0.7], 0.48, 1.08, color=GREEN, alpha=0.10, lw=0)
    ax.axvline(0.7, color=GRAY, ls="-.", lw=0.9)
    ax.axhline(0.48, color=GRAY, ls=":", lw=0.9)
    ax.text(0.27, 1.03, "feasible: $R\\leq B$, $U\\geq U_{\\min}$", fontsize=7, color=GREEN)
    ax.text(0.705, 0.04, "budget $B$", fontsize=7, color=GRAY, rotation=90, va="bottom")
    ax.text(0.27, 0.43, "$U_{\\min}$", fontsize=7, color=GRAY)
    stack = defaultdict(int)
    for c in d["candidates"]:
        x, y, name = c["risk"], c["utility"], c["candidate"]
        chosen = name == d.get("chosen")
        if not c["hard_ok"]:
            ax.scatter(x, y, marker="X", s=45, color=RED, zorder=3)
        elif chosen:
            ax.scatter(x, y, marker="*", s=190, color=BLUE, zorder=4, edgecolor="white", lw=0.5)
        else:
            ax.scatter(x, y, marker="o", s=30, zorder=3,
                       facecolor=BLUE if c["feasible"] else "white",
                       edgecolor=BLUE if c["feasible"] else GRAY, lw=1)
        k = (round(x, 3), round(y, 2))
        dy = -0.055 * stack[k]
        stack[k] += 1
        txt = LAB.get(name, name) + (" (exact id)" if not c["hard_ok"] else "")
        ha = "right" if x > 0.8 else "left"
        off = 9 if chosen else 5
        ax.annotate(txt, (x, y), xytext=(-off if ha == "right" else off, 0),
                    textcoords="offset points",
                    fontsize=6.3, va="center", ha=ha, color=INK if chosen else "#555555",
                    fontweight="bold" if chosen else "normal").set_y(y + dy)
        data.append([pos, name, x, y, c["hard_ok"], c["feasible"], chosen])
    verdict = "releases the starred candidate" if d["decision"] == "approve" else "abstains"
    ax.set_title(f"({'ab'[pos - 5]}) Q{pos} {d['task'].replace('_', ' ')}: {verdict}", fontsize=8.5)
    ax.set_xlim(0.25, 0.97)
    ax.set_ylim(-0.03, 1.08)
    ax.set_xlabel("Cumulative risk $R(H_t\\cup\\kappa(c))$")
axes[0].set_ylabel("Task utility $U(c)$")
fig.tight_layout(w_pad=0.6)
save(fig, "fig3_decision", ["position", "candidate", "risk", "utility", "hard_ok", "feasible",
                            "chosen"], data)

# ---------- Fig. 4: the problem and the fix over a sequence ----------
reid = rows(run / "figures/f2_1_reidentification_by_prefix.csv")
leak = rows(run / "figures/f9_2_leakage_vs_releases.csv")
fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.0, 2.6))
style = {"high": (ORANGE, "-", "o"), "moderate": (BLUE, "--", "s"), "low": (GREEN, ":", "^")}
d4 = []
for t, (c, ls, m) in style.items():
    xs = [int(r["releases"]) for r in reid if r["sequence_type"] == t]
    ys = [100 * float(r["reidentification_rate"]) for r in reid if r["sequence_type"] == t]
    a1.plot(xs, ys, color=c, ls=ls, marker=m, ms=4, label=f"{t}-risk sequences")
    d4 += [["a", t, x, y] for x, y in zip(xs, ys)]
hi = {int(r["releases"]): 100 * float(r["reidentification_rate"]) for r in reid
      if r["sequence_type"] == "high"}
for x in (5, 9):
    a1.annotate(f"{hi[x]:.0f}%", (x, hi[x]), xytext=(-14, 4), textcoords="offset points",
                fontsize=7.5, color=ORANGE)
a1.set_title("(a) Per-query identifier sanitization", fontsize=8.5)
a1.set_xlabel("Queries released")
a1.set_ylabel("Victims uniquely identified (%)")
a1.set_xticks(range(1, 11))
a1.set_ylim(-4, 110)
a1.legend(fontsize=7, frameon=False, loc="center right")
for m in ("B3", "B5", "B6", "B8"):
    pts = [(int(r["releases"]), float(r["p_at_1"])) for r in leak
           if r["panel"].startswith("High") and r["method"] == m]
    if not pts:
        continue
    xs, ys = zip(*pts)
    a2.plot(xs, ys, color=COL[m], marker=MK[m], ms=7 if m == "B8" else 4,
            ls=":" if m == "B3" else "-", label=NAME[m])
    d4 += [["b", m, x, y] for x, y in pts]
a2.axhline(1 / FLOOR, color=GRAY, ls="-.", lw=0.9)
a2.text(1.1, 1 / FLOOR + 0.02, "budget bound $1/|S|_{\\min}$", fontsize=7, color=GRAY)
a2.set_title("(b) Victim top-1 success, high-risk sequences", fontsize=8.5)
a2.set_xlabel("Queries released")
a2.set_ylabel("Attacker $P_1$")
a2.set_xticks(range(1, 11))
a2.set_ylim(-0.03, 1.05)
a2.legend(fontsize=7, frameon=False, loc="center left")
fig.tight_layout(w_pad=1.2)
save(fig, "fig4_accumulation", ["panel", "series", "releases", "value"], d4)

# ---------- Fig. 5: privacy-utility trade-off ----------
fr = rows(run / "figures/f9_3_privacy_utility_frontier.csv")
main = {r["Method"].split()[0]: r for r in rows(run / "tables/t9_1_main_comparison.csv")}
matched = rows(run / "tables/t9_7_matched_privacy.csv")
fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 3.3), gridspec_kw={"width_ratios": [1.1, 1.0]})
d5 = []
for m in ("B5", "B6", "B8"):
    pts = sorted((float(r["p_at_1"]), float(r["utility"]), float(r["budget"])) for r in fr
                 if r["method"] == m)
    # Pareto frontier: best utility reachable at or below each P@1
    xs, ys, best = [], [], -1
    for p, u, b in pts:
        if u > best:
            xs.append(max(p, 1e-3))
            ys.append(u)
            best = u
    a1.step(xs, ys, where="post", color=COL[m], lw=2.2 if m == "B8" else 1.4, label=NAME[m])
    a1.scatter([max(p, 1e-3) for p, _, _ in pts], [u for _, u, _ in pts], color=COL[m],
               marker=MK[m], s=40 if m == "B8" else 14, zorder=3)
    d5 += [["frontier", m, b, p, u] for p, u, b in pts]
for m, mk in (("B1", "^"), ("B2", "v"), ("B3", "o"), ("B4", "<")):
    p, u = float(main[m]["Victim P@1"]), float(main[m]["Utility"])
    a1.scatter(max(p, 1e-3), u, marker=mk, s=32, color=COL.get(m, GRAY),
               edgecolor=INK, lw=0.4, zorder=4)
    a1.annotate(NAME[m].split(" ", 1)[0], (max(p, 1e-3), u), xytext=(4, -3),
                textcoords="offset points", fontsize=7)
    d5.append(["fixed", m, "", p, u])
a1.set_xscale("log")
a1.set_xlim(2e-3, 3)
a1.set_xlabel("Attacker top-1 success $P_1$ (log, lower is better)")
a1.set_ylabel("Utility $U$ (higher is better)")
a1.set_title("(a) Privacy-utility frontier (budget sweeps)", fontsize=8.5)
a1.annotate("better", xy=(0.0016, 0.99), xytext=(0.012, 0.9), fontsize=7.5, color=GRAY,
            arrowprops=dict(arrowstyle="->", color=GRAY))
levels = ["0.02", "0.05", "0.1", "0.2"]
alt = {r["Method"].split()[0]: r for r in rows(p11 / "tables/t11_3_matched_privacy_alternatives.csv")}
COL.update({"B11": "#1f4e8c", "B12": "#9b59b6", "B13": "#7f8c8d"})
MK.update({"B11": "P", "B12": "v", "B13": "X"})
NAME.update({"B11": "B11 CTI-SAFE simulatable", "B12": "B12 CAMP-style",
             "B13": "B13 PlanTwin-style"})
for m in ("B6", "B12", "B5", "B13", "B11", "B8"):
    vals = [float(alt[m][f"U at P@1<={lv}"]) for lv in levels]
    a2.plot(range(4), vals, color=COL[m], marker=MK[m], ms=8 if m == "B8" else 5,
            lw=2.2 if m in ("B8", "B11") else 1.2, ls="--" if m == "B11" else "-",
            label=NAME[m])
    d5 += [["matched", m, lv, "", v] for lv, v in zip(levels, vals)]
a2.set_xticks(range(4), [f"$\\leq${lv}" for lv in levels])
a2.set_xlabel("Privacy level: attacker $P_1$")
a2.set_ylim(0.73, 0.89)
a2.set_ylabel("Best utility at that privacy")
a2.set_title("(b) Utility at matched privacy", fontsize=8.5)
hd, lb = a2.get_legend_handles_labels()
order = [lb.index(n) for n in (NAME["B8"], NAME["B11"], NAME["B13"], NAME["B12"], NAME["B5"],
                               NAME["B6"])]
fig.legend([hd[i] for i in order], [lb[i] for i in order], fontsize=6.8, frameon=False,
           loc="lower center", ncols=3, columnspacing=1.2, handlelength=1.8)
fig.tight_layout(w_pad=1.0, rect=(0, 0.13, 1, 1))
save(fig, "fig5_tradeoff", ["part", "method", "budget_or_level", "p_at_1", "utility"], d5)

# ---------- Fig. 7: ablation ----------
ab = rows(run / "tables/t9_5_ablation.csv")
lab = {"CTI-SAFE (B8)": "CTI-SAFE (full)", "- history (E1, same budget)": "$-$ history",
       "- task conditioning": "$-$ task conditioning",
       "- cumulative budget (marginal cap only)": "$-$ cumulative budget",
       "- attack-based estimator (E2)": "$-$ attack-based estimator",
       "- hard identifier rule": "$-$ hard identifier rule"}
ab = sorted(ab, key=lambda r: float(r["P@1"]))
fig, (a1, a2) = plt.subplots(1, 2, figsize=(5.0, 2.35), sharey=True,
                             gridspec_kw={"width_ratios": [1.3, 1]})
ys = range(len(ab))
names = [lab[r["Variant"]] for r in ab]
p1 = [float(r["P@1"]) for r in ab]
ident = [100 * float(r["Victim identified (A4)"]) for r in ab]
util = [float(r["Utility"]) for r in ab]
cols = [BLUE if r["Variant"].startswith("CTI") else ORANGE for r in ab]
a1.barh(list(ys), p1, color=cols, height=0.62)
for y, v, i in zip(ys, p1, ident):
    a1.text(v + 0.01, y, f"{v:.2f}" + (f"  ({i:.0f}% identified)" if i >= 1 else ""),
            va="center", fontsize=6.5)
a1.set_yticks(list(ys), names, fontsize=7.5)
a1.set_xlim(0, 1.12)
a1.set_xlabel("Attacker $P_1$ (lower is better)")
a2.barh(list(ys), util, color=cols, height=0.62)
for y, v in zip(ys, util):
    a2.text(v + 0.005, y, f"{v:.3f}", va="center", fontsize=6.5)
a2.set_xlim(0.75, 1.0)
a2.set_xlabel("Utility $U$")
a1.invert_yaxis()
fig.tight_layout(w_pad=0.5)
save(fig, "fig7_ablation", ["variant", "p_at_1", "identified_pct", "utility"],
     zip(names, p1, ident, util))
# ---------- Fig. 8: attackers that do not share the estimator's logic ----------
att = rows(p11 / "tables/t11_1_independent_attackers.csv")
mrows = ["B3 Pseudonymization", "B6 Task-aware, no history", "B8 CTI-SAFE (B=0.7)",
         "B8 CTI-SAFE, margin (B=0.5)", "B8 CTI-SAFE, margin (B=0.4)",
         "B8 CTI-SAFE, prior-aware E3 (B=0.7)", "B11 Simulatable CTI-SAFE (B=0.7)"]
mlab = ["B3 Pseudonymization", "B6 Task-aware, no history", "CTI-SAFE  B=0.7",
        "CTI-SAFE  B=0.5 (margin)", "CTI-SAFE  B=0.4 (margin)", "CTI-SAFE  prior-aware E3",
        "CTI-SAFE  simulatable (B11)"]
acols = ["A3 linkage (reference)", "A9 white-box minimality", "A7 lexical, own extractor",
         "A6 Bayesian + breach prior", "A8 side info, 1 attribute", "A8 side info, 2 attributes"]
alab = ["A3 linkage\n(modelled)", "A9 white-box\nminimality", "A7 lexical,\nown extractor",
        "A6 Bayesian,\nbreach prior", "A8 +1 true\nattribute", "A8 +2 true\nattributes"]
val = {(r["Method"], r["Attacker"]): r for r in att}
util = {r["Method"]: float(r["Utility"]) for r in att}
grid = [[float(val[(m, a)]["P@1"]) if (m, a) in val else float("nan") for a in acols]
        for m in mrows]
import numpy as np  # noqa: E402
fig, ax = plt.subplots(figsize=(7.0, 2.9))
g = np.array(grid)
im = ax.imshow(g, cmap="Oranges", vmin=0, vmax=0.55, aspect="auto")
d8 = []
for i, m in enumerate(mrows):
    for j, a in enumerate(acols):
        v = g[i, j]
        if np.isnan(v):
            ax.text(j, i, "n/a", ha="center", va="center", fontsize=7, color=GRAY)
            continue
        idf = float(val[(m, a)]["Identified"])
        ax.text(j, i, f"{v:.2f}" + (f"\n{idf * 100:.0f}% id." if idf > 0 else ""),
                ha="center", va="center", fontsize=6.8, color="white" if v > 0.33 else INK)
        d8.append([m, a, v, idf])
ax.set_xticks(range(len(acols)), alab, fontsize=6.8)
ax.set_yticks(range(len(mrows)), [f"{lab}  (U={util[m]:.3f})" for lab, m in zip(mlab, mrows)],
              fontsize=7)
ax.tick_params(length=0)
for y in (1.5, 4.5):
    ax.axhline(y, color="white", lw=2)
cb = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.01)
cb.set_label("Attacker $P_1$", fontsize=7)
cb.ax.tick_params(labelsize=6.5)
fig.tight_layout()
save(fig, "fig8_attackers", ["method", "attacker", "p_at_1", "identified"], d8)
print("figures written to", out)
