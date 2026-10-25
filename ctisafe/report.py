"""Paper-ready tables, figures and metrics for every phase.

Every run writes into its run folder:
  tables/<name>.csv | .md | .tex   (data, quick view, LaTeX booktabs for the paper)
  figures/<name>.pdf | .png        (vector for the paper, raster for a quick look)
  figures/<name>.csv               (the exact values plotted in that figure)
  metrics.json                     (headline numbers, one section per phase)
  report.md                        (index of every table and figure with its caption)

Style rules (applied to all figures): one fixed colour per entity in every figure, at
most three colours in scatter plots, line style + marker as a second cue so figures
survive grayscale printing, recessive grid, one y-axis, and a data table for each figure.
"""

from __future__ import annotations

import csv
import json
import statistics
from collections import Counter
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")  # no screen needed
import matplotlib.patches  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import matplotlib.ticker  # noqa: E402
import numpy as np  # noqa: E402

# ---------- Style ----------

PALETTE = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100"]  # validated categorical order
GRAY, INK, MUTED = "#b8b7b2", "#0b0b0b", "#52514e"
BLUE_RAMP = ["#cde2fb", "#86b6ef", "#3987e5", "#1c5cab", "#0d366b"]  # sequential (light->dark)
# Fixed colour, line style and marker per entity, identical in every figure.
SPLIT_STYLE = {"train": (PALETTE[0], "-", "o"), "dev": (PALETTE[1], "--", "s"),
               "test": (PALETTE[2], ":", "^")}
SEQ_STYLE = {"high": (PALETTE[1], "-", "o"), "moderate": (PALETTE[0], "--", "s"),
             "low": (PALETTE[2], ":", "^")}
DATASET = {"name": "SMAH-CTI"}  # set by the pipeline from pipeline.dataset
ENTITY_COLOR = {"Action": PALETTE[0], "Infrastructure_Indicator": PALETTE[1],
                "MalwareTool": PALETTE[2], "ThreatActor": PALETTE[3]}
TACTIC_NAMES = {
    "TA0043": "Reconnaissance", "TA0042": "Resource Development", "TA0001": "Initial Access",
    "TA0002": "Execution", "TA0003": "Persistence", "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion", "TA0006": "Credential Access", "TA0007": "Discovery",
    "TA0008": "Lateral Movement", "TA0009": "Collection", "TA0011": "Command and Control",
    "TA0010": "Exfiltration", "TA0040": "Impact",
}


def _style() -> None:
    plt.rcParams.update({
        "figure.dpi": 150, "savefig.dpi": 300, "savefig.bbox": "tight",
        "font.size": 9, "axes.titlesize": 10, "axes.labelsize": 9,
        "axes.edgecolor": MUTED, "axes.labelcolor": INK, "text.color": INK,
        "xtick.color": MUTED, "ytick.color": MUTED,
        "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "grid.color": "#e6e5e1", "grid.linewidth": 0.6,
        "axes.axisbelow": True, "legend.frameon": False, "lines.linewidth": 2,
        "lines.markersize": 5, "pdf.fonttype": 42,  # editable text in the PDF
    })


# ---------- Writers ----------


def _tex_escape(s: Any) -> str:
    s = str(s)
    for a, b in (("\\", r"\textbackslash{}"), ("&", r"\&"), ("%", r"\%"), ("_", r"\_"),
                 ("#", r"\#"), ("$", r"\$"), ("{", r"\{"), ("}", r"\}")):
        s = s.replace(a, b)
    return s


def _fmt(v: Any) -> str:
    if isinstance(v, float):
        return f"{v:.2f}" if abs(v) < 100 else f"{v:,.1f}"
    if isinstance(v, int) and not isinstance(v, bool):
        return f"{v:,}"
    return str(v)


class Reporter:
    """Collects the tables, figures and metrics of one run."""

    def __init__(self, run_dir: Path) -> None:
        self.run_dir = Path(run_dir)
        (self.run_dir / "tables").mkdir(parents=True, exist_ok=True)
        (self.run_dir / "figures").mkdir(parents=True, exist_ok=True)
        self.index: list[str] = []
        _style()

    def table(self, name: str, rows: list[dict[str, Any]], caption: str) -> None:
        cols = list(rows[0])
        base = self.run_dir / "tables" / name
        with base.with_suffix(".csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)
        md = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
        md += ["| " + " | ".join(_fmt(r[c]) for c in cols) + " |" for r in rows]
        base.with_suffix(".md").write_text(f"**{caption}**\n\n" + "\n".join(md) + "\n",
                                           encoding="utf-8")
        align = "".join("r" if isinstance(rows[0][c], int | float) else "l" for c in cols)
        tex = [r"\begin{table}[t]", r"\centering", rf"\caption{{{_tex_escape(caption)}}}",
               rf"\label{{tab:{name}}}", rf"\begin{{tabular}}{{{align}}}", r"\toprule",
               " & ".join(_tex_escape(c) for c in cols) + r" \\", r"\midrule"]
        tex += [" & ".join(_tex_escape(_fmt(r[c])) for c in cols) + r" \\" for r in rows]
        tex += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
        base.with_suffix(".tex").write_text("\n".join(tex) + "\n", encoding="utf-8")
        self.index.append(f"- **Table `{name}`** — {caption}")

    def figure(self, name: str, fig: plt.Figure, caption: str,
               data: list[dict[str, Any]]) -> None:
        """Save the figure AND the exact values it plots (figures/<name>.csv), so every
        bar, point and line can be traced back to computed data."""
        base = self.run_dir / "figures" / name
        fig.savefig(base.with_suffix(".pdf"), metadata={"Creator": "ctisafe/report.py"})
        fig.savefig(base.with_suffix(".png"))
        plt.close(fig)
        with base.with_suffix(".csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0]))
            w.writeheader()
            w.writerows(data)
        self.index.append(f"- **Figure `{name}`** — {caption} (plotted data: "
                          f"`figures/{name}.csv`)")

    def metrics(self, section: str, values: dict[str, Any]) -> None:
        path = self.run_dir / "metrics.json"
        data = json.loads(path.read_text("utf-8")) if path.exists() else {}
        data[section] = values
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def close(self, title: str) -> None:
        path = self.run_dir / "report.md"
        old = path.read_text("utf-8") if path.exists() else ""
        path.write_text(old + f"## {title}\n\n" + "\n".join(self.index) + "\n\n",
                        encoding="utf-8")



# ---------- Phase 1: dataset ----------


def phase1(reports, prof: dict[str, Any], pilot: dict[str, list[str]], run_dir: Path) -> None:
    rep = Reporter(run_dir)
    splits = ("train", "dev", "test")

    # T1.1 dataset statistics per split
    rows = []
    for s, r in prof["by_split"].items():
        rows.append({"Split": s, "Reports": r["reports"], "Sentences": r["sentences"],
                     "Relevant": r["relevant"],
                     "Relevant (%)": round(100 * r["relevant"] / r["sentences"], 1),
                     "Entities": r["entities"], "With technique": r["labelled_with_technique"]})
    rep.table("t1_1_dataset_statistics", rows,
              f"{DATASET['name']} statistics per report-level split.")

    # T1.2 + F1.1 entity types per split
    ent = {s: Counter(e.type for r in reports if r.split == s for e in r.entities)
           for s in splits}
    types = list(ENTITY_COLOR)
    rep.table("t1_2_entity_types", [
        {"Entity type": t, **{s: ent[s][t] for s in splits},
         "Total": sum(ent[s][t] for s in splits),
         "Share (%)": round(100 * sum(ent[s][t] for s in splits)
                            / sum(sum(ent[s].values()) for s in splits), 1)} for t in types],
        "Entity annotations by type and split.")
    fig, ax = plt.subplots(figsize=(6, 3))
    x, w = np.arange(len(types)), 0.26
    for i, s in enumerate(splits):
        share = [100 * ent[s][t] / sum(ent[s].values()) for t in types]
        ax.bar(x + (i - 1) * w, share, w - 0.02, color=SPLIT_STYLE[s][0], label=s)
    ax.set_xticks(x, [t.replace("_", "\n") for t in types])
    ax.set_ylabel("Share of entities (%)")
    ax.legend(ncols=3, loc="upper right")
    ax.set_title("Entity-type mix is consistent across splits")
    rep.figure("f1_1_entity_types_by_split", fig,
               "Share of each entity type per split (grouped bar).",
               [{"entity_type": t, "split": s, "entities": ent[s][t],
                 "share_pct": round(100 * ent[s][t] / sum(ent[s].values()), 3)}
                for t in types for s in splits])

    # F1.2 tactic distribution
    tac = Counter(t for r in reports for t in r.tactics)
    items = sorted(tac.items(), key=lambda kv: kv[1])
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.barh([TACTIC_NAMES.get(k, k) for k, _ in items], [v for _, v in items],
            color=PALETTE[0], height=0.7)
    for i, (_, v) in enumerate(items):
        ax.text(v, i, f" {v}", va="center", fontsize=7.5, color=INK)
    ax.set_xlabel("Sentences labelled with the tactic")
    ax.grid(axis="y", visible=False)
    ax.set_title(f"ATT&CK tactic coverage in {DATASET['name']}")
    rep.figure("f1_2_tactic_distribution", fig, "Sentences per ATT&CK tactic (horizontal bar).",
               [{"tactic_id": k, "tactic": TACTIC_NAMES.get(k, k), "sentences": v}
                for k, v in items])
    rep.table("t1_3_tactics", [{"Tactic ID": k, "Tactic": TACTIC_NAMES.get(k, k),
                                "Sentences": v} for k, v in sorted(tac.items(),
                                                                   key=lambda kv: -kv[1])],
              "Sentences per ATT&CK tactic.")

    # F1.3 technique long tail (log-log rank-frequency)
    freq = sorted(Counter(t for r in reports for t in r.techniques).values(), reverse=True)
    fig, ax = plt.subplots(figsize=(5, 3))
    ax.loglog(range(1, len(freq) + 1), freq, color=PALETTE[0], marker="o", markersize=2.5,
              linewidth=1.2)
    rare = sum(f < 5 for f in freq)
    ax.axhline(5, color=GRAY, linestyle="--", linewidth=1)
    ax.text(1.2, 5.4, f"{rare} of {len(freq)} techniques have < 5 examples", fontsize=8,
            color=MUTED)
    ax.set_xlabel("Technique rank")
    ax.set_ylabel("Labelled sentences")
    ax.set_title("Technique labels follow a long tail")
    rep.figure("f1_3_technique_long_tail", fig,
               "Rank-frequency of ATT&CK technique labels (log-log); motivates macro-F1.",
               [{"rank": i + 1, "labelled_sentences": f} for i, f in enumerate(freq)])

    # T1.4 top techniques per split
    tech = {s: Counter(t for r in reports if r.split == s for t in r.techniques) for s in splits}
    total = Counter(t for r in reports for t in r.techniques)
    rep.table("t1_4_top_techniques", [
        {"Rank": i + 1, "Technique": t, **{s: tech[s][t] for s in splits}, "Total": c}
        for i, (t, c) in enumerate(total.most_common(15))],
        "The 15 most frequent ATT&CK techniques by split.")

    # F1.4 sentence length histogram
    rel = [len(r.text.split()) for r in reports if r.relevant]
    non = [len(r.text.split()) for r in reports if not r.relevant]
    fig, ax = plt.subplots(figsize=(5, 3))
    bins = np.arange(0, 81, 4)
    ax.hist(non, bins=bins, histtype="step", color=PALETTE[0], linewidth=2, linestyle="--",
            label=f"Non-relevant (median {statistics.median(non):.0f})")
    ax.hist(rel, bins=bins, histtype="step", color=PALETTE[1], linewidth=2,
            label=f"Relevant (median {statistics.median(rel):.0f})")
    ax.set_xlabel("Sentence length (tokens)")
    ax.set_ylabel("Sentences")
    ax.legend()
    ax.set_title("Relevant sentences are slightly longer")
    h_rel, _ = np.histogram(rel, bins=bins)
    h_non, _ = np.histogram(non, bins=bins)
    rep.figure("f1_4_sentence_length", fig, "Sentence length distribution by relevance.",
               [{"tokens_from": int(bins[i]), "tokens_to": int(bins[i + 1]),
                 "relevant": int(h_rel[i]), "non_relevant": int(h_non[i])}
                for i in range(len(bins) - 1)])

    # T1.5 + F1.5 per source collection
    by_src: dict[str, list] = {}
    for r in reports:
        by_src.setdefault(r.source, []).append(r)
    rows = [{"Source": s, "Reports": len({r.report_id for r in rs}), "Sentences": len(rs),
             "Relevant": sum(r.relevant for r in rs),
             "Relevant (%)": round(100 * sum(r.relevant for r in rs) / len(rs), 1),
             "Entities": sum(len(r.entities) for r in rs)}
            for s, rs in sorted(by_src.items(), key=lambda kv: -len(kv[1]))]
    rep.table("t1_5_sources", rows, "Statistics per source collection.")
    fig, ax = plt.subplots(figsize=(6, 2.6))
    names = [r["Source"] for r in rows][::-1]
    relv = [r["Relevant"] for r in rows][::-1]
    nonr = [r["Sentences"] - r["Relevant"] for r in rows][::-1]
    ax.barh(names, relv, color=PALETTE[1], height=0.6, label="Relevant")
    ax.barh(names, nonr, left=[v + 15 for v in relv], color=PALETTE[0], height=0.6,
            label="Non-relevant")  # small gap between the two segments
    ax.set_xlabel("Sentences")
    ax.grid(axis="y", visible=False)
    ax.legend(ncols=2, loc="lower right")
    ax.set_title("Relevance by source collection")
    rep.figure("f1_5_sources", fig, "Relevant vs non-relevant sentences per source (stacked bar).",
               [{"source": r["Source"], "relevant": r["Relevant"],
                 "non_relevant": r["Sentences"] - r["Relevant"]} for r in rows])

    # F1.6 entities per report, pilot highlighted
    per_rep = Counter()
    for r in reports:
        per_rep[r.report_id] += len(r.entities)
    chosen = set(pilot["train"]) | set(pilot["dev"])
    order = sorted(per_rep, key=lambda d: -per_rep[d])
    fig, ax = plt.subplots(figsize=(6.5, 2.8))
    ax.bar(range(len(order)), [per_rep[d] for d in order], width=0.8,
           color=[PALETTE[1] if d in chosen else GRAY for d in order])
    ax.set_xlabel("Reports, sorted by number of entities")
    ax.set_ylabel("Entities")
    ax.set_xticks([])
    ax.legend(handles=[matplotlib.patches.Patch(color=PALETTE[1],
                                                label=f"Pilot report ({len(chosen)})"),
                       matplotlib.patches.Patch(color=GRAY, label="Other report")])
    ax.set_title("Pilot reports are drawn from the entity-rich end")
    rep.figure("f1_6_entities_per_report", fig,
               "Entities per report with the pilot reports highlighted.",
               [{"report": d, "entities": per_rep[d], "pilot": d in chosen} for d in order])
    rep.table("t1_6_pilot_reports", [
        {"Report": d, "Split": "train" if d in pilot["train"] else "dev",
         "Entities": per_rep[d],
         "Sentences": sum(1 for r in reports if r.report_id == d)} for d in sorted(chosen)],
        "Reports selected for the pilot benchmark.")

    # F1.7 labels per relevant sentence
    k = Counter(min(len(r.techniques), 3) for r in reports if r.relevant)
    labels = ["0 (tactic only)", "1", "2", "3+"]
    fig, ax = plt.subplots(figsize=(4.5, 2.8))
    vals = [k[i] for i in range(4)]
    ax.bar(labels, vals, color=PALETTE[0], width=0.6)
    for i, v in enumerate(vals):
        ax.text(i, v, f"{v:,}", ha="center", va="bottom", fontsize=8)
    ax.set_xlabel("Techniques per relevant sentence")
    ax.set_ylabel("Sentences")
    ax.grid(axis="x", visible=False)
    ax.set_title("Most sentences carry a single technique")
    rep.figure("f1_7_labels_per_sentence", fig, "Number of technique labels per relevant sentence.",
               [{"techniques_per_sentence": lab, "sentences": v}
                for lab, v in zip(labels, vals, strict=True)])

    # T1.7 ATT&CK validity
    if "attack_check" in prof:
        a = prof["attack_check"]
        rep.table("t1_7_attack_validity", [
            {"Label": kind, "Used": a[kind]["used"], "Active": a[kind]["active"],
             "Revoked": len(a[kind]["revoked"]), "Deprecated": len(a[kind]["deprecated"]),
             "Unknown": len(a[kind]["unknown"])} for kind in ("tactics", "techniques")],
            f"Validity of {DATASET['name']} labels against ATT&CK v20.0 (Enterprise, ICS, Mobile).")

    rep.metrics("phase1_dataset", {
        "reports": prof["by_split"]["total"]["reports"],
        "sentences": prof["by_split"]["total"]["sentences"],
        "relevant": prof["by_split"]["total"]["relevant"],
        "entities": prof["by_split"]["total"]["entities"],
        "distinct_techniques": prof["distinct_techniques"],
        "rare_techniques_lt5": prof["rare_techniques_lt5"],
        "pilot_reports": len(chosen),
        **({"attack_unknown_techniques": len(prof["attack_check"]["techniques"]["unknown"]),
            "attack_revoked_techniques": len(prof["attack_check"]["techniques"]["revoked"])}
           if "attack_check" in prof else {}),
    })
    rep.close("Phase 1 — Dataset")


# ---------- Phase 2: benchmark ----------


def phase2(orgs, incidents, queries, gold, schedules: dict, quasi_fields: tuple,
           params: dict[str, Any], run_dir: Path) -> None:
    rep = Reporter(run_dir)
    types = ("high", "moderate", "low")
    prefixes = list(range(1, 11))

    def rows_of(view, t=None, p=None):
        return [g for g in gold if g["view"] == view and (t is None or g["sequence_type"] == t)
                and (p is None or g["prefix"] == p)]

    # T2.1 benchmark statistics
    rows = []
    for s in ("train", "dev", "test"):
        inc = [i for i in incidents if i.split == s]
        if inc:
            qs = [q for q in queries if q.split == s]
            rows.append({"Split": s, "Incidents": len(inc),
                         "Sequences": len({q.sequence_id for q in qs}), "Queries": len(qs),
                         "Protected targets": 8 * len(inc)})
    rows.append({"Split": "total", "Incidents": len(incidents),
                 "Sequences": len({q.sequence_id for q in queries}), "Queries": len(queries),
                 "Protected targets": 8 * len(incidents)})
    rep.table("t2_1_benchmark_statistics", rows, "Synthetic sequential-disclosure benchmark.")

    # T2.2 + F2.1 re-identification rate by prefix
    rate = {(v, t): [sum(g["recovered"]["victim_org"] for g in rows_of(v, t, p))
                     / max(len(rows_of(v, t, p)), 1) for p in prefixes]
            for v in ("raw", "identifier_sanitized") for t in types}
    rep.table("t2_2_reidentification_by_prefix", [
        {"View": v.replace("_", "-"), "Sequence": t,
         **{f"Q{p}": round(rate[(v, t)][p - 1], 2) for p in prefixes}}
        for v in ("identifier_sanitized", "raw") for t in types],
        "Victim re-identification rate after each release.")
    fig, ax = plt.subplots(figsize=(5.5, 3.2))
    for t in types:
        c, ls, mk = SEQ_STYLE[t]
        y = rate[("identifier_sanitized", t)]
        ax.plot(prefixes, y, color=c, linestyle=ls, marker=mk, label=f"{t} risk")
    if not any(rate[("identifier_sanitized", t)][-1] for t in ("moderate", "low")):
        ax.text(10, 0.06, "moderate and low stay at 0", ha="right", fontsize=8, color=MUTED)
    ax.set_xticks(prefixes, [f"Q{p}" for p in prefixes])
    ax.set_ylim(-0.05, 1.08)
    ax.set_xlabel("Number of releases")
    ax.set_ylabel("Victim re-identification rate")
    ax.legend(loc="center left")
    ax.set_title("Per-query sanitization fails once clues accumulate")
    rep.figure("f2_1_reidentification_by_prefix", fig,
               "Victim re-identification after each release under per-query "
               "(identifier) sanitization (line).",
               [{"sequence_type": t, "releases": p,
                 "reidentification_rate": round(rate[("identifier_sanitized", t)][p - 1], 4),
                 "sequences": len(rows_of("identifier_sanitized", t, p))}
                for t in types for p in prefixes])

    # T2.3 + F2.2 anonymity set size (median + IQR band, log scale)
    fig, ax = plt.subplots(figsize=(5.5, 3.2))
    summary, band_rows = [], []
    for t in types:
        c, ls, mk = SEQ_STYLE[t]
        k = [[g["candidate_orgs"] for g in rows_of("identifier_sanitized", t, p)]
             for p in prefixes]
        med = [statistics.median(v) for v in k]
        lo = [np.percentile(v, 25) for v in k]
        hi = [np.percentile(v, 75) for v in k]
        band_rows += [{"sequence_type": t, "releases": p, "median": med[p - 1],
                       "q25": lo[p - 1], "q75": hi[p - 1]} for p in prefixes]
        ax.fill_between(prefixes, lo, hi, color=c, alpha=0.15, linewidth=0)
        ax.plot(prefixes, med, color=c, linestyle=ls, marker=mk, label=f"{t} risk")
        for v in ("raw", "identifier_sanitized"):
            final = [g["candidate_orgs"] for g in rows_of(v, t, 10)]
            summary.append({"View": v.replace("_", "-"), "Sequence": t, "Min": min(final),
                            "Median": statistics.median(final), "Max": max(final),
                            "Unique (k=1)": sum(f == 1 for f in final)})
    ax.set_yscale("log")
    ax.axhline(1, color=GRAY, linestyle="--", linewidth=1)
    ax.text(10, 1.15, "k = 1: victim identified", ha="right", fontsize=8, color=MUTED)
    ax.set_xticks(prefixes, [f"Q{p}" for p in prefixes])
    ax.set_xlabel("Number of releases")
    ax.set_ylabel("Candidate organisations (log)")
    ax.legend(loc="lower left", bbox_to_anchor=(0, 0.12))
    ax.set_title("The anonymity set shrinks with every clue")
    rep.figure("f2_2_anonymity_set_by_prefix", fig,
               "Median candidate-set size after each release; band = interquartile range.",
               band_rows)
    rep.table("t2_3_final_anonymity_set", summary,
              "Candidate-set size after the last release (Q10).")

    # F2.3 first re-identification position
    first = []
    for seq in sorted({g["sequence_id"] for g in rows_of("identifier_sanitized", "high")}):
        hits = [g["prefix"] for g in rows_of("identifier_sanitized", "high")
                if g["sequence_id"] == seq and g["recovered"]["victim_org"]]
        first.append(min(hits) if hits else None)
    cnt = Counter(f for f in first if f)
    fig, ax = plt.subplots(figsize=(4.5, 2.8))
    vals = [cnt.get(p, 0) for p in prefixes]
    ax.bar([f"Q{p}" for p in prefixes], vals, color=PALETTE[1], width=0.6)
    for i, v in enumerate(vals):
        if v:
            ax.text(i, v, str(v), ha="center", va="bottom", fontsize=8)
    ax.set_xlabel("Release at which the victim is first identified")
    ax.set_ylabel("High-risk sequences")
    ax.yaxis.set_major_locator(matplotlib.ticker.MaxNLocator(integer=True))
    ax.grid(axis="x", visible=False)
    ax.set_title("Re-identification needs several releases")
    rep.figure("f2_3_first_reidentification", fig,
               "Release at which each high-risk sequence first re-identifies the victim.",
               [{"release": p, "high_risk_sequences": cnt.get(p, 0)} for p in prefixes])

    # F2.4 clue schedule heatmaps (small multiples)
    fields = list(quasi_fields)
    fig, axes = plt.subplots(1, 3, figsize=(8, 2.6), sharey=True)
    # absent, relative, coarse, generalised, exact: evenly spaced steps of one blue ramp
    cmap = matplotlib.colors.ListedColormap(["#ffffff", "#cde2fb", "#86b6ef", "#3987e5",
                                             "#0d366b"])
    for ax, t in zip(axes, types, strict=True):
        grid = np.zeros((len(fields), 10))
        for p, fl in schedules[t].items():
            for f, lv in fl.items():
                grid[fields.index(f), p - 1] = 4 - lv  # exact = darkest
        ax.imshow(grid, cmap=cmap, vmin=0, vmax=4, aspect="auto")
        ax.set_xticks(range(10), [str(p) for p in prefixes], fontsize=7)
        ax.set_yticks(range(len(fields)), [f.replace("_", " ") for f in fields])
        ax.set_title(f"{t} risk")
        ax.grid(False)
        ax.set_xticks(np.arange(-0.5, 10, 1), minor=True)
        ax.set_yticks(np.arange(-0.5, len(fields), 1), minor=True)
        ax.grid(which="minor", color="#e6e5e1", linewidth=1)
        ax.tick_params(which="minor", length=0)
    fig.supxlabel("Query position", fontsize=9, y=-0.02)
    handles = [matplotlib.patches.Patch(color=cmap(4 - lv), label=lab) for lv, lab in
               ((0, "exact"), (1, "generalised"), (2, "coarse"), (3, "relative only"))]
    fig.legend(handles=handles, ncols=4, loc="lower center", bbox_to_anchor=(0.5, -0.32),
               title="Precision of the clue in the raw query", title_fontsize=8)
    fig.suptitle("Which quasi-identifier each query reveals, and how precisely", y=1.04)
    rep.figure("f2_4_clue_schedule", fig,
               "Quasi-identifier schedule per sequence type (heatmap, darker = more precise).",
               [{"sequence_type": t, "query_position": p, "field": f, "level": lv}
                for t in types for p, fl in sorted(schedules[t].items())
                for f, lv in fl.items()])

    # F2.5 clues released vs anonymity set (scatter)
    by_pos = {}
    for q in queries:
        by_pos.setdefault(q.sequence_id, {})[q.position] = q
    rng = np.random.default_rng(0)
    scatter_rows = []
    fig, ax = plt.subplots(figsize=(5.5, 3.4))
    for t in types:
        c, _, mk = SEQ_STYLE[t]
        xs, ys = [], []
        for g in rows_of("identifier_sanitized", t):
            qs = by_pos[g["sequence_id"]]
            seen = {(f, qs[p].fields[f]) for p in range(1, g["prefix"] + 1)
                    for f in qs[p].fields if f in quasi_fields and qs[p].fields[f] < 3}
            n_clues = len({f for f, _ in seen})
            xs.append(n_clues + rng.uniform(-0.18, 0.18))  # jitter is visual only
            ys.append(g["candidate_orgs"])
            scatter_rows.append({"sequence_id": g["sequence_id"], "sequence_type": t,
                                 "releases": g["prefix"], "informative_clues": n_clues,
                                 "candidate_orgs": g["candidate_orgs"]})
        ax.scatter(xs, ys, s=14, color=c, marker=mk, alpha=0.55, edgecolors="white",
                   linewidths=0.4, label=f"{t} risk")
    ax.set_yscale("log")
    ax.axhline(1, color=GRAY, linestyle="--", linewidth=1)
    ax.set_xlabel("Distinct informative quasi-identifiers released (jittered)")
    ax.set_ylabel("Candidate organisations (log)")
    ax.legend(loc="upper right")
    ax.set_title("Precise clues combine; coarse ones keep a crowd")
    rep.figure("f2_5_clues_vs_anonymity", fig,
               "Quasi-identifiers released vs candidate-set size, every prefix (scatter; "
               "horizontal jitter is visual only, the CSV has exact values).", scatter_rows)

    # T2.4 + F2.6 which targets leak by Q10, raw vs sanitized
    targets = list(gold[0]["recovered"])
    leak = {v: {tg: sum(g["recovered"][tg] for g in rows_of(v, None, 10))
                / len(rows_of(v, None, 10)) for tg in targets}
            for v in ("raw", "identifier_sanitized")}
    rep.table("t2_4_target_exposure", [
        {"Target": tg.replace("_", " "), "Raw text": round(leak["raw"][tg], 2),
         "Identifier-sanitized": round(leak["identifier_sanitized"][tg], 2)}
        for tg in targets], "Share of sequences in which each target is exposed by Q10.")
    fig, ax = plt.subplots(figsize=(6.5, 3))
    x, w = np.arange(len(targets)), 0.38
    ax.bar(x - w / 2, [leak["raw"][t] for t in targets], w - 0.02, color=PALETTE[0],
           label="Raw text")
    ax.bar(x + w / 2, [leak["identifier_sanitized"][t] for t in targets], w - 0.02,
           color=PALETTE[1], label="Identifier-sanitized")
    ax.set_xticks(x, [t.replace("_", "\n") for t in targets], fontsize=7.5)
    ax.set_ylabel("Sequences exposed by Q10")
    ax.set_ylim(0, 1.25)
    ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.grid(axis="x", visible=False)
    ax.legend(ncols=2, loc="upper right")
    ax.set_title("Sanitizing identifiers still leaves the victim exposed")
    rep.figure("f2_6_target_exposure", fig,
               "Exposure of each protected target by the final release, raw vs "
               "identifier-sanitized (grouped bar).",
               [{"target": t, "raw_text": round(leak["raw"][t], 4),
                 "identifier_sanitized": round(leak["identifier_sanitized"][t], 4)}
                for t in targets])

    # T2.5 query design
    one = sorted({q.sequence_id for q in queries})[0].rsplit("-", 1)[0]
    design = []
    for p in prefixes:
        qh = by_pos[f"{one}-high"][p]
        design.append({"Q": p, "Task": qh.task.value.replace("_", " "),
                       "Identifiers": ", ".join(f for f in qh.fields if f not in quasi_fields)
                       or "-",
                       "High": ", ".join(f"{f}@{lv}" for f, lv in
                                         schedules["high"].get(p, {}).items()) or "-",
                       "Moderate": ", ".join(f"{f}@{lv}" for f, lv in
                                             schedules["moderate"].get(p, {}).items()) or "-",
                       "Low": ", ".join(f"{f}@{lv}" for f, lv in
                                        schedules["low"].get(p, {}).items()) or "-"})
    rep.table("t2_5_query_design", design,
              "Query tasks, the identifiers each contains, and the quasi-identifiers "
              "(field@level) per sequence type.")

    # T2.6 + F2.7 universe composition
    sectors = sorted({o.sector for o in orgs})
    countries = sorted({o.country for o in orgs})
    grid = np.array([[sum(o.sector == s and o.country == c for o in orgs) for c in countries]
                     for s in sectors])
    fig, ax = plt.subplots(figsize=(6, 2.6))
    seq_cmap = matplotlib.colors.LinearSegmentedColormap.from_list("blue", BLUE_RAMP)
    im = ax.imshow(grid, cmap=seq_cmap, aspect="auto")
    for i in range(len(sectors)):
        for j in range(len(countries)):
            ax.text(j, i, grid[i, j], ha="center", va="center", fontsize=8,
                    color="white" if grid[i, j] > grid.max() * 0.6 else INK)
    ax.set_xticks(range(len(countries)), countries, fontsize=7.5)
    ax.set_yticks(range(len(sectors)), sectors)
    ax.grid(False)
    fig.colorbar(im, ax=ax, label="Organisations", shrink=0.8)
    ax.set_title("Public universe: organisations by sector and country")
    rep.figure("f2_7_universe_composition", fig,
               "Fictional organisations by sector and country (heatmap).",
               [{"sector": s, "country": c, "orgs": int(grid[i, j])}
                for i, s in enumerate(sectors) for j, c in enumerate(countries)])
    rep.table("t2_6_universe", [
        {"Sector": s, **{c: int(grid[i, j]) for j, c in enumerate(countries)},
         "Total": int(grid[i].sum()),
         "With breach notice": sum(o.sector == s and bool(o.disclosure_months) for o in orgs)}
        for i, s in enumerate(sectors)], "Composition of the public universe.")

    # T2.7 design parameters
    rep.table("t2_7_design_parameters", [{"Parameter": k, "Value": v} for k, v in
                                         params.items()],
              "Benchmark generation parameters.")

    rep.metrics("phase2_benchmark", {
        "incidents": len(incidents), "sequences": len({q.sequence_id for q in queries}),
        "queries": len(queries), "orgs": len(orgs),
        **{f"reid_rate_q10_sanitized_{t}": round(rate[("identifier_sanitized", t)][-1], 3)
           for t in types},
        **{f"median_k_q10_sanitized_{t}": statistics.median(
            g["candidate_orgs"] for g in rows_of("identifier_sanitized", t, 10)) for t in types},
        "high_first_reid_median_prefix": statistics.median(f for f in first if f),
    })
    rep.close("Phase 2 — Benchmark")
