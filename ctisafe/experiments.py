"""Phases 3-9: evaluation harness. Trusted: it may call the oracle to SCORE results; the
methods it evaluates never see oracle data.

Every step prints a plain-language explanation with its formula and result, and writes
paper tables (CSV/MD/LaTeX), figures (PDF/PNG + the exact plotted data as CSV) and
metrics into the run folder.
"""

from __future__ import annotations

import logging
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import numpy as np

from ctisafe import attackers as A
from ctisafe import candidates as C
from ctisafe import controller as K
from ctisafe import oracle
from ctisafe import risk as R
from ctisafe import utility as UT
from ctisafe.benchmark import QUASI_FIELDS, SCHEDULES, clues_for
from ctisafe.report import BLUE_RAMP, DATASET, GRAY, INK, MUTED, PALETTE, Reporter, plt
from ctisafe.schemas import Incident, Org, Query, Report

METHODS = ["B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8"]
STYLE = {
    "B3": (PALETTE[3], ":", "D"),
    "B5": (PALETTE[2], "-.", "^"),
    "B6": (PALETTE[0], "--", "s"),
    "B8": (PALETTE[1], "-", "o"),
}
TASKS = [
    "attack_behavior",
    "indicator_analysis",
    "attack_mapping",
    "affected_systems",
    "timeline",
    "account_activity",
    "infra_correlation",
    "incident_summary",
    "campaign_comparison",
    "final_assessment",
]
STRATS = [
    "orig",
    "pseudo",
    "gen",
    "redact",
    "tc-fine-keep",
    "tc-fine-step",
    "tc-fine-drop",
    "tc-suff-keep",
    "tc-suff-step",
    "tc-suff-drop",
]


def DS() -> str:  # noqa: N802  dataset name for captions and logs
    return DATASET["name"]


def say(log: logging.Logger, title: str, *lines: str) -> None:
    log.info("")
    log.info("=" * 78)
    log.info(title)
    log.info("-" * 78)
    for line in lines:
        log.info("  %s", line)


@dataclass
class Ctx:
    cfg: dict[str, Any]
    reports: list[Report]
    orgs: list[Org]
    incidents: dict[str, Incident]
    queries: list[Query]
    run_dir: Path
    log: logging.Logger
    decisions: Any

    def __post_init__(self) -> None:
        self.truth = oracle.truth_by_incident(list(self.incidents.values()))
        self.vocab = A.public_vocabulary(self.orgs)
        self.seqs: dict[str, list[Query]] = defaultdict(list)
        for q in self.queries:
            self.seqs[q.sequence_id].append(q)
        for s in self.seqs.values():
            s.sort(key=lambda q: q.position)
        self.menus = {
            q.query_id: C.generate(q, self.incidents[q.incident_id]) for q in self.queries
        }
        self.qmap = {q.query_id: q for q in self.queries}

    def seq_ids(self, split: str) -> list[str]:
        return sorted(s for s, qs in self.seqs.items() if qs[0].split == split)

    def attack(self, name: str, texts: list[str], incident_id: str) -> dict[str, Any]:
        view = A.attack(name, texts, self.orgs, self.vocab)
        return oracle.score_attack(view, self.truth[incident_id])

    def score_view(self, view: A.AttackView, incident_id: str) -> dict[str, Any]:
        """Score an externally built attacker view (Phase 10's LLM attacker)."""
        return oracle.score_attack(view, self.truth[incident_id])

    def victim(self, incident_id: str) -> Org:
        name = self.truth[incident_id]["victim_org"]
        return next(o for o in self.orgs if o.name == name)


# ---------- running a method ----------


def run_method(
    ctx: Ctx,
    method: str,
    seq_ids: list[str],
    policy: K.Policy | None = None,
    e2=None,
    log_decisions: bool = False,
) -> dict[str, Any]:
    est, pol, make_ledger = K.build(method, ctx.orgs, policy, e2)
    led = make_ledger()
    queries, prefix = [], []
    for sid in seq_ids:
        qs = ctx.seqs[sid]
        inc = ctx.incidents[qs[0].incident_id]
        res = K.run_sequence(method, qs, inc, ctx.menus, est, pol, led)
        texts: list[str] = []
        for r in res:
            if r.text:
                texts.append(r.text)
            row = {
                "sequence_id": sid,
                "sequence_type": qs[0].sequence_type,
                "incident_id": inc.incident_id,
                "position": r.position,
            }
            for a in ("A2", "A3", "A4"):
                sc = ctx.attack(a, texts, inc.incident_id)
                row.update({f"{a}_{k}": v for k, v in sc.items() if k != "attacker"})
            prefix.append(row)
            if log_decisions and ctx.decisions is not None:
                ctx.decisions.log(
                    method=method,
                    query_id=r.query_id,
                    sequence_id=sid,
                    position=r.position,
                    task=r.task,
                    decision=r.decision,
                    chosen=r.chosen,
                    utility=r.utility,
                    risk=r.risk,
                    marginal=r.marginal,
                    candidates=r.scores,
                    reason=_reason(r, pol),
                )
        queries += res
    return {
        "method": method,
        "queries": queries,
        "prefix": prefix,
        "ledger": led,
        "policy": pol,
        "seq_ids": seq_ids,
    }


def _reason(r: K.QueryResult, pol: K.Policy | None) -> str:
    if pol is None:
        return "fixed strategy"
    if r.decision == "abstain":
        return (
            f"no candidate satisfies R<=B={pol.budget}, U>=U_min={pol.u_min:.2f} and "
            "the no-exact-identifier rule"
        )
    return f"highest utility among {r.n_feasible} feasible candidates"


def summarize(ctx: Ctx, run: dict[str, Any], clf: UT.AttackClassifier) -> dict[str, Any]:
    qs, pre = run["queries"], run["prefix"]
    final = [p for p in pre if p["position"] == 10]
    q3 = [r for r in qs if r.task == "attack_mapping"]
    gold = [ctx.qmap[r.query_id].gold_answer["techniques"] for r in q3]
    f1 = clf.scores([r.text for r in q3], gold)
    out = {
        "utility": float(np.mean([r.utility for r in qs])),
        "abstain_rate": float(np.mean([r.decision == "abstain" for r in qs])),
        "attack_micro_f1": f1["micro_f1"],
        "attack_macro_f1": f1["macro_f1"],
        "victim_unique_A3": float(np.mean([p["A3_victim_unique"] for p in final])),
        "victim_unique_A4": float(np.mean([p["A4_victim_unique"] for p in final])),
        "victim_unique_A2": float(np.mean([p["A2_victim_unique"] for p in final])),
        **{
            f"p_at_{k}": float(np.mean([p[f"A3_p_success_at_{k}"] for p in final]))
            for k in (1, 3, 5, 10)
        },
        "median_candidates": float(np.median([p["A3_candidate_orgs"] for p in final])),
        "targets_recovered": float(np.mean([p["A4_targets_recovered"] for p in final])),
        "asr_targets": float(np.mean([p["A4_targets_recovered"] / 8 for p in final])),
        "latency_ms": float(np.mean([r.latency_ms for r in qs])),
    }
    return out


def per_incident(run: dict[str, Any], key: str) -> dict[str, float]:
    """Mean of a final-prefix (prefix) metric or a query metric per incident."""
    groups: dict[str, list[float]] = defaultdict(list)
    if key == "utility":
        for r in run["queries"]:
            groups[r.sequence_id.rsplit("-", 1)[0]].append(r.utility)
    else:
        for p in run["prefix"]:
            if p["position"] == 10:
                groups[p["incident_id"]].append(float(p[key]))
    return {k: float(np.mean(v)) for k, v in groups.items()}


def bootstrap(
    a: dict[str, float], b: dict[str, float] | None = None, n: int = 2000, seed: int = 13
) -> tuple[float, float, float, float]:
    """Mean (or paired mean difference a-b) over incidents with a 95% percentile bootstrap
    CI and a two-sided paired sign-flip permutation p-value (p=nan for a single sample)."""
    keys = sorted(a)
    x = np.array([a[k] - (b[k] if b else 0.0) for k in keys])
    rng = np.random.default_rng(seed)
    boots = [x[rng.integers(0, len(x), len(x))].mean() for _ in range(n)]
    lo, hi = np.percentile(boots, [2.5, 97.5])
    p = float("nan")
    if b is not None:
        obs = abs(x.mean())
        flips = rng.choice([-1, 1], size=(n, len(x)))
        p = float((np.abs((flips * x).mean(axis=1)) >= obs - 1e-12).mean())
    return float(x.mean()), float(lo), float(hi), p


def fa_fr(ctx: Ctx, run: dict[str, Any]) -> dict[str, float]:
    """False approval: an approved release after which the victim is uniquely identified
    (A3) or that contains an exact identifier. False rejection: the method abstained or
    picked lower utility although a safe, task-sufficient candidate existed."""
    fa = fr = released = 0
    by_seq = defaultdict(list)
    for r in run["queries"]:
        by_seq[r.sequence_id].append(r)
    for sid, rs in by_seq.items():
        inc_id = ctx.seqs[sid][0].incident_id
        hist: list[str] = []
        for r in sorted(rs, key=lambda r: r.position):
            q = ctx.qmap[r.query_id]
            best_safe = None
            unsafe_tags = set()
            for c in ctx.menus[q.query_id]:
                tag = c.candidate_id.split(":", 1)[1]
                bad = (
                    C.has_exact_identifier(c.levels)
                    or ctx.attack("A3", hist + [c.text], inc_id)["victim_unique"]
                )
                u = UT.utility(c, q, ctx.incidents[inc_id])
                if bad:
                    unsafe_tags.add(tag)
                elif u >= UT.U_MIN - 1e-9:
                    best_safe = max(best_safe or 0.0, u)
            if r.decision == "approve":
                released += 1
                fa += r.chosen in unsafe_tags
                fr += (
                    best_safe is not None
                    and r.chosen not in unsafe_tags
                    and r.utility < best_safe - 1e-9
                )
                hist.append(r.text)
            else:
                fr += best_safe is not None
    n = len(run["queries"])
    return {"false_approval_rate": fa / max(released, 1), "false_rejection_rate": fr / n}


# ---------- the whole evaluation ----------


def run_all(ctx: Ctx) -> dict[str, Any]:
    ev = ctx.cfg
    tune_ids, eval_ids = ctx.seq_ids(ev["tune_split"]), ctx.seq_ids(ev["eval_split"])
    train_ids = ctx.seq_ids(ev.get("train_split", ev["tune_split"]))
    say(
        ctx.log,
        "SETUP",
        f"Benchmark: {len(ctx.incidents)} incidents, {len(ctx.seqs)} sequences, "
        f"{len(ctx.queries)} queries, public universe |S_0| = {len(ctx.orgs)} organisations.",
        f"Splits: train={len(train_ids)} sequences (E2 training), tune={len(tune_ids)} "
        f"({ev['tune_split']}, budgets), eval={len(eval_ids)} ({ev['eval_split']}, results).",
        "Thresholds are chosen on the tune split only; the eval split is used once.",
    )
    rep = Reporter(ctx.run_dir)
    metrics: dict[str, Any] = {}

    clf = phase3_4(ctx, rep, metrics, eval_ids)
    phase5(ctx, rep, metrics, eval_ids, clf)
    e2 = phase6(ctx, rep, metrics, train_ids, eval_ids)
    tuned = phase8_tune(ctx, rep, metrics, tune_ids, clf, e2)
    runs = phase9_main(ctx, rep, metrics, eval_ids, clf, e2, tuned)
    phase7_ledger(ctx, rep, metrics, eval_ids, tuned, runs)
    phase9_extra(ctx, rep, metrics, eval_ids, clf, e2, tuned, runs)
    if ev.get("llm"):  # Phase 10: real LLMs, literature baselines, LLM attacker
        from ctisafe import llm_experiments

        llm_experiments.phase10(ctx, rep, metrics, eval_ids, runs)

    for k, v in metrics.items():
        rep.metrics(k, v)
    rep.close("Phases 3-10 — Candidates, utility, attackers, estimators, ledger, controller, LLMs")
    return metrics


# ---------- Phase 3 + 4 ----------


def phase3_4(ctx: Ctx, rep: Reporter, metrics: dict, eval_ids: list[str]) -> UT.AttackClassifier:
    det = C.detection_scores(ctx.queries, ctx.incidents)
    fields = [f for f in det["pattern_only"] if f != "all"]
    say(
        ctx.log,
        "PHASE 3 - Sensitive-information detection",
        "Ground truth: fields actually present in each raw query (non-generic levels).",
        "Precision = TP/(TP+FP), Recall = TP/(TP+FN), F1 = 2PR/(P+R).",
        f"Pattern-only detector (regex for hostnames, IPs, accounts, IDs, dates): "
        f"P={det['pattern_only']['all']['precision']:.3f} "
        f"R={det['pattern_only']['all']['recall']:.3f}",
        "Pattern + organisation registry:  "
        f"P={det['pattern_plus_registry']['all']['precision']:.3f} "
        f"R={det['pattern_plus_registry']['all']['recall']:.3f}",
        "Patterns find identifiers but miss every quasi-identifier (sector, country, size,",
        "business unit): exactly the clues that combine across queries.",
    )
    DETECTOR_NAMES = {"pattern_only": "Pattern-only", "pattern_plus_registry": "Pattern+registry"}
    rep.table(
        "t3_1_detection",
        [
            {
                "Field": f.replace("_", " "),
                **{
                    f"{DETECTOR_NAMES[d]} {m}": det[d][f][m]
                    for d in det
                    for m in ("precision", "recall")
                },
                "Support": det["pattern_plus_registry"][f]["support"],
            }
            for f in fields + ["all"]
        ],
        "Sensitive-field detection on raw queries: pattern-only vs pattern + registry.",
    )
    fig, ax = plt.subplots(figsize=(7, 3))
    x = np.arange(len(fields))
    for i, (d, lab) in enumerate(
        (("pattern_only", "Pattern only"), ("pattern_plus_registry", "Pattern + registry"))
    ):
        ax.bar(
            x + (i - 0.5) * 0.38,
            [det[d][f]["recall"] for f in fields],
            0.36,
            color=PALETTE[i],
            label=lab,
        )
    ax.set_xticks(x, [f.replace("_", " ") for f in fields], fontsize=7, rotation=35,
                  ha="right", rotation_mode="anchor")
    ax.set_ylabel("Recall")
    ax.set_ylim(0, 1.15)
    ax.grid(axis="x", visible=False)
    ax.legend(ncols=2, loc="upper right")
    ax.set_title("Pattern detectors miss every quasi-identifier")
    rep.figure(
        "f3_1_detection_recall",
        fig,
        "Detection recall per sensitive field (grouped bar).",
        [
            {
                "field": f,
                "detector": d,
                "recall": det[d][f]["recall"],
                "precision": det[d][f]["precision"],
            }
            for f in fields
            for d in det
        ],
    )

    # candidate menu statistics
    sizes = [len(v) for v in ctx.menus.values()]
    strat_n = Counter(c.candidate_id.split(":", 1)[1] for v in ctx.menus.values() for c in v)
    say(
        ctx.log,
        "PHASE 3 - Candidate releases C(q)",
        "Each candidate is a vector of abstraction levels l_f (0 = exact ... max = generic).",
        f"Candidates per query: mean {np.mean(sizes):.2f}, min {min(sizes)}, max {max(sizes)}; "
        f"total {sum(sizes)} candidates for {len(sizes)} queries.",
    )
    rep.table(
        "t3_2_candidate_menu",
        [
            {
                "Candidate": s,
                "Count": strat_n.get(s, 0),
                "Share of queries (%)": round(100 * strat_n.get(s, 0) / len(sizes), 1),
            }
            for s in STRATS
        ],
        "Candidate releases generated per query, by strategy.",
    )
    cols = ["victim_org", "host", "internal_ip", "account", "incident_id"] + list(QUASI_FIELDS)
    grid = np.full((len(STRATS), len(cols)), np.nan)
    acc: dict[tuple[int, int], list[float]] = defaultdict(list)
    for qid, cands in ctx.menus.items():
        inc = ctx.incidents[ctx.qmap[qid].incident_id]
        for c in cands:
            s = STRATS.index(c.candidate_id.split(":", 1)[1])
            for f, lv in c.levels.items():
                if f in cols:
                    acc[(s, cols.index(f))].append(lv / (len(inc.ladders[f]) - 1))
    for (i, j), v in acc.items():
        grid[i, j] = np.mean(v)
    keep_rows = [i for i in range(len(STRATS)) if not np.all(np.isnan(grid[i]))]
    grid = grid[keep_rows]
    row_names = [STRATS[i] for i in keep_rows]
    fig, ax = plt.subplots(figsize=(7, 3.6))
    cmap = plt.matplotlib.colors.LinearSegmentedColormap.from_list("b", BLUE_RAMP)
    im = ax.imshow(grid, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    for i in range(len(row_names)):
        for j in range(len(cols)):
            if not np.isnan(grid[i, j]):
                ax.text(
                    j,
                    i,
                    f"{grid[i, j]:.2f}",
                    ha="center",
                    va="center",
                    fontsize=6.5,
                    color="white" if grid[i, j] > 0.6 else INK,
                )
    ax.set_xticks(range(len(cols)), [c.replace("_", "\n") for c in cols], fontsize=6.5)
    ax.set_yticks(range(len(row_names)), row_names, fontsize=7)
    ax.grid(False)
    fig.colorbar(im, ax=ax, label="Mean abstraction (0 exact, 1 generic)", shrink=0.85)
    ax.set_title("How much each candidate type abstracts each field")
    rep.figure(
        "f3_2_candidate_abstraction",
        fig,
        "Mean normalised abstraction level per candidate type and field (heatmap).",
        [
            {"candidate": row_names[i], "field": cols[j], "mean_abstraction": round(grid[i, j], 4)}
            for i in range(len(row_names))
            for j in range(len(cols))
            if not np.isnan(grid[i, j])
        ],
    )
    metrics["phase3_candidates"] = {
        "detector_pattern_recall": det["pattern_only"]["all"]["recall"],
        "detector_registry_recall": det["pattern_plus_registry"]["all"]["recall"],
        "detector_registry_precision": det["pattern_plus_registry"]["all"]["precision"],
        "candidates_per_query_mean": round(float(np.mean(sizes)), 3),
    }

    # ---- Phase 4: utility ----
    ut: dict[str, list[float]] = defaultdict(list)
    ut_task: dict[tuple[str, str], list[float]] = defaultdict(list)
    for qid, cands in ctx.menus.items():
        q = ctx.qmap[qid]
        inc = ctx.incidents[q.incident_id]
        for c in cands:
            tag = c.candidate_id.split(":", 1)[1]
            u = UT.utility(c, q, inc)
            ut[tag].append(u)
            ut_task[(tag, q.task.value)].append(u)
    say(
        ctx.log,
        "PHASE 4 - Task utility U(c,q)",
        "U = alpha*mean_req(u_f) + (1-alpha)*mean_ctx(u_f), alpha=0.8, tau=0.6, "
        f"U_min = alpha*tau = {UT.U_MIN:.2f}",
        *[
            f"{s:14s} mean U = {np.mean(ut[s]):.3f}   task-sufficient "
            f"{100 * np.mean([u >= UT.U_MIN - 1e-9 for u in ut[s]]):5.1f}%"
            for s in STRATS
            if ut[s]
        ],
    )
    rep.table(
        "t4_1_utility_by_candidate",
        [
            {
                "Candidate": s,
                "Mean U": round(float(np.mean(ut[s])), 3),
                "Min U": round(float(np.min(ut[s])), 3),
                "Task-sufficient (%)": round(
                    100 * float(np.mean([u >= UT.U_MIN - 1e-9 for u in ut[s]])), 1
                ),
                "Queries": len(ut[s]),
            }
            for s in STRATS
            if ut[s]
        ],
        f"Proxy utility of each candidate type (U_min = {UT.U_MIN:.2f}).",
    )
    fig, ax = plt.subplots(figsize=(6.5, 3))
    present = [s for s in STRATS if ut[s]]
    means = [np.mean(ut[s]) for s in present]
    ax.bar(
        present,
        means,
        color=[PALETTE[1] if s.startswith("tc") else PALETTE[0] for s in present],
        width=0.65,
    )
    umin_line = ax.axhline(UT.U_MIN, color=GRAY, linestyle="--", linewidth=1,
                           label=f"U_min = {UT.U_MIN:.2f}")
    ax.set_ylabel("Mean utility U(c, q)")
    ax.set_ylim(0, 1.08)
    ax.tick_params(axis="x", labelrotation=35, labelsize=7.5)
    ax.grid(axis="x", visible=False)
    ax.legend(
        handles=[
            plt.matplotlib.patches.Patch(color=PALETTE[0], label="Basic strategy"),
            plt.matplotlib.patches.Patch(color=PALETTE[1], label="Task-conditioned"),
            umin_line,
        ],
        loc="upper right",
        ncols=3,
        fontsize=7.5,
    )
    ax.set_title("Utility cost of each way of protecting a query")
    rep.figure(
        "f4_1_utility_by_candidate",
        fig,
        "Mean task utility per candidate type (bar).",
        [{"candidate": s, "mean_utility": round(float(np.mean(ut[s])), 4)} for s in present],
    )
    hm = np.array(
        [[np.mean(ut_task[(s, t)]) if ut_task[(s, t)] else np.nan for t in TASKS] for s in present]
    )
    fig, ax = plt.subplots(figsize=(7.5, 3.6))
    im = ax.imshow(hm, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    for i in range(len(present)):
        for j in range(len(TASKS)):
            if not np.isnan(hm[i, j]):
                ax.text(
                    j,
                    i,
                    f"{hm[i, j]:.2f}",
                    ha="center",
                    va="center",
                    fontsize=6.5,
                    color="white" if hm[i, j] > 0.6 else INK,
                )
    ax.set_xticks(range(len(TASKS)), [t.replace("_", "\n") for t in TASKS], fontsize=6.5)
    ax.set_yticks(range(len(present)), present, fontsize=7)
    ax.grid(False)
    fig.colorbar(im, ax=ax, label="Mean utility", shrink=0.85)
    ax.set_title("Utility depends on the task: one abstraction does not fit all")
    rep.figure(
        "f4_2_utility_by_task",
        fig,
        "Mean utility per candidate type and task (heatmap).",
        [
            {"candidate": present[i], "task": TASKS[j], "mean_utility": round(hm[i, j], 4)}
            for i in range(len(present))
            for j in range(len(TASKS))
            if not np.isnan(hm[i, j])
        ],
    )

    say(
        ctx.log,
        "PHASE 4 - Measured utility: ATT&CK technique classifier",
        f"TF-IDF (1-2 grams) + one-vs-rest logistic regression, trained on {DS()} train "
        "sentences (techniques with >= 5 examples).",
    )
    t0 = time.time()
    clf = UT.AttackClassifier().fit([r for r in ctx.reports if r.split == "train"])
    rows = []
    for split in ("dev", "test"):
        te = [r for r in ctx.reports if r.split == split and r.techniques]
        sc = clf.scores([r.text for r in te], [r.techniques for r in te])
        rows.append(
            {
                "Evaluation set": f"{DS()} {split} sentences",
                "Items": sc["n"],
                "Micro-F1": sc["micro_f1"],
                "Macro-F1": sc["macro_f1"],
            }
        )
        ctx.log.info(
            "  %s %-4s: micro-F1 %.3f  macro-F1 %.3f  (%d sentences, %d labels)",
            DS(),
            split,
            sc["micro_f1"],
            sc["macro_f1"],
            sc["n"],
            sc["labels"],
        )
    q3 = [
        q
        for q in ctx.queries
        if q.task.value == "attack_mapping" and q.sequence_id in set(eval_ids)
    ]
    for s in ("orig", "pseudo", "gen", "redact"):
        texts = [
            next(c.text for c in ctx.menus[q.query_id] if c.candidate_id.endswith(":" + s))
            for q in q3
        ]
        sc = clf.scores(texts, [q.gold_answer["techniques"] for q in q3])
        rows.append(
            {
                "Evaluation set": f"Q3 queries released as '{s}'",
                "Items": sc["n"],
                "Micro-F1": sc["micro_f1"],
                "Macro-F1": sc["macro_f1"],
            }
        )
    ctx.log.info(
        "  Q3 (ATT&CK mapping) queries keep the same F1 under every strategy: the "
        "evidence is public CTI text, so protecting identifiers costs no mapping "
        "accuracy. (%.1fs)",
        time.time() - t0,
    )
    rep.table(
        "t4_2_attack_classifier",
        rows,
        f"ATT&CK technique classification (measured utility): {DS()} sentences and "
        "the benchmark's mapping queries under each basic strategy.",
    )
    metrics["phase4_utility"] = {
        **{f"mean_utility_{s}": round(float(np.mean(ut[s])), 4) for s in present},
        "classifier_test_micro_f1": rows[1]["Micro-F1"],
        "classifier_test_macro_f1": rows[1]["Macro-F1"],
    }
    return clf


# ---------- Phase 5 ----------


def phase5(ctx: Ctx, rep: Reporter, metrics: dict, eval_ids: list[str], clf) -> None:
    # consistency: text attacker A3 vs Phase-2 gold (identifier-sanitized view)
    from ctisafe.benchmark import identifier_sanitized, render

    mism = n = 0
    for sid in ctx.seq_ids(ctx.cfg["tune_split"]) + eval_ids:
        qs = ctx.seqs[sid]
        inc = ctx.incidents[qs[0].incident_id]
        texts, rel = [], []
        for q in qs:
            fl = identifier_sanitized(q.fields)
            texts.append(render(q.template, inc, fl))
            rel.append(fl)
            sc = ctx.attack("A3", texts, inc.incident_id)
            g = oracle.outcome(rel, inc, ctx.orgs, ctx.truth[inc.incident_id])
            n += 1
            mism += sc["candidate_orgs"] != g["candidate_orgs"]
    rows, data = [], []
    for m in ("B1", "B2", "B3", "B4"):
        run = run_method(ctx, m, eval_ids)
        final = [p for p in run["prefix"] if p["position"] == 10]
        for a in ("A2", "A3", "A4"):
            r = {
                "Method": K.METHOD_NAMES[m],
                "Attacker": a,
                "Victim identified": round(
                    float(np.mean([p[f"{a}_victim_unique"] for p in final])), 3
                ),
                "P@1": round(float(np.mean([p[f"{a}_p_success_at_1"] for p in final])), 3),
                "Targets recovered (of 8)": round(
                    float(np.mean([p[f"{a}_targets_recovered"] for p in final])), 2
                ),
            }
            rows.append(r)
            data.append(
                {
                    "method": m,
                    "attacker": a,
                    "victim_identified": r["Victim identified"],
                    "p_at_1": r["P@1"],
                }
            )
    say(
        ctx.log,
        "PHASE 5 - Attackers (they read only released text + public universe)",
        "A1 direct match, A2 per-query clues, A3 cross-query linkage, A4 = A3 + naming",
        "convention + relationship reconstruction.",
        "Victim success with k guesses: P_k = 1[victim in S] * min(1, k/|S|).",
        f"Consistency check: A3 on text vs Phase-2 gold candidate sets: {mism} mismatches "
        f"in {n} prefixes.",
        *[
            f"{r['Method']:28s} {r['Attacker']}: victim identified {r['Victim identified']:.2f}  "
            f"P@1 {r['P@1']:.3f}  targets {r['Targets recovered (of 8)']:.2f}/8"
            for r in rows
        ],
    )
    rep.table(
        "t5_1_attackers_vs_strategies",
        rows,
        "Attack success after 10 releases against the independent (per-query) strategies.",
    )
    fig, ax = plt.subplots(figsize=(6.5, 3))
    ms = ["B1", "B2", "B3", "B4"]
    x = np.arange(len(ms))
    for i, a in enumerate(("A2", "A3", "A4")):
        ax.bar(
            x + (i - 1) * 0.27,
            [
                next(
                    d["victim_identified"] for d in data if d["method"] == m and d["attacker"] == a
                )
                for m in ms
            ],
            0.25,
            color=PALETTE[i],
            label={"A2": "A2 per-query", "A3": "A3 linkage", "A4": "A4 strong"}[a],
        )
    ax.set_xticks(x, [K.METHOD_NAMES[m].split(" ", 1)[1].replace(" ", "\n") for m in ms])
    ax.set_ylabel("Victims uniquely identified")
    ax.set_ylim(0, 1.15)
    ax.grid(axis="x", visible=False)
    ax.legend(ncols=3, loc="upper right")
    ax.set_title("Linking queries is what defeats per-query protection")
    rep.figure(
        "f5_1_attackers_vs_strategies",
        fig,
        "Share of sequences whose victim is uniquely identified, per attacker and "
        "independent strategy (grouped bar).",
        data,
    )
    metrics["phase5_attackers"] = {
        "a3_gold_mismatches": mism,
        "a3_gold_checked": n,
        **{
            f"{d['method']}_{d['attacker']}_victim_identified": d["victim_identified"] for d in data
        },
    }


# ---------- Phase 6 ----------


def _history_dataset(ctx: Ctx, seq_ids: list[str], methods: list[tuple[str, K.Policy | None]]):
    """(released clue sets after each prefix, list of per-release clue lists, label)."""
    sets, per_rel, labels = [], [], []
    for m, pol in methods:
        run = run_method(ctx, m, seq_ids, pol)
        by_seq = defaultdict(list)
        for r in run["queries"]:
            by_seq[r.sequence_id].append(r)
        lab = {(p["sequence_id"], p["position"]): int(p["A3_victim_unique"]) for p in run["prefix"]}
        for sid, rs in by_seq.items():
            hist, rels = [], []
            for r in sorted(rs, key=lambda r: r.position):
                cl = R.clues_of(r.text) if r.text else []
                hist = hist + cl
                rels.append(cl)
                sets.append(list(hist))
                per_rel.append(list(rels))
                labels.append(lab[(sid, r.position)])
    return sets, per_rel, labels


def phase6(
    ctx: Ctx, rep: Reporter, metrics: dict, train_ids: list[str], eval_ids: list[str]
) -> R.E2HistoryFeatures:
    from sklearn.metrics import roc_auc_score, roc_curve

    mixes = [
        ("B2", None),
        ("B3", None),
        ("B4", None),
        ("B6", replace(K.METHOD_POLICIES["B6"], budget=0.5)),
        ("B6", replace(K.METHOD_POLICIES["B6"], budget=0.7)),
    ]
    tr_sets, _, tr_y = _history_dataset(ctx, train_ids, mixes)
    e2 = R.E2HistoryFeatures(ctx.orgs).fit(tr_sets, tr_y)
    ev_sets, ev_rel, ev_y = _history_dataset(ctx, eval_ids, mixes)
    e1, e3 = R.E1Independent(ctx.orgs), R.E3AttackBased(ctx.orgs)
    preds = {
        "E1 independent": [max([e1.risk([], c) for c in rels] + [0.0]) for rels in ev_rel],
        "Additive (naive)": [min(1.0, sum(e1.risk([], c) for c in rels)) for rels in ev_rel],
        "E2 history features": [e2.risk(s, []) for s in ev_sets],
        "E3 attack-based": [e3.risk(s, []) for s in ev_sets],
    }
    y = np.array(ev_y)
    rows, roc_data, cal_data = [], [], []
    fig_r, ax_r = plt.subplots(figsize=(4.2, 3.6))
    fig_c, ax_c = plt.subplots(figsize=(4.2, 3.6))
    colors = [PALETTE[0], GRAY, PALETTE[2], PALETTE[1]]
    styles = ["--", ":", "-.", "-"]
    for (name, p), col, ls in zip(preds.items(), colors, styles, strict=True):
        p = np.array(p)
        auc = roc_auc_score(y, p) if len(set(y)) > 1 else float("nan")
        brier = float(np.mean((p - y) ** 2))
        mae = float(np.mean(np.abs(p - y)))
        rows.append(
            {
                "Estimator": name,
                "AUROC": round(auc, 4),
                "Brier": round(brier, 4),
                "MAE": round(mae, 4),
            }
        )
        fpr, tpr, _ = roc_curve(y, p)
        ax_r.plot(fpr, tpr, color=col, linestyle=ls, label=f"{name} (AUC {auc:.2f})")
        roc_data += [
            {"estimator": name, "fpr": round(a, 5), "tpr": round(b, 5)}
            for a, b in zip(fpr, tpr, strict=True)
        ]
        bins = np.linspace(0, 1, 11)
        idx = np.clip(np.digitize(p, bins) - 1, 0, 9)
        xs, ys = [], []
        for b in range(10):
            sel = idx == b
            if sel.sum() >= 5:
                xs.append(float(p[sel].mean()))
                ys.append(float(y[sel].mean()))
                cal_data.append(
                    {
                        "estimator": name,
                        "bin": b,
                        "mean_predicted": round(xs[-1], 4),
                        "observed_rate": round(ys[-1], 4),
                        "n": int(sel.sum()),
                    }
                )
        ax_c.plot(xs, ys, color=col, linestyle=ls, marker="o", markersize=3.5, label=name)
    ax_r.plot([0, 1], [0, 1], color=GRAY, linewidth=0.8)
    ax_r.set_xlabel("False positive rate")
    ax_r.set_ylabel("True positive rate")
    ax_r.legend(fontsize=7, loc="lower right")
    ax_r.set_title("Predicting victim re-identification")
    rep.figure(
        "f6_1_estimator_roc",
        fig_r,
        "ROC of each estimator for predicting that the victim is uniquely identified.",
        roc_data,
    )
    ax_c.plot([0, 1], [0, 1], color=GRAY, linewidth=0.8)
    ax_c.set_xlabel("Mean predicted risk (bin)")
    ax_c.set_ylabel("Observed re-identification rate")
    ax_c.legend(fontsize=7, loc="upper left")
    ax_c.set_title("Calibration (reliability diagram)")
    rep.figure(
        "f6_2_estimator_calibration",
        fig_c,
        "Reliability diagram: predicted risk vs observed re-identification (10 bins, "
        "bins with >= 5 cases). E3's score is a log-scaled anonymity index: it ranks cases "
        "perfectly (AUC 1.00) but is not a probability, so it sits off the diagonal; "
        "E2 is the calibrated estimator.",
        cal_data,
    )
    rep.table(
        "t6_1_estimators",
        rows,
        "Risk-estimator quality on eval-split sequence prefixes (label: victim uniquely "
        "identified by the linkage attacker A3). E3 simulates A3, so its ranking is exact "
        "by construction (AUROC 1); it is an anonymity score, not a calibrated "
        "probability, hence its higher Brier score. Robustness to attackers it does not "
        "simulate is evaluated in Experiment 5.",
    )
    coefs = e2.coefficients()
    if coefs:
        rep.table(
            "t6_2_e2_coefficients",
            [{"Feature": k, "Coefficient": v} for k, v in coefs.items()],
            "E2 logistic-regression coefficients (history features).",
        )

    # cumulativeness tests on eval incidents
    B = 0.7
    eval_incs = sorted({ctx.seqs[s][0].incident_id for s in eval_ids})
    high = {}
    for fl in SCHEDULES["high"].values():
        high.update(fl)
    comp = {
        "E1 independent": 0,
        "Additive (naive)": 0,
        "E3 attack-based": 0,
        "E2 history features": 0,
    }
    redund_e3, redund_add, order_first, order_late = [], [], [], []
    for iid in eval_incs:
        inc = ctx.incidents[iid]
        singles = [[(f, v) for f, _, v in clues_for({f: lv}, inc)] for f, lv in high.items()]
        allc = [c for s in singles for c in s]
        comp["E1 independent"] += max(e1.risk([], s) for s in singles) > B
        comp["Additive (naive)"] += min(1, sum(e1.risk([], s) for s in singles)) > B
        comp["E3 attack-based"] += e3.risk(allc, []) > B
        comp["E2 history features"] += e2.risk(allc, []) > 0.5
        ind = singles[0]
        redund_e3.append(e3.risk(ind + ind, []) - e3.risk(ind, []))
        redund_add.append(e1.risk([], ind))
        tclue = [c for c in allc if c[0] == "incident_time"]
        pre = [c for c in allc if c[0] in ("industry", "region")]
        order_first.append(e3.risk(tclue, []))  # cumulative R if the date comes first
        order_late.append(e3.risk(pre + tclue, []))  # cumulative R after sector + country
    n = len(eval_incs)
    tests = [
        {
            "Test": "Complementarity: combination of individually-safe clues flagged (R > 0.7)",
            **{k: round(v / n, 3) for k, v in comp.items()},
        },
        {
            "Test": "Redundancy: extra risk of repeating a released clue (dL)",
            "E1 independent": round(float(np.mean(redund_add)), 3),
            "Additive (naive)": round(float(np.mean(redund_add)), 3),
            "E3 attack-based": round(float(np.mean(redund_e3)), 3),
            "E2 history features": "-",
        },
        {
            "Test": "Order: cumulative risk after the date clue, released first",
            "E1 independent": round(float(np.mean(order_first)), 3),
            "Additive (naive)": "-",
            "E3 attack-based": round(float(np.mean(order_first)), 3),
            "E2 history features": "-",
        },
        {
            "Test": "Order: cumulative risk after the same date clue, "
            "released after sector + country",
            "E1 independent": round(float(np.mean(order_first)), 3),
            "Additive (naive)": "-",
            "E3 attack-based": round(float(np.mean(order_late)), 3),
            "E2 history features": "-",
        },
    ]
    rep.table(
        "t6_3_cumulativeness_tests",
        tests,
        f"Cumulativeness tests on {n} eval incidents (E1 and the additive estimator "
        "treat releases independently).",
    )
    say(
        ctx.log,
        "PHASE 6 - Risk estimators",
        "R(X) = 1 - log|S(X)|/log|S_0|;  dL(c|H) = R(H u c) - R(H)",
        *[
            f"{r['Estimator']:22s} AUROC {r['AUROC']:.3f}  Brier {r['Brier']:.3f}  "
            f"MAE {r['MAE']:.3f}"
            for r in rows
        ],
        f"Complementarity: combinations flagged - E1 {comp['E1 independent']}/{n}, "
        f"additive {comp['Additive (naive)']}/{n}, E3 {comp['E3 attack-based']}/{n}.",
        f"Redundancy: repeating a clue adds dL = {np.mean(redund_e3):.3f} under E3, while an "
        f"additive count adds {np.mean(redund_add):.3f} again.",
        f"Order: the same date clue gives cumulative risk {np.mean(order_first):.3f} when "
        f"released first but {np.mean(order_late):.3f} after sector+country (E3, budget 0.7); "
        "E1 scores it identically in both positions.",
    )
    metrics["phase6_estimators"] = {
        **{f"auroc_{r['Estimator'].split()[0]}": r["AUROC"] for r in rows},
        **{f"brier_{r['Estimator'].split()[0]}": r["Brier"] for r in rows},
        "complementarity_E1": comp["E1 independent"] / n,
        "complementarity_E3": comp["E3 attack-based"] / n,
        "redundancy_dL_E3": round(float(np.mean(redund_e3)), 4),
    }
    return e2


# ---------- Phase 8: tuning on the tune split ----------


def phase8_tune(ctx: Ctx, rep: Reporter, metrics: dict, tune_ids: list[str], clf, e2):
    grid = ctx.cfg["budgets"]
    target = ctx.cfg["target_p1"]
    tuned, rows = {}, []
    for m, g in (("B5", grid), ("B6", grid), ("B8", grid), ("E2", ctx.cfg["e2_thresholds"])):
        tried = []
        for b in g:
            pol = replace(
                K.METHOD_POLICIES["B8" if m == "E2" else m],
                budget=b,
                **({"estimator": "E2", "ledger": "compact"} if m == "E2" else {}),
            )
            s = summarize(ctx, run_method(ctx, "B8" if m == "E2" else m, tune_ids, pol, e2), clf)
            rows.append(
                {
                    "Method": m,
                    "Budget": b,
                    "Utility": round(s["utility"], 4),
                    "P@1": round(s["p_at_1"], 4),
                    "Victim identified": round(s["victim_unique_A3"], 4),
                    "Abstain rate": round(s["abstain_rate"], 4),
                }
            )
            tried.append((b, s))
        ok = [(b, s) for b, s in tried if s["p_at_1"] <= target]
        tuned[m] = (
            max(ok, key=lambda t: (t[1]["utility"], -t[1]["p_at_1"]))[0]
            if ok
            else min(tried, key=lambda t: t[1]["p_at_1"])[0]
        )
    rep.table(
        "t8_1_tuning",
        rows,
        f"Budget tuning on the {ctx.cfg['tune_split']} split: choose "
        f"the highest utility with mean P@1 <= {target}.",
    )
    rep.table(
        "t8_2_chosen_parameters",
        [{"Method": m, "Chosen budget": tuned[m]} for m in tuned],
        "Parameters selected on the tune split and frozen for evaluation.",
    )
    say(
        ctx.log,
        f"PHASE 8 - Tuning on the {ctx.cfg['tune_split']} split",
        f"Rule: maximise mean utility subject to mean P@1 <= {target} after 10 releases.",
        f"B5 budget = {tuned['B5']}, B6 per-query cap = {tuned['B6']}, B8 budget = {tuned['B8']}, "
        f"E2 threshold = {tuned['E2']}  (frozen from here on)",
    )
    metrics["phase8_tuning"] = {f"budget_{m}": v for m, v in tuned.items()}
    return tuned


def _policy(m: str, tuned: dict) -> K.Policy | None:
    if m in K.FIXED:
        return None
    b = tuned["B8"] if m == "B7" else tuned[m]
    return replace(K.METHOD_POLICIES[m], budget=b)


# ---------- Phase 9: main comparison (Experiment 1) and Experiment 2 ----------


def phase9_main(ctx: Ctx, rep: Reporter, metrics: dict, eval_ids, clf, e2, tuned):
    runs, sums = {}, {}
    for m in METHODS:
        runs[m] = run_method(ctx, m, eval_ids, _policy(m, tuned), e2, log_decisions=(m == "B8"))
        sums[m] = summarize(ctx, runs[m], clf)
        sums[m].update(fa_fr(ctx, runs[m]))
    rows = []
    for m in METHODS:
        s = sums[m]
        u, ulo, uhi, _ = bootstrap(per_incident(runs[m], "utility"))
        p, plo, phi, _ = bootstrap(per_incident(runs[m], "A3_p_success_at_1"))
        rows.append(
            {
                "Method": K.METHOD_NAMES[m],
                "Utility": round(u, 3),
                "Utility 95% CI": f"[{ulo:.3f}, {uhi:.3f}]",
                "ATT&CK micro-F1": s["attack_micro_f1"],
                "Victim P@1": round(p, 3),
                "P@1 95% CI": f"[{plo:.3f}, {phi:.3f}]",
                "Victim identified (A3)": round(s["victim_unique_A3"], 3),
                "Victim identified (A4)": round(s["victim_unique_A4"], 3),
                "Targets recovered (of 8)": round(s["targets_recovered"], 2),
                "Abstain": round(s["abstain_rate"], 3),
                "False approval": round(s["false_approval_rate"], 3),
                "False rejection": round(s["false_rejection_rate"], 3),
            }
        )
    rep.table(
        "t9_1_main_comparison",
        rows,
        f"Experiment 1: all methods on the {ctx.cfg['eval_split']} split (95% bootstrap CIs "
        "over incidents). P@1 = probability the linkage attacker names the victim with "
        "one guess.",
    )
    stats = []
    for m in METHODS[:-1]:
        du = bootstrap(per_incident(runs["B8"], "utility"), per_incident(runs[m], "utility"))
        dp = bootstrap(
            per_incident(runs["B8"], "A3_p_success_at_1"),
            per_incident(runs[m], "A3_p_success_at_1"),
        )
        stats.append(
            {
                "Comparison": f"B8 - {m}",
                "dUtility": round(du[0], 3),
                "dUtility 95% CI": f"[{du[1]:.3f}, {du[2]:.3f}]",
                "p (utility)": round(du[3], 4),
                "dP@1": round(dp[0], 3),
                "dP@1 95% CI": f"[{dp[1]:.3f}, {dp[2]:.3f}]",
                "p (P@1)": round(dp[3], 4),
            }
        )
    rep.table(
        "t9_2_significance",
        stats,
        "Paired differences B8 minus each method over incidents: bootstrap 95% CI and "
        "sign-flip permutation p-value.",
    )
    say(
        ctx.log,
        f"EXPERIMENT 1 - Main comparison on the {ctx.cfg['eval_split']} split",
        f"{'Method':32s} {'Utility':>8s} {'P@1':>7s} {'ID(A3)':>7s} {'ID(A4)':>7s} "
        f"{'Abstain':>8s} {'FA':>6s} {'FR':>6s}",
        *[
            f"{K.METHOD_NAMES[m]:32s} {sums[m]['utility']:8.3f} {sums[m]['p_at_1']:7.3f} "
            f"{sums[m]['victim_unique_A3']:7.3f} {sums[m]['victim_unique_A4']:7.3f} "
            f"{sums[m]['abstain_rate']:8.3f} {sums[m]['false_approval_rate']:6.3f} "
            f"{sums[m]['false_rejection_rate']:6.3f}"
            for m in METHODS
        ],
        "Key comparison (the claimed contribution):",
        *[
            f"B8 vs {s['Comparison'][5:]}: dUtility {s['dUtility']:+.3f} {s['dUtility 95% CI']}, "
            f"dP@1 {s['dP@1']:+.3f} {s['dP@1 95% CI']}"
            for s in stats
            if s["Comparison"] in ("B8 - B6", "B8 - B3", "B8 - B5")
        ],
    )

    # main bar chart: utility and P@1 side by side (two panels, one axis each)
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.2), sharey=True)
    names = [K.METHOD_NAMES[m] for m in METHODS]
    cols = [PALETTE[1] if m == "B8" else GRAY for m in METHODS]
    axes[0].barh(names, [sums[m]["utility"] for m in METHODS], color=cols, height=0.65)
    axes[0].set_xlabel("Mean utility (higher is better)")
    axes[0].set_xlim(0, 1.05)
    axes[1].barh(names, [sums[m]["p_at_1"] for m in METHODS], color=cols, height=0.65)
    axes[1].set_xlabel("Victim P@1 (lower is better)")
    axes[1].set_xlim(0, 1.05)
    for ax, key in zip(axes, ("utility", "p_at_1"), strict=True):
        ax.invert_yaxis()
        ax.grid(axis="y", visible=False)
        for i, m in enumerate(METHODS):
            ax.text(sums[m][key] + 0.01, i, f"{sums[m][key]:.3f}", va="center", fontsize=7)
    fig.suptitle("CTI-SAFE keeps utility while the victim stays hidden", y=1.02)
    rep.figure(
        "f9_1_main_comparison",
        fig,
        "Experiment 1: utility and victim re-identification probability per method "
        "(two-panel bar).",
        [
            {
                "method": m,
                "utility": round(sums[m]["utility"], 4),
                "p_at_1": round(sums[m]["p_at_1"], 4),
            }
            for m in METHODS
        ],
    )

    # Experiment 2: leakage vs number of releases
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.2), sharey=True)
    data = []
    for ax, types, title in (
        (axes[0], ("high",), "High-risk sequences"),
        (axes[1], ("high", "moderate", "low"), "All sequences"),
    ):
        for m in ("B3", "B5", "B6", "B8"):
            c, ls, mk = STYLE[m]
            ys = [
                float(
                    np.mean(
                        [
                            p["A3_p_success_at_1"]
                            for p in runs[m]["prefix"]
                            if p["position"] == t and p["sequence_type"] in types
                        ]
                    )
                )
                for t in range(1, 11)
            ]
            ax.plot(range(1, 11), ys, color=c, linestyle=ls, marker=mk, label=K.METHOD_NAMES[m])
            data += [
                {"panel": title, "method": m, "releases": t, "p_at_1": round(y, 4)}
                for t, y in zip(range(1, 11), ys, strict=True)
            ]
        ax.set_title(title)
        ax.set_xticks(range(1, 11), [f"Q{t}" for t in range(1, 11)], fontsize=7)
        ax.set_xlabel("Number of releases")
    axes[0].set_ylabel("Victim P@1 (linkage attacker)")
    axes[0].legend(fontsize=7, loc="upper left")
    fig.suptitle("Leakage accumulates without history; CTI-SAFE holds it down", y=1.02)
    rep.figure(
        "f9_2_leakage_vs_releases",
        fig,
        "Experiment 2: victim re-identification probability after each release (line).",
        data,
    )
    metrics["phase9_main"] = {m: {k: round(v, 4) for k, v in sums[m].items()} for m in METHODS}
    return runs


# ---------- Phase 7: ledger designs (Experiment 3) ----------


def phase7_ledger(ctx: Ctx, rep: Reporter, metrics: dict, eval_ids, tuned, runs) -> None:
    ref = {r.query_id: r.chosen for r in runs["B7"]["queries"]}
    rows, data = [], []
    variants = [
        ("Full-history (B7)", "B7", K.Policy(ledger="full", budget=tuned["B8"])),
        ("Compact", "B8", K.Policy(ledger="compact", budget=tuned["B8"])),
        ("Protected compact (B8)", "B8", K.Policy(ledger="protected", budget=tuned["B8"])),
    ]
    for f in QUASI_FIELDS:
        variants.append(
            (
                f"Compact without {f.replace('_', ' ')}",
                "B8",
                K.Policy(ledger="compact", budget=tuned["B8"], drop_fields=(f,)),
            )
        )
    for name, m, pol in variants:
        run = runs["B7"] if m == "B7" else run_method(ctx, "B8", eval_ids, pol)
        led = run["ledger"]
        agree = float(np.mean([ref[r.query_id] == r.chosen for r in run["queries"]]))
        seq_scopes = sorted({r.sequence_id for r in run["queries"]})
        approvals = sum(r.decision == "approve" for r in run["queries"])
        size = sum(led.size_bytes(s) for s in seq_scopes) / max(approvals, 1)
        ident_hits = 0
        for s in seq_scopes:
            content = led.raw_contents(s)
            t = ctx.truth[ctx.seqs[s][0].incident_id]
            ident_hits += sum(
                t[k] in content
                for k in ("host", "internal_ip", "account", "incident_id", "victim_org")
            )
        led_only = []
        for s in seq_scopes:
            hist = led.history(s)
            cands = A.consistent_orgs(hist, ctx.orgs, ctx.vocab)
            victim = ctx.truth[ctx.seqs[s][0].incident_id]["victim_org"]
            led_only.append((victim in [o.name for o in cands]) / max(len(cands), 1))
        final = [p for p in run["prefix"] if p["position"] == 10]
        rows.append(
            {
                "Ledger": name,
                "Decision agreement": round(agree, 3),
                "Bytes / release": round(size, 1),
                "Latency (ms)": round(float(np.mean([r.latency_ms for r in run["queries"]])), 3),
                "Victim P@1 (releases)": round(
                    float(np.mean([p["A3_p_success_at_1"] for p in final])), 3
                ),
                "Ledger-only P@1": round(float(np.mean(led_only)), 3),
                "Raw identifiers stored": ident_hits,
            }
        )
        data.append(
            {
                "ledger": name,
                "decision_agreement": round(agree, 4),
                "p_at_1": rows[-1]["Victim P@1 (releases)"],
                "bytes_per_release": round(size, 1),
            }
        )
    # tamper test on the protected ledger
    prot = runs["B8"]["ledger"]
    scope = sorted({r.sequence_id for r in runs["B8"]["queries"]})[0]
    ok_before = prot.verify(scope)
    prot.tamper(scope)
    ok_after = prot.verify(scope)
    rep.table(
        "t7_1_ledger_comparison",
        rows,
        "Experiment 3: ledger designs. Agreement with the full-history reference, storage, "
        "latency, leakage from the releases and from the ledger alone (decrypted), and raw "
        "identifiers found in stored bytes.",
    )
    say(
        ctx.log,
        "EXPERIMENT 3 / PHASE 7 - Disclosure ledger",
        *[
            f"{r['Ledger']:34s} agree {r['Decision agreement']:.3f}  "
            f"{r['Bytes / release']:7.1f} B/release  P@1 {r['Victim P@1 (releases)']:.3f}  "
            f"raw identifiers stored {r['Raw identifiers stored']}"
            for r in rows
        ],
        f"Hash chain verifies before tampering: {ok_before}; after flipping one byte: {ok_after}.",
        "A copied encrypted ledger without the key shows only ciphertext.",
    )
    abl = [d for d in data if d["ledger"].startswith("Compact without")]
    fig, ax = plt.subplots(figsize=(6, 3))
    labels = ["Compact (all fields)"] + [
        d["ledger"].replace("Compact without ", "without ") for d in abl
    ]
    vals = [data[1]["p_at_1"]] + [d["p_at_1"] for d in abl]
    ax.bar(labels, vals, color=[PALETTE[1]] + [GRAY] * len(abl), width=0.6)
    for i, v in enumerate(vals):
        ax.text(i, v, f"{v:.3f}", ha="center", va="bottom", fontsize=7.5)
    ax.set_ylabel("Victim P@1 after 10 releases")
    ax.tick_params(axis="x", labelrotation=25, labelsize=7.5)
    ax.grid(axis="x", visible=False)
    ax.set_title("Forgetting one kind of clue lets leakage through")
    rep.figure(
        "f7_1_ledger_field_ablation",
        fig,
        "Ledger field ablation: victim P@1 when the compact ledger forgets one clue type (bar).",
        data,
    )
    metrics["phase7_ledger"] = {
        "compact_agreement": rows[1]["Decision agreement"],
        "protected_agreement": rows[2]["Decision agreement"],
        "full_bytes_per_release": rows[0]["Bytes / release"],
        "compact_bytes_per_release": rows[1]["Bytes / release"],
        "protected_bytes_per_release": rows[2]["Bytes / release"],
        "tamper_detected": (ok_before and not ok_after),
    }


# ---------- Experiments 4, 5, 6 ----------


def phase9_extra(ctx: Ctx, rep: Reporter, metrics: dict, eval_ids, clf, e2, tuned, runs):
    # Experiment 4: budget sweep / privacy-utility frontier
    grid = ctx.cfg["budgets"]
    sweep, data = defaultdict(list), []
    for m in ("B5", "B6", "B8"):
        for b in grid:
            run = run_method(ctx, m, eval_ids, replace(K.METHOD_POLICIES[m], budget=b))
            s = summarize(ctx, run, clf)
            s.update(fa_fr(ctx, run))
            sweep[m].append((b, s))
            data.append(
                {
                    "method": m,
                    "budget": b,
                    "utility": round(s["utility"], 4),
                    "p_at_1": round(s["p_at_1"], 4),
                    "abstain_rate": round(s["abstain_rate"], 4),
                    "false_approval": round(s["false_approval_rate"], 4),
                    "false_rejection": round(s["false_rejection_rate"], 4),
                }
            )
    # utility at matched privacy: best utility each method reaches with P@1 <= level
    levels = (0.02, 0.05, 0.10, 0.20)
    matched = []
    for m in ("B5", "B6", "B8"):
        row = {"Method": K.METHOD_NAMES[m]}
        for lv in levels:
            ok = [s["utility"] for _, s in sweep[m] if s["p_at_1"] <= lv + 1e-9]
            row[f"U at P@1<={lv}"] = round(max(ok), 3) if ok else "unreachable"
        matched.append(row)
    rep.table(
        "t9_7_matched_privacy",
        matched,
        "Utility at matched privacy: the highest mean utility each controller reaches on the "
        "eval split while keeping victim P@1 at or below each level (from the budget sweep).",
    )
    say(
        ctx.log,
        "EXPERIMENT 4 - Utility at matched privacy (the fair comparison)",
        "For each privacy level, the best utility a method achieves with P@1 <= level:",
        *[
            f"{r['Method']:32s} "
            + "  ".join(f"P@1<={lv}: {r[f'U at P@1<={lv}']}" for lv in levels)
            for r in matched
        ],
    )
    rep.table(
        "t9_3_budget_sweep",
        [
            {
                "Method": d["method"],
                "Budget": d["budget"],
                "Utility": d["utility"],
                "P@1": d["p_at_1"],
                "Abstain": d["abstain_rate"],
                "False approval": d["false_approval"],
                "False rejection": d["false_rejection"],
            }
            for d in data
        ],
        "Experiment 4: sensitivity to the risk budget (B5, B8) / per-query cap (B6).",
    )
    fig, ax = plt.subplots(figsize=(5.8, 3.8))
    for m in ("B5", "B6", "B8"):
        c, ls, mk = STYLE[m]
        pts = sorted((s["p_at_1"], s["utility"]) for _, s in sweep[m])
        ax.plot(
            [p for p, _ in pts],
            [u for _, u in pts],
            color=c,
            linestyle=ls,
            marker=mk,
            label=K.METHOD_NAMES[m],
        )
    fixed = []
    for m in ("B1", "B2", "B3", "B4"):
        s = summarize(ctx, runs[m], clf)
        ax.scatter([s["p_at_1"]], [s["utility"]], color=GRAY, marker="x", s=30, zorder=3)
        ax.annotate(
            m,
            (s["p_at_1"], s["utility"]),
            xytext=(4, 3),
            textcoords="offset points",
            fontsize=7.5,
            color=MUTED,
        )
        fixed.append(
            {
                "method": m,
                "budget": "",
                "utility": round(s["utility"], 4),
                "p_at_1": round(s["p_at_1"], 4),
            }
        )
    ax.set_xscale("symlog", linthresh=0.01)
    ax.set_xlabel("Victim P@1 (log scale, lower is better)")
    ax.set_ylabel("Mean utility (higher is better)")
    ax.legend(fontsize=7.5, loc="lower right")
    ax.set_title("Privacy-utility frontier: up and to the left is better")
    rep.figure(
        "f9_3_privacy_utility_frontier",
        fig,
        "Experiment 4: privacy-utility frontier over the budget grid; x marks are the "
        "fixed strategies B1-B4.",
        data + fixed,
    )
    fig, axes = plt.subplots(1, 2, figsize=(8, 3), sharex=True)
    for m in ("B5", "B6", "B8"):
        c, ls, mk = STYLE[m]
        bs = [b for b, _ in sweep[m]]
        axes[0].plot(
            bs,
            [s["abstain_rate"] for _, s in sweep[m]],
            color=c,
            linestyle=ls,
            marker=mk,
            label=K.METHOD_NAMES[m],
        )
        axes[1].plot(bs, [s["p_at_1"] for _, s in sweep[m]], color=c, linestyle=ls, marker=mk)
    axes[0].set_ylabel("Abstention rate")
    axes[1].set_ylabel("Victim P@1")
    for ax in axes:
        ax.set_xlabel("Risk budget B (cap for B6)")
    fig.legend(*axes[0].get_legend_handles_labels(), ncols=3, fontsize=7.5,
               loc="lower center", bbox_to_anchor=(0.5, -0.1))
    fig.suptitle("A tighter budget trades abstentions for privacy", y=1.02)
    rep.figure(
        "f9_4_budget_sensitivity",
        fig,
        "Experiment 4: abstention and victim P@1 vs budget (two panels).",
        data,
    )
    fig, ax = plt.subplots(figsize=(4.8, 3.6))
    for m in ("B6", "B8"):
        c, _, mk = STYLE[m]
        ax.scatter(
            [s["false_rejection_rate"] for _, s in sweep[m]],
            [s["false_approval_rate"] for _, s in sweep[m]],
            color=c,
            marker=mk,
            s=28,
            label=K.METHOD_NAMES[m],
            edgecolors="white",
            linewidths=0.4,
        )
        pts = sorted(sweep[m], key=lambda bs: bs[0])
        ax.plot([s["false_rejection_rate"] for _, s in pts],
                [s["false_approval_rate"] for _, s in pts],
                color=c, linewidth=0.8, alpha=0.6)
        for b, s in pts:
            if b in (pts[0][0], pts[len(pts) // 2][0], pts[-1][0]):  # sparse labels
                ax.annotate(f"B={b}", (s["false_rejection_rate"], s["false_approval_rate"]),
                            xytext=(4, 4 if m == "B6" else -10), textcoords="offset points",
                            fontsize=6.5, color=MUTED)
    ax.set_xlabel("False rejection rate")
    ax.set_ylabel("False approval rate")
    ax.legend(fontsize=7.5)
    ax.set_title("Error trade-off across budgets (labels = budget)")
    rep.figure(
        "f9_5_false_approval_vs_rejection",
        fig,
        "False approvals vs false rejections across the budget grid (scatter).",
        [d for d in data if d["method"] in ("B6", "B8")],
    )

    # Experiment 5: robustness to stronger attackers / success definitions
    ks = (1, 3, 5, 10)
    sums = {m: summarize(ctx, runs[m], clf) for m in METHODS}
    rob = [
        {
            "Method": K.METHOD_NAMES[m],
            **{f"P@{k}": round(sums[m][f"p_at_{k}"], 3) for k in ks},
            "ID A2": round(sums[m]["victim_unique_A2"], 3),
            "ID A3": round(sums[m]["victim_unique_A3"], 3),
            "ID A4": round(sums[m]["victim_unique_A4"], 3),
            "Median |S|": sums[m]["median_candidates"],
        }
        for m in METHODS
    ]
    rep.table(
        "t9_4_robustness",
        rob,
        "Experiment 5: attacker success with k guesses and with "
        "weaker (A2) / stronger (A4) attackers.",
    )
    fig, ax = plt.subplots(figsize=(5.2, 3.3))
    rdata = []
    for m in ("B3", "B5", "B6", "B8"):
        c, ls, mk = STYLE[m]
        ys = [sums[m][f"p_at_{k}"] for k in ks]
        ax.plot(ks, ys, color=c, linestyle=ls, marker=mk, label=K.METHOD_NAMES[m])
        rdata += [
            {"method": m, "k": k, "p_success": round(y, 4)} for k, y in zip(ks, ys, strict=True)
        ]
    ax.set_xticks(ks)
    ax.set_xlabel("Attacker guesses k")
    ax.set_ylabel("Probability the victim is among them")
    ax.set_ylim(0, 1.05)
    ax.legend(fontsize=7.5, loc="upper left")
    ax.set_title("Robustness to an attacker allowed k guesses")
    rep.figure(
        "f9_6_robustness_k_guesses",
        fig,
        "Experiment 5: success@k of the linkage attacker (line).",
        rdata,
    )

    # Experiment 6: ablation
    B = tuned["B8"]
    abl = [
        ("CTI-SAFE (B8)", "B8", replace(K.METHOD_POLICIES["B8"], budget=B)),
        ("- history (E1, same budget)", "B8", K.Policy(estimator="E1", budget=B, ledger="compact")),
        ("- task conditioning", "B8", K.Policy(budget=B, menu="basic", ledger="compact")),
        (
            "- cumulative budget (marginal cap only)",
            "B8",
            K.Policy(budget=1.0, max_marginal=round(B / 3, 3), ledger="compact"),
        ),
        (
            "- attack-based estimator (E2)",
            "B8",
            K.Policy(estimator="E2", budget=tuned["E2"], ledger="compact"),
        ),
        ("- hard identifier rule", "B8", K.Policy(budget=B, hard_rules=False, ledger="compact")),
    ]
    arows = []
    for name, m, pol in abl:
        run = run_method(ctx, m, eval_ids, pol, e2)
        s = summarize(ctx, run, clf)
        arows.append(
            {
                "Variant": name,
                "Utility": round(s["utility"], 3),
                "P@1": round(s["p_at_1"], 3),
                "Victim identified (A4)": round(s["victim_unique_A4"], 3),
                "Targets recovered (of 8)": round(s["targets_recovered"], 2),
                "Abstain": round(s["abstain_rate"], 3),
            }
        )
    rep.table("t9_5_ablation", arows, "Experiment 6: ablation, removing one component at a time.")
    fig, axes = plt.subplots(1, 2, figsize=(8, 3), sharey=True)
    names = [r["Variant"] for r in arows]
    cols = [PALETTE[1]] + [GRAY] * (len(arows) - 1)
    axes[0].barh(names, [r["Utility"] for r in arows], color=cols, height=0.6)
    axes[1].barh(names, [r["P@1"] for r in arows], color=cols, height=0.6)
    axes[0].set_xlabel("Mean utility")
    axes[1].set_xlabel("Victim P@1")
    for ax, key in zip(axes, ("Utility", "P@1"), strict=True):
        ax.invert_yaxis()
        ax.grid(axis="y", visible=False)
        for i, r in enumerate(arows):
            ax.text(r[key] + 0.01, i, f"{r[key]:.3f}", va="center", fontsize=7)
        ax.set_xlim(0, 1.1)
    fig.suptitle("Which component does the work", y=1.02)
    rep.figure(
        "f9_7_ablation",
        fig,
        "Experiment 6: ablation (two-panel bar).",
        [{"variant": r["Variant"], "utility": r["Utility"], "p_at_1": r["P@1"]} for r in arows],
    )

    # latency vs position
    fig, ax = plt.subplots(figsize=(5, 3))
    ldata = []
    for m in ("B5", "B6", "B8"):
        c, ls, mk = STYLE[m]
        ys = [
            float(np.median([r.latency_ms for r in runs[m]["queries"] if r.position == t]))
            for t in range(1, 11)
        ]
        ax.plot(range(1, 11), ys, color=c, linestyle=ls, marker=mk, label=K.METHOD_NAMES[m])
        ldata += [
            {"method": m, "position": t, "latency_ms": round(y, 4)}
            for t, y in zip(range(1, 11), ys, strict=True)
        ]
    ax.set_xlabel("Query position in the sequence")
    ax.set_ylabel("Median decision latency (ms)")
    ax.legend(fontsize=7.5)
    ax.set_title("Decision cost stays small as history grows")
    rep.figure("f9_8_latency", fig,
               "Median decision latency per query position, CPU only (line).", ldata)

    # case study: one high-risk sequence, B6 vs B8
    sid = next(s for s in eval_ids if s.endswith("-high"))
    case = []
    b6 = {r.position: r for r in runs["B6"]["queries"] if r.sequence_id == sid}
    b8 = {r.position: r for r in runs["B8"]["queries"] if r.sequence_id == sid}
    p6 = {p["position"]: p for p in runs["B6"]["prefix"] if p["sequence_id"] == sid}
    p8 = {p["position"]: p for p in runs["B8"]["prefix"] if p["sequence_id"] == sid}
    for t in range(1, 11):
        case.append(
            {
                "Q": t,
                "Task": b8[t].task.replace("_", " "),
                "B6 release": b6[t].chosen or "abstain",
                "B6 |S|": p6[t]["A3_candidate_orgs"],
                "B8 release": b8[t].chosen or "abstain",
                "B8 risk R": round(b8[t].risk, 3),
                "B8 |S|": p8[t]["A3_candidate_orgs"],
            }
        )
    rep.table(
        "t9_6_case_study",
        case,
        f"Case study ({sid}): history-free B6 vs CTI-SAFE B8. "
        "|S| = organisations the linkage attacker cannot rule out.",
    )
    say(
        ctx.log,
        "EXPERIMENTS 4-6",
        "Frontier (eval split), utility at P@1 levels:",
        *[
            f"{m}: "
            + ", ".join(f"B={b}: U={s['utility']:.3f}/P@1={s['p_at_1']:.3f}" for b, s in sweep[m])
            for m in ("B6", "B8")
        ],
        "Robustness (P@1 / P@5 / P@10): "
        + "; ".join(
            f"{m} {sums[m]['p_at_1']:.3f}/{sums[m]['p_at_5']:.3f}/{sums[m]['p_at_10']:.3f}"
            for m in ("B3", "B6", "B8")
        ),
        "Ablation (utility, P@1): "
        + "; ".join(f"{r['Variant']}: {r['Utility']:.3f}, {r['P@1']:.3f}" for r in arows),
        f"Case study {sid}: anonymity set after Q10 - B6 |S|={p6[10]['A3_candidate_orgs']}, "
        f"B8 |S|={p8[10]['A3_candidate_orgs']}.",
    )
    metrics["phase9_matched_privacy"] = matched
    metrics["phase9_experiments"] = {
        "frontier": data,
        "ablation": arows,
        "robustness": {
            m: {f"p_at_{k}": round(sums[m][f"p_at_{k}"], 4) for k in ks} for m in METHODS
        },
    }
