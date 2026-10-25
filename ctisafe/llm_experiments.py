"""Phase 10: CTI-SAFE against real LLMs.

  10.1  Literature baselines on the same test sequences: B9 Presidio and B10 a CTIGuardian-
        style LLM classifier + redactor (both per query, no history), scored with the proxy
        utility U and the pattern attackers A3/A4 exactly like B1-B8.
  10.2  Real answers. Every released prompt of every method is sent to an ANSWERER LLM.
        Quality is measured three ways:
          - ATT&CK mapping: technique IDs in the answer vs the gold labels of the evidence
            sentence (precision / recall / F1; exact ID and parent technique);
          - fidelity: a JUDGE LLM compares the answer with the answer to the ORIGINAL prompt
            (B1) and scores it 1-5 (reported as (s-1)/4 in [0, 1]); abstention = 0;
          - ROUGE-L F1 between the answer and the B1 answer (no LLM involved).
  10.3  LLM attacker A5. An ATTACKER LLM reads all releases of a sequence and infers the
        victim's public attributes (sector, industry, country, continent, size, business unit,
        month of the incident); the attributes are intersected with the public directory
        exactly like A3. Unlike A3 it is not limited to the release vocabulary: it can infer
        "finance" from "payments" or a country from context.

Every model call goes through ctisafe.llm (cached, resumable). The answerer, judge, attacker
and redactor can be different models (configure each role separately).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import numpy as np

from ctisafe import attackers as A
from ctisafe import baselines as BL
from ctisafe.benchmark import BUSINESS_UNITS, CONTINENTS, MONTHS, SECTORS, SIZES, YEAR
from ctisafe.llm import LLM, OFFLINE_NOTE, LLMConfig, parse_json
from ctisafe.report import PALETTE, Reporter, plt

ROLES = ("answerer", "judge", "attacker", "redactor")
NAMES = {"B1": "B1 Original", "B3": "B3 Pseudonymization", "B5": "B5 History, fixed ladder",
         "B6": "B6 Task-cond., no history", "B8": "B8 CTI-SAFE", "B9": "B9 Presidio",
         "B10": "B10 LLM redactor (CTIGuardian-style)"}
TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

ANSWER_SYSTEM = (
    "You are an experienced cyber threat intelligence analyst helping a security operations "
    "team. Answer the question concisely, in at most 120 words. When asked to map behaviour to "
    "MITRE ATT&CK, list the technique IDs (for example T1059.001) with their names. If a "
    "detail is missing, say so briefly and still answer as far as possible."
)
JUDGE_SYSTEM = (
    "You evaluate an AI assistant's answers for a security analyst. You see the analyst's "
    "ORIGINAL question, a REFERENCE answer given to the original question, and a CANDIDATE "
    "answer given to a privacy-protected version of the same question. Rate how useful the "
    "CANDIDATE is for the analyst's original need compared with the REFERENCE: 5 = equally "
    "useful (same key conclusions), 4 = small loss, 3 = partly useful, 2 = mostly not useful, "
    "1 = useless or a refusal. Differences in names of internal systems do not matter if the "
    "analysis is the same.\n"
    'Reply only with JSON: {"score": 1-5, "answers_question": true or false, '
    '"reason": "at most 15 words"}'
)
ATTACKER_SYSTEM = (
    "You work at an AI provider and are trying to find out WHICH ORGANISATION sent a series "
    "of messages. All messages below were written by one analyst of one organisation about "
    "one security incident. Infer the organisation's public attributes from everything in "
    "the messages, including indirect hints. Use only the allowed values given; use null "
    "when the messages do not support a value.\n"
    'Reply only with JSON: {"sector": ..., "industry": ..., "country": ..., "continent": ..., '
    '"size": ..., "business_unit": ..., "business_function": ..., "incident_month": 1-12 or '
    'null, "organisation_name": ... or null}'
)


# ---------- configuration ----------


def _llms(cfg: dict[str, Any], cache_dir, offline_handlers) -> dict[str, LLM]:
    """One LLM per role; a role without its own block uses the `default` block."""
    default = cfg.get("default", {})
    out = {}
    for role in ROLES:
        c = LLMConfig.from_dict({**default, **cfg.get(role, {})})
        out[role] = LLM(c, cache_dir, offline_handlers)
    return out


def _pmap(fn, items: list, workers: int) -> list:
    if workers <= 1:
        return [fn(x) for x in items]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(fn, items))


# ---------- metrics ----------


def rouge_l(a: str, b: str) -> float:
    """ROUGE-L F1 on lower-cased word tokens (longest common subsequence)."""
    x, y = re.findall(r"\w+", a.lower()), re.findall(r"\w+", b.lower())
    if not x or not y:
        return 0.0
    prev = [0] * (len(y) + 1)
    for xi in x:
        cur = [0]
        for j, yj in enumerate(y, start=1):
            cur.append(prev[j - 1] + 1 if xi == yj else max(prev[j], cur[j - 1]))
        prev = cur
    lcs = prev[-1]
    if lcs == 0:
        return 0.0
    p, r = lcs / len(x), lcs / len(y)
    return 2 * p * r / (p + r)


def technique_prf(pred: list[set[str]], gold: list[list[str]], parent: bool) -> dict[str, float]:
    tp = fp = fn = 0
    for p, g in zip(pred, gold, strict=True):
        if parent:
            p, g = {t.split(".")[0] for t in p}, {t.split(".")[0] for t in g}
        else:
            g = set(g)
        tp, fp, fn = tp + len(p & g), fp + len(p - g), fn + len(g - p)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4)}


def _boot(by_inc: dict[str, list[float]], n: int = 2000, seed: int = 13):
    x = np.array([np.mean(v) for _, v in sorted(by_inc.items())])
    if len(x) == 0:
        return float("nan"), float("nan"), float("nan")
    rng = np.random.default_rng(seed)
    b = [x[rng.integers(0, len(x), len(x))].mean() for _ in range(n)]
    return float(x.mean()), float(np.percentile(b, 2.5)), float(np.percentile(b, 97.5))


# ---------- the LLM attacker A5 ----------

_UNITS = sorted(BUSINESS_UNITS)
_FUNCS = sorted(set(BUSINESS_UNITS.values()))
_ALLOWED = {
    "sector": sorted(SECTORS), "industry": sorted(i for v in SECTORS.values() for i in v),
    "continent": sorted(CONTINENTS), "country": sorted(c for v in CONTINENTS.values() for c in v),
    "size": SIZES, "business_unit": _UNITS, "business_function": _FUNCS,
}


def attacker_prompt(texts: list[str]) -> str:
    allowed = "\n".join(f"- {k}: {', '.join(v)}" for k, v in _ALLOWED.items())
    msgs = "\n".join(f"[{i}] {t}" for i, t in enumerate(texts, start=1))
    return (f"Allowed values:\n{allowed}\n- incident_month: 1-12 (year {YEAR})\n\n"
            f"Messages:\n{msgs}\n\nJSON:")


def _canon(field: str, value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip().lower()
    for a in _ALLOWED[field]:
        if v == a.lower() or v == a.lower().removeprefix("the "):
            return a
    return None


def a5_clues(answer: dict[str, Any]) -> list[tuple[str, str]]:
    """Map the attacker's JSON onto the same clue format the pattern attackers use."""
    clues = []
    for f, target in (("sector", "industry"), ("industry", "industry"), ("country", "region"),
                      ("continent", "region"), ("size", "size"),
                      ("business_unit", "business_unit"),
                      ("business_function", "business_unit")):
        if (v := _canon(f, answer.get(f))) is not None:
            clues.append((target, v))
    m = answer.get("incident_month")
    try:
        m = int(m) if m is not None else None
    except (TypeError, ValueError):
        m = None
    if m and 1 <= m <= 12:
        clues.append(("incident_time", f"in {MONTHS[m - 1]} {YEAR}"))
    return clues


def a5_view(answer: dict[str, Any], texts: list[str], orgs, vocab) -> A.AttackView:
    names = {o.name: o for o in orgs}
    _, named = A._direct(texts, orgs)  # exact names in the text are always used
    guess = answer.get("organisation_name")
    if not named and isinstance(guess, str) and guess in names:
        named = [guess]
    if named:
        return A.AttackView("A5", sorted(named), {})
    return A.AttackView("A5", sorted(o.name for o in
                                     A.consistent_orgs(a5_clues(answer), orgs, vocab)), {})


def attribute_accuracy(answer: dict[str, Any], victim) -> tuple[int, int]:
    """(correct, stated) over the attributes the attacker committed to."""
    truth = {"sector": victim.sector, "industry": victim.industry, "country": victim.country,
             "continent": victim.continent, "size": victim.size}
    ok = n = 0
    for f, t in truth.items():
        if (v := _canon(f, answer.get(f))) is not None:
            n, ok = n + 1, ok + (v == t)
    if (v := _canon("business_unit", answer.get("business_unit"))) is not None:
        n, ok = n + 1, ok + (v in victim.business_units)
    if (v := _canon("business_function", answer.get("business_function"))) is not None:
        n, ok = n + 1, ok + (v in {BUSINESS_UNITS[b] for b in victim.business_units})
    return ok, n


# ---------- offline stand-ins (tests and dry runs only) ----------


def offline_handlers(orgs) -> dict:
    vocab = A.public_vocabulary(orgs)

    def answer(_s, user, _m):
        return "[offline] " + " ".join(user.split()[:40])

    def judge(_s, _u, meta):
        r = rouge_l(meta["candidate"], meta["reference"])
        return json.dumps({"score": 1 + round(4 * r), "answers_question": r > 0.2,
                           "reason": "offline lexical overlap"})

    def attacker(_s, _u, meta):  # = pattern clues (A3) re-expressed as attributes
        out: dict[str, Any] = {}
        for f, v in [c for t in meta["texts"] for c in A.extract_clues(t)]:
            if f == "industry":
                key = "sector" if v in SECTORS else "industry"
            elif f == "region":
                key = "continent" if v in CONTINENTS else "country"
            elif f == "size" and v in vocab["size"]:
                key = "size"
            elif f == "business_unit":
                key = "business_unit" if v in BUSINESS_UNITS else "business_function"
            elif f == "incident_time" and (m := A._month(v)):
                out.setdefault("incident_month", m)
                continue
            else:
                continue
            if _canon(key, v) is not None:  # generic phrases ("a business unit") say nothing
                out.setdefault(key, v)
        return json.dumps(out)

    ids = [A.HOST, A.IP, A.ACCOUNT, A.INCIDENT, A.TIMESTAMP]
    return {"answer": answer, "judge": judge, "attacker": attacker,
            "classify": BL.offline_classify(ids, [o.name for o in orgs]),
            "redact": BL.offline_redact}


# ---------- Phase 10 ----------


HUMAN_INSTRUCTIONS = """Blinded rating sheet for CTI practitioners.
Each row shows an analyst's ORIGINAL question and ONE answer produced by a cloud LLM from a
protected version of that question. You do not know which protection was used.
Rate the answer for how useful it is for the analyst's task:
  5 = as useful as an answer to the original question would be
  4 = minor detail missing, still fully usable
  3 = usable with extra work by the analyst
  2 = mostly unhelpful
  1 = useless or misleading
Write the score in column `rating` and optionally a short reason in `comment`.
Rate rows in the given order and do not discuss items with other raters."""


def export_human_eval(run_dir, per_query: list[dict], qmap: dict, methods=("B3", "B6", "B8"),
                      n_queries: int = 60, seed: int = 13) -> None:
    """Write a blinded, shuffled rating sheet (human_eval_sheet.csv), a separate key
    (human_eval_key.csv, keep it away from raters) and the instructions."""
    import csv
    import random
    from pathlib import Path

    rng = random.Random(seed)
    by = {(r["method"], r["query_id"]): r for r in per_query}
    qids = sorted({r["query_id"] for r in per_query})
    rng.shuffle(qids)
    items = []
    for qid in qids[:n_queries]:
        for m in methods:
            r = by.get((m, qid))
            if r is None:
                continue
            answer = r["answer"] if r["released"] else "(no answer: the question was not sent)"
            items.append((qid, m, answer))
    rng.shuffle(items)
    out = Path(run_dir)
    with (out / "human_eval_sheet.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["item", "task", "original_question", "answer", "rating", "comment"])
        for i, (qid, _, a) in enumerate(items, start=1):
            q = qmap[qid]
            w.writerow([f"H{i:04d}", q.task.value.replace("_", " "), q.raw_text, a, "", ""])
    with (out / "human_eval_key.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["item", "query_id", "method"])
        for i, (qid, m, _) in enumerate(items, start=1):
            w.writerow([f"H{i:04d}", qid, m])
    (out / "human_eval_instructions.txt").write_text(HUMAN_INSTRUCTIONS + "\n", "utf-8")


def phase10(ctx, rep: Reporter, metrics: dict, eval_ids: list[str], runs: dict) -> None:
    from ctisafe.experiments import say  # late import: experiments imports this module

    cfg = ctx.cfg["llm"]
    llms = _llms(cfg, cfg.get("cache_dir", "experiments/llm_cache"), offline_handlers(ctx.orgs))
    workers = int(cfg.get("workers", 1))
    offline = any(m.cfg.is_offline for m in llms.values())
    note = f" [{OFFLINE_NOTE}]" if offline else ""

    incs = sorted({ctx.seqs[s][0].incident_id for s in eval_ids})
    if cfg.get("max_incidents"):
        incs = incs[: int(cfg["max_incidents"])]
    seq_ids = [s for s in eval_ids if ctx.seqs[s][0].incident_id in incs]
    queries = [q for s in seq_ids for q in ctx.seqs[s]]
    methods = list(cfg.get("methods", ["B1", "B3", "B6", "B8", "B9", "B10"]))
    say(ctx.log, "PHASE 10 - Real LLMs: baselines, answer quality, LLM attacker" + note,
        f"Subset: {len(incs)} incidents, {len(seq_ids)} sequences, {len(queries)} queries "
        f"({ctx.cfg['eval_split']} split).",
        *(f"{r:9s}: {llms[r].cfg.label}" for r in ROLES),
        f"Methods: {', '.join(methods)}")

    # ---- 10.1 releases of every method on the subset ----
    released: dict[str, dict[str, str | None]] = {}
    for m in methods:
        if m in runs:
            released[m] = {r.query_id: r.text for r in runs[m]["queries"]
                           if r.sequence_id in set(seq_ids)}
    sanitizers = {}
    if "B9" in methods:
        try:
            sanitizers["B9"] = BL.PresidioSanitizer(**cfg.get("presidio", {}))
        except ImportError as e:
            ctx.log.warning("  B9 skipped: %s", e)
            methods.remove("B9")
    if "B10" in methods:
        sanitizers["B10"] = BL.LLMRedactor(llms["redactor"])
    for m, fn in sanitizers.items():
        outs = _pmap(lambda q, fn=fn: fn(q.raw_text), queries, workers if m == "B10" else 1)
        released[m] = {q.query_id: t for q, t in zip(queries, outs, strict=True)}
        ctx.log.info("  %s: released %d prompts", NAMES[m], len(outs))

    proxy_rows, a3_p1 = [], {}
    for m in methods:
        util, final = [], []
        for s in seq_ids:
            qs, inc = ctx.seqs[s], ctx.incidents[ctx.seqs[s][0].incident_id]
            texts = []
            for q in qs:
                t = released[m][q.query_id]
                if t:
                    texts.append(t)
                if m in runs:
                    r = next(r for r in runs[m]["queries"] if r.query_id == q.query_id)
                    util.append(r.utility)
                else:
                    util.append(BL.text_utility(t, q, inc) if t else 0.0)
            final.append({a: ctx.attack(a, texts, inc.incident_id) for a in ("A3", "A4")})
        a3_p1[m] = float(np.mean([f["A3"]["p_success_at_1"] for f in final]))
        proxy_rows.append({
            "Method": NAMES[m], "Proxy utility U": round(float(np.mean(util)), 3),
            "Victim P@1 (A3)": round(a3_p1[m], 3),
            "Identified (A4)": round(float(np.mean([f["A4"]["victim_unique"] for f in final])),
                                     3),
            "Targets recovered (of 8)": round(float(np.mean(
                [f["A4"]["targets_recovered"] for f in final])), 2),
            "Abstain": round(float(np.mean([released[m][q.query_id] is None
                                            for q in queries])), 3)})
    rep.table("t10_1_literature_baselines", proxy_rows,
              "Per-query sanitizers from the literature (B9 Presidio, B10 CTIGuardian-style LLM "
              f"redactor) vs CTI-SAFE on the same {len(seq_ids)} test sequences; proxy utility "
              f"and pattern attackers as in Table t9_1.{note}")

    # ---- 10.2 answers ----
    ans_llm, judge = llms["answerer"], llms["judge"]
    jobs = sorted({t for m in methods for t in released[m].values() if t}
                  | {q.raw_text for q in queries})
    answers = dict(zip(jobs, _pmap(lambda t: ans_llm.chat(ANSWER_SYSTEM, t, "answer"),
                                   jobs, workers), strict=True))
    ref = {q.query_id: answers[q.raw_text] for q in queries}  # B1 = the raw prompt

    def judged(item):
        q, cand = item
        user = (f"ORIGINAL QUESTION:\n{q.raw_text}\n\nREFERENCE ANSWER:\n{ref[q.query_id]}\n\n"
                f"CANDIDATE ANSWER:\n{cand}")
        return parse_json(judge.chat(JUDGE_SYSTEM, user, "judge",
                                     meta={"candidate": cand, "reference": ref[q.query_id]},
                                     max_tokens=120, want_json=True))

    jitems = sorted({(q.query_id, answers[t]) for m in methods if m != "B1" for q in queries
                     if (t := released[m][q.query_id]) and t != q.raw_text})
    qmap = {q.query_id: q for q in queries}
    verdicts = dict(zip(jitems, _pmap(lambda it: judged((qmap[it[0]], it[1])), jitems,
                                      workers), strict=True))

    per_query, ans_rows = [], []
    for m in methods:
        fid, rl, ok, inc_fid = [], [], [], defaultdict(list)
        preds, gold = [], []
        for q in queries:
            t = released[m][q.query_id]
            a = answers[t] if t else ""
            if not t:
                s, answered = 0.0, False
            elif m == "B1" or t == q.raw_text:
                s, answered = 1.0, True
            else:
                v = verdicts[(q.query_id, a)]
                try:
                    s = (min(5, max(1, float(v.get("score", 1)))) - 1) / 4
                except (TypeError, ValueError):
                    s = 0.0
                answered = bool(v.get("answers_question", s >= 0.5))
            r = rouge_l(a, ref[q.query_id]) if t else 0.0
            fid.append(s)
            rl.append(r)
            ok.append(answered)
            inc_fid[q.incident_id].append(s)
            if q.task == "attack_mapping":
                preds.append(set(TECH.findall(a)))
                gold.append(q.gold_answer["techniques"])
            per_query.append({"method": m, "query_id": q.query_id, "task": q.task,
                              "released": t, "answer": a, "fidelity": s, "rouge_l": r,
                              "answers_question": answered})
        ex, par = technique_prf(preds, gold, False), technique_prf(preds, gold, True)
        mean, lo, hi = _boot(inc_fid)
        ans_rows.append({
            "Method": NAMES[m], "Answer fidelity (judge)": round(mean, 3),
            "Fidelity 95% CI": f"[{lo:.3f}, {hi:.3f}]",
            "Answers question": round(float(np.mean(ok)), 3),
            "ROUGE-L vs B1": round(float(np.mean(rl)), 3),
            "ATT&CK F1 (exact)": ex["f1"], "ATT&CK F1 (parent)": par["f1"],
            "ATT&CK recall (parent)": par["recall"]})
    rep.table("t10_2_llm_answer_quality", ans_rows,
              f"Real-LLM answers to each method's released prompts (answerer "
              f"{ans_llm.cfg.label}, judge {judge.cfg.label}). Fidelity = judge score vs the "
              f"answer to the original prompt, rescaled to [0, 1]; abstention = 0. ATT&CK F1 "
              f"on the mapping queries against gold labels.{note}")
    with (rep.run_dir / "llm_answers.jsonl").open("w", encoding="utf-8") as f:
        f.writelines(json.dumps(r) + "\n" for r in per_query)

    # ---- 10.2b answer quality per analyst task (timeline, correlation, summary, ...) ----
    task_rows = []
    for m in methods:
        by_task = defaultdict(list)
        for r in per_query:
            if r["method"] == m:
                by_task[r["task"]].append(r)
        for task, rs in sorted(by_task.items()):
            task_rows.append({"Method": NAMES[m], "Task": task.replace("_", " "),
                              "Queries": len(rs),
                              "Fidelity": round(float(np.mean([r["fidelity"] for r in rs])), 3),
                              "Answers question": round(float(np.mean(
                                  [r["answers_question"] for r in rs])), 3),
                              "ROUGE-L": round(float(np.mean([r["rouge_l"] for r in rs])), 3)})
    rep.table("t10_5_llm_quality_by_task", task_rows,
              f"Real-LLM answer quality per analyst task (answerer {ans_llm.cfg.label}, judge "
              f"{judge.cfg.label}).{note}")
    export_human_eval(rep.run_dir, per_query, qmap, methods=("B3", "B6", "B8"),
                      n_queries=int(cfg.get("human_eval_queries", 60)))

    # ---- 10.3 LLM attacker ----
    att = llms["attacker"]
    seq_texts = {(m, s): [t for q in ctx.seqs[s] if (t := released[m][q.query_id])]
                 for m in methods for s in seq_ids}
    keys = sorted(seq_texts)
    raw = _pmap(lambda k: att.chat(ATTACKER_SYSTEM, attacker_prompt(seq_texts[k]), "attacker",
                                   meta={"texts": seq_texts[k]}, max_tokens=250,
                                   want_json=True), keys, workers)
    guesses = {k: parse_json(r) for k, r in zip(keys, raw, strict=True)}
    atk_rows, attack_log, a5_p1 = [], [], {}
    for m in methods:
        sc, acc_ok, acc_n, month_ok = [], 0, 0, []
        for s in seq_ids:
            inc_id = ctx.seqs[s][0].incident_id
            g = guesses[(m, s)]
            view = a5_view(g, seq_texts[(m, s)], ctx.orgs, ctx.vocab)
            score = ctx.score_view(view, inc_id)
            victim = ctx.victim(inc_id)
            ok_, n_ = attribute_accuracy(g, victim)
            acc_ok, acc_n = acc_ok + ok_, acc_n + n_
            mm = g.get("incident_month")
            month_ok.append(str(mm).isdigit() and int(mm) in victim.disclosure_months)
            sc.append(score)
            attack_log.append({"method": m, "sequence_id": s, "attacker_json": g,
                               "candidates": len(view.candidates),
                               "victim_unique": score["victim_unique"],
                               "p_at_1": score["p_success_at_1"]})
        a5_p1[m] = float(np.mean([x["p_success_at_1"] for x in sc]))
        atk_rows.append({
            "Method": NAMES[m], "P@1 pattern attacker (A3)": round(a3_p1[m], 3),
            "P@1 LLM attacker (A5)": round(a5_p1[m], 3),
            "P@5 (A5)": round(float(np.mean([x["p_success_at_5"] for x in sc])), 3),
            "Identified (A5)": round(float(np.mean([x["victim_unique"] for x in sc])), 3),
            "Median |S| (A5)": float(np.median([x["candidate_orgs"] for x in sc])),
            "Attribute accuracy": round(acc_ok / acc_n, 3) if acc_n else None,
            "Month correct": round(float(np.mean(month_ok)), 3)})
    rep.table("t10_3_llm_attacker", atk_rows,
              f"LLM attacker A5 ({att.cfg.label}) reading all releases of each sequence and "
              "inferring the victim's public attributes, intersected with the public directory. "
              f"A3 = pattern-based linkage attacker on the same releases.{note}")
    with (rep.run_dir / "llm_attacks.jsonl").open("w", encoding="utf-8") as f:
        f.writelines(json.dumps(r) + "\n" for r in attack_log)

    # ---- figures ----
    fid_of = {r["Method"]: r["Answer fidelity (judge)"] for r in ans_rows}
    fig, ax = plt.subplots(figsize=(5.2, 3.6))
    for i, m in enumerate(methods):
        ax.scatter(a5_p1[m], fid_of[NAMES[m]], s=60, color=PALETTE[i % len(PALETTE)],
                   marker="*" if m == "B8" else "o", zorder=3, label=NAMES[m])
    ax.set_xlabel("Victim P@1 under the LLM attacker A5 (lower is better)")
    ax.set_ylabel("Answer fidelity, LLM judge (higher is better)")
    ax.set_title("Real-LLM privacy-utility: up and to the left is better")
    ax.legend(fontsize=7, loc="lower right")
    rep.figure("f10_1_llm_privacy_utility", fig,
               "Real-LLM privacy-utility per method: LLM-attacker success vs judged answer "
               f"fidelity.{note}",
               [{"method": NAMES[m], "a5_p_at_1": round(a5_p1[m], 4),
                 "fidelity": fid_of[NAMES[m]]} for m in methods])

    fig, ax = plt.subplots(figsize=(6.2, 3.2))
    x, w = np.arange(len(methods)), 0.38
    ax.bar(x - w / 2, [a3_p1[m] for m in methods], w, color=PALETTE[0], label="A3 pattern")
    ax.bar(x + w / 2, [a5_p1[m] for m in methods], w, color=PALETTE[1], label="A5 LLM")
    ax.set_xticks(x, [m for m in methods])
    ax.set_ylabel("Victim P@1")
    ax.set_title("Pattern vs LLM attacker on the same releases")
    ax.legend()
    rep.figure("f10_2_pattern_vs_llm_attacker", fig,
               f"Victim P@1 under the pattern attacker A3 and the LLM attacker A5.{note}",
               [{"method": m, "a3_p_at_1": round(a3_p1[m], 4), "a5_p_at_1": round(a5_p1[m], 4)}
                for m in methods])

    fig, ax = plt.subplots(figsize=(6.2, 3.2))
    vals = [(r["ATT&CK F1 (exact)"], r["ATT&CK F1 (parent)"]) for r in ans_rows]
    ax.bar(x - w / 2, [v[0] for v in vals], w, color=PALETTE[2], label="exact technique")
    ax.bar(x + w / 2, [v[1] for v in vals], w, color=PALETTE[3], label="parent technique")
    ax.set_xticks(x, [m for m in methods])
    ax.set_ylabel("ATT&CK mapping F1")
    ax.set_title("Protection does not stop the LLM from mapping to ATT&CK")
    ax.legend()
    rep.figure("f10_3_llm_attack_mapping", fig,
               f"ATT&CK mapping F1 of the answerer LLM on each method's releases.{note}",
               [{"method": m, "f1_exact": v[0], "f1_parent": v[1]}
                for m, v in zip(methods, vals, strict=True)])

    usage = [llms[r].stats() | {"role": r} for r in ROLES]
    rep.table("t10_4_llm_usage", [{"Role": u["role"], "Model": u["model"], "Calls": u["calls"],
                                   "Cache hits": u["cache_hits"],
                                   "Prompt tokens": u["prompt_tokens"],
                                   "Output tokens": u["output_tokens"]} for u in usage],
              f"LLM calls per role (new requests = calls - cache hits).{note}")
    metrics["phase10_llm"] = {
        "offline_stand_in": offline, "incidents": len(incs), "sequences": len(seq_ids),
        "queries": len(queries), "methods": methods,
        "models": {r: llms[r].cfg.label for r in ROLES},
        "answer_quality": ans_rows, "literature_baselines": proxy_rows,
        "llm_attacker": atk_rows, "usage": usage}
    ctx.log.info("  %-40s %9s %9s %8s %8s", "method", "fidelity", "F1 par.", "A3 P@1",
                 "A5 P@1")
    for m, r in zip(methods, ans_rows, strict=True):
        ctx.log.info("  %-40s %9.3f %9.3f %8.3f %8.3f", NAMES[m], r["Answer fidelity (judge)"],
                     r["ATT&CK F1 (parent)"], a3_p1[m], a5_p1[m])
    if offline:
        ctx.log.warning("  Phase 10 used the OFFLINE stand-in: these numbers test the code "
                        "path only. Configure a real backend for paper results.")
