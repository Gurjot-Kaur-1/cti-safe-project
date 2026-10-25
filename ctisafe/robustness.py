"""Phase 11: robustness experiments that stress the assumptions behind the guarantee.

Each experiment answers one reviewer question and writes tables t11_* and figures f11_*.

  11.1  attackers that are NOT the estimator: a Bayesian ranker with a breach-feed prior
        (A6), a lexical attacker with its own keyword extractor that reads the whole text
        (A7), attackers with side information the gateway does not model (A8, k = 1, 2), and
        a white-box minimality attacker that knows the algorithm and inverts its decisions
        (A9)
  11.2  directory errors: the gateway counts organisations in a stale or padded directory
        while the attacker uses the true one; how often is the claimed floor violated?
  11.3  a simulatable controller (B11, after simulatable auditing): every decision depends
        only on what was already released, never on the victim's own values
  11.4  utility-parameter sensitivity (alpha, tau) at matched privacy
  11.5  abstention and task completion per task type
  11.6  longer investigations and cross-incident linkage, with sequence-, incident- and
        organisation-scoped ledgers
  11.7  5-fold cross-validation over all incidents and leave-one-sector-out tuning, with
        incident-level effect sizes
  11.8  other universes: size 200 / 800 / 1600 and correlated attributes

Nothing here reads the answer key: victims are the incident's own organisation
(`Incident.org_id`, which the gateway of that organisation knows), and every attacker reads
only released text plus its own public knowledge.
"""

from __future__ import annotations

import itertools
import math
import random
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Any

import numpy as np

from ctisafe import attackers as A
from ctisafe import benchmark as BM
from ctisafe import candidates as C
from ctisafe import controller as K
from ctisafe import ledger as LG
from ctisafe import risk as RK
from ctisafe import utility as UT
from ctisafe.report import PALETTE, Reporter, plt
from ctisafe.schemas import Decision, Incident, LedgerEntry, Org, Query

BUDGETS = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]
INDS = {i for v in BM.SECTORS.values() for i in v}
SECS = set(BM.SECTORS)
CTRY = {c for v in BM.CONTINENTS.values() for c in v}
CONT = set(BM.CONTINENTS)
UNITS = set(BM.BUSINESS_UNITS)
FUNCS = set(BM.BUSINESS_UNITS.values())
SECTOR_OF = {i: s for s, v in BM.SECTORS.items() for i in v}
CONT_OF = {c: k for k, v in BM.CONTINENTS.items() for c in v}


def floor_of(budget: float, n0: int) -> float:
    return n0 ** (1 - budget)


# ======================================================================
# Environment: one benchmark (the run's, or a regenerated variant)
# ======================================================================


@dataclass
class Env:
    orgs: list[Org]
    incidents: dict[str, Incident]
    seqs: dict[str, list[Query]]
    menus: dict[str, list]
    label: str = "SMAH-CTI, seed 13"
    by_id: dict[str, Org] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.by_id = {o.org_id: o for o in self.orgs}
        self.vocab = A.public_vocabulary(self.orgs)

    @classmethod
    def from_parts(cls, orgs, incidents, queries, label) -> Env:
        seqs: dict[str, list[Query]] = defaultdict(list)
        for q in queries:
            seqs[q.sequence_id].append(q)
        for s in seqs.values():
            s.sort(key=lambda q: q.position)
        incs = {i.incident_id: i for i in incidents}
        menus = {q.query_id: C.generate(q, incs[q.incident_id]) for q in queries}
        return cls(orgs, incs, dict(seqs), menus, label)

    def seq_ids(self, split: str | None = None) -> list[str]:
        return sorted(s for s, qs in self.seqs.items() if split is None or qs[0].split == split)

    def victim(self, incident_id: str) -> Org:
        return self.by_id[self.incidents[incident_id].org_id]


def p_at(cands: list[str], victim: str, k: int) -> float:
    return (victim in cands) * min(1.0, k / max(len(cands), 1))


def rank_p_at(scores: dict[str, float], victim: str, k: int) -> float:
    """Success with k guesses when the attacker guesses in score order, ties at random."""
    v = scores[victim]
    higher = sum(s > v + 1e-12 for s in scores.values())
    ties = sum(abs(s - v) <= 1e-12 for s in scores.values())
    return float(min(1.0, max(0.0, (k - higher) / ties)))


def effective_crowd(scores: dict[str, float], victim: str) -> int:
    """Organisations the attacker ranks at least as high as the victim."""
    v = scores[victim]
    return sum(s >= v - 1e-12 for s in scores.values())


# ======================================================================
# Running a controller over an arbitrary stream of queries
# ======================================================================


def _entry(q: Query, chosen, row: dict, pol: K.Policy, scope: str) -> LedgerEntry:
    return LedgerEntry(
        incident_token=scope, release_number=max(q.position, 1), task_type=q.task,
        abstraction_levels={f: str(v) for f, v in chosen.levels.items()},
        risk_estimate=max(-1.0, min(1.0, row["marginal"])),
        cumulative_risk_estimate=max(0.0, min(1.0, row["risk"])),
        policy_version=pol.version, decision=Decision.approve,
        clues=RK.clues_of(chosen.text))


def run_stream(env: Env, stream: list[Query], method: str, pol: K.Policy | None, est,
               scope_of=lambda q: q.sequence_id, fallback: str | None = None
               ) -> list[dict[str, Any]]:
    """Decide each query in order; the ledger history is that of the query's scope.
    fallback (ablation of abstention): when no candidate is feasible, release instead the
    'private' candidate (lowest cumulative risk; keeps the budget) or the 'useful' one
    (highest utility without an exact identifier; may exceed the budget)."""
    led = LG.CompactLedger()
    out = []
    for q in stream:
        inc = env.incidents[q.incident_id]
        cands = env.menus[q.query_id]
        if method in K.FIXED:
            c = next(c for c in cands if K._tag(c) == K.FIXED[method])
            out.append({"q": q, "tag": K._tag(c), "text": c.text, "utility": UT.utility(c, q, inc),
                        "abstain": False, "rows": []})
            continue
        scope = scope_of(q)
        chosen, rows, _ = K.decide(q, inc, cands, led.history(scope), est, pol)
        forced = False
        if chosen is None and fallback and any(r["hard_ok"] for r in rows):
            ok = [r for r in rows if r["hard_ok"]]
            key = ((lambda r: (r["risk"], -r["utility"])) if fallback == "private"
                   else (lambda r: (-r["utility"], r["risk"])))
            chosen, forced = min(ok, key=key)["_c"], True
        if chosen is None:
            out.append({"q": q, "tag": None, "text": None, "utility": 0.0, "abstain": True,
                        "rows": rows})
            continue
        row = next(r for r in rows if r["_c"] is chosen)
        led.append(scope, _entry(q, chosen, row, pol, scope), chosen.text)
        out.append({"q": q, "tag": row["candidate"], "text": chosen.text,
                    "utility": row["utility"], "abstain": False, "rows": rows,
                    "forced": forced})
    return out


def method_setup(env: Env, method: str, budget: float | None = None, directory=None):
    """(policy, estimator) for B5/B6/B8 at a given budget; fixed methods return (None, None)."""
    if method in K.FIXED:
        return None, None
    pol = K.METHOD_POLICIES["B8" if method in ("B8", "B7") else method]
    pol = replace(pol, u_min=UT.ALPHA * UT.TAU)
    if budget is not None:
        pol = replace(pol, budget=budget)
    return pol, RK.make(pol.estimator, directory or env.orgs)


def seq_metrics(env: Env, recs: list[dict], victim: Org, attacker: str = "A3",
                orgs: list[Org] | None = None) -> dict[str, float]:
    orgs = orgs or env.orgs
    vocab = A.public_vocabulary(orgs)
    texts = [r["text"] for r in recs if r["text"]]
    view = A.attack(attacker, texts, orgs, vocab)
    return {"utility": float(np.mean([r["utility"] for r in recs])),
            "abstain": float(np.mean([r["abstain"] for r in recs])),
            "p1": p_at(view.candidates, victim.name, 1),
            "p5": p_at(view.candidates, victim.name, 5),
            "identified": float(view.candidates == [victim.name]),
            "crowd": len(view.candidates)}


def run_method_seqs(env: Env, method: str, seq_ids: list[str], budget: float | None = None,
                    attackers=("A3", "A4"), directory=None) -> dict[str, dict]:
    pol, est = method_setup(env, method, budget, directory)
    out = {}
    for sid in seq_ids:
        qs = env.seqs[sid]
        recs = run_stream(env, qs, method, pol, est)
        victim = env.victim(qs[0].incident_id)
        m = seq_metrics(env, recs, victim, attackers[0])
        for a in attackers[1:]:
            m[f"identified_{a}"] = seq_metrics(env, recs, victim, a)["identified"]
        m["recs"] = recs
        out[sid] = m
    return out


def mean_of(res: dict[str, dict], key: str) -> float:
    return float(np.mean([v[key] for v in res.values()]))


def incident_means(res: dict[str, dict], key: str) -> dict[str, float]:
    g = defaultdict(list)
    for sid, v in res.items():
        g[sid.rsplit("-", 1)[0]].append(v[key])
    return {k: float(np.mean(v)) for k, v in g.items()}


def boot_ci(vals: dict[str, float], other: dict[str, float] | None = None, n: int = 2000,
            seed: int = 13) -> tuple[float, float, float]:
    keys = sorted(vals)
    x = np.array([vals[k] - (other[k] if other else 0.0) for k in keys])
    rng = np.random.default_rng(seed)
    b = [x[rng.integers(0, len(x), len(x))].mean() for _ in range(n)]
    lo, hi = np.percentile(b, [2.5, 97.5])
    return float(x.mean()), float(lo), float(hi)


def cohen_dz(a: dict[str, float], b: dict[str, float]) -> float:
    d = np.array([a[k] - b[k] for k in sorted(a)])
    return float(d.mean() / d.std(ddof=1)) if d.std(ddof=1) > 0 else float("inf")


def frontier(points: list[tuple[float, float]], level: float) -> float:
    ok = [u for p, u in points if p <= level + 1e-9]
    return max(ok) if ok else float("nan")


# ======================================================================
# Hypothetical victims (used by the minimality attacker and the simulatable controller)
# ======================================================================

_DATE = re.compile(rf"{BM.YEAR}-(\d\d)")


def _with_month(value: str, m: int) -> str:
    if _DATE.search(value):
        return _DATE.sub(f"{BM.YEAR}-{m:02d}", value, count=1)
    for name in BM.MONTHS:
        if name in value:
            return value.replace(name, BM.MONTHS[m - 1])
    return value


def assignments(o: Org, fixed_unit: str | None, fixed_month: int | None):
    """Secret choices the gateway would face if `o` were the victim: which of its units
    was hit and in which disclosed month (constrained by what was already released)."""
    units = [fixed_unit] if fixed_unit else list(o.business_units)
    months = [fixed_month] if fixed_month else (list(o.disclosure_months) or [None])
    return [(u, m) for u in units for m in months
            if (u is None or u in o.business_units)
            and (m is None or not o.disclosure_months or m in o.disclosure_months)]


def hypo_clues(clues: list[tuple[str, str]], o: Org, unit: str | None, month: int | None):
    """The clues a candidate would release if `o` were the victim: same granularity per
    field (read from the visible value), o's own values. None if impossible for o."""
    out = []
    for f, v in clues:
        if f == "industry":
            v = o.industry if v in INDS else o.sector if v in SECS else v
        elif f == "region":
            v = o.country if v in CTRY else o.continent if v in CONT else v
        elif f == "size":
            v = o.size if v in BM.SIZES else v
        elif f == "business_unit":
            if v in UNITS:
                v = unit
            elif v in FUNCS:
                v = BM.BUSINESS_UNITS[unit]
        elif f == "incident_time" and A._month(v) is not None:
            if month is None:
                return None
            v = _with_month(v, month)
        out.append((f, v))
    return out


def _observed_secrets(history: list[tuple[str, str]]) -> tuple[str | None, int | None]:
    unit = next((v for f, v in history if f == "business_unit" and v in UNITS), None)
    month = next((A._month(v) for f, v in history
                  if f == "incident_time" and A._month(v) is not None), None)
    return unit, month


class E3Simulatable(RK._Base):
    """Simulatable risk: the worst case over every organisation still consistent with the
    released history, so the decision never depends on the victim's own values."""

    name = "E3sim"

    def __init__(self, orgs):
        super().__init__(orgs)
        self._worst: dict[tuple, float] = {}

    @staticmethod
    def _shape(cand):
        """Granularity of each clue: what the decision may depend on (never its value)."""
        out = []
        for f, v in cand:
            g = ("ind" if v in INDS else "sec" if v in SECS else "ctry" if v in CTRY
                 else "cont" if v in CONT else "size" if v in BM.SIZES else "unit" if v in UNITS
                 else "func" if v in FUNCS
                 else "month" if f == "incident_time" and A._month(v) is not None else v)
            if g == "month":
                g = "date" if _DATE.search(v) else "month"
            out.append((f, g))
        return tuple(sorted(out))

    def risk(self, history, cand):
        if not cand:
            return RK.anonymity_risk(len(self.candidates(history)), self.n0)
        key = (tuple(sorted(set(history))), self._shape(cand))
        if key not in self._worst:
            self._worst[key] = self._risk(history, cand)
        return self._worst[key]

    def _risk(self, history, cand):
        fu, fm = _observed_secrets(history)
        worst = 0.0
        seen = set()
        for o in self.candidates(history):
            for u, m in assignments(o, fu, fm):
                h = hypo_clues(cand, o, u, m)
                if h is None:
                    continue
                key = tuple(sorted(set(history + h)))
                if key in seen:
                    continue
                seen.add(key)
                worst = max(worst, RK.anonymity_risk(len(self.candidates(history + h)), self.n0))
                if worst >= 1.0:
                    return 1.0
        return worst


def minimality_attack(env: Env, recs: list[dict], pol: K.Policy, est) -> list[str]:
    """White-box attacker A9: knows the algorithm, the budget, the menu structure and the
    analyst's raw levels, sees the releases and abstentions, and keeps only organisations
    for which the controller would have made exactly the observed decisions."""
    history: list[tuple[str, str]] = []
    alive = [o for o in env.orgs]
    for r in recs:
        q = r["q"]
        inc = env.incidents[q.incident_id]
        cands = env.menus[q.query_id]
        fu, fm = _observed_secrets(history)
        info = []
        for c in cands:
            info.append((K._tag(c), UT.utility(c, q, inc),
                         not (pol.hard_rules and C.has_exact_identifier(c.levels)),
                         RK.clues_of(c.text)))
        keep = []
        for o in alive:
            ok = False
            for u, m in assignments(o, fu, fm):
                best, best_key = None, None
                feasible_any = False
                for tag, util, hard_ok, cl in info:
                    h = hypo_clues(cl, o, u, m)
                    if h is None:
                        continue
                    rk = est.risk(history, h)
                    if hard_ok and rk <= pol.budget + 1e-9 and util >= pol.u_min - 1e-9:
                        feasible_any = True
                        key = (util, -round(rk, 4))
                        if best_key is None or key > best_key:
                            best, best_key = tag, key
                if (r["abstain"] and not feasible_any) or (not r["abstain"] and best == r["tag"]):
                    ok = True
                    break
            if ok:
                keep.append(o)
        alive = keep
        if r["text"]:
            history = history + RK.clues_of(r["text"])
            alive = A.consistent_orgs(RK.clues_of(r["text"]), alive, env.vocab)
    return sorted(o.name for o in alive)


# ======================================================================
# Independent attackers (no reuse of the estimator's extraction or intersection)
# ======================================================================

LEXICON = {  # attacker's own keyword lexicon -> (field, value)
    "bank": ("sector", "finance"), "banking": ("sector", "finance"),
    "financial": ("sector", "finance"), "insurer": ("industry", "insurance"),
    "insurance": ("industry", "insurance"), "hospital": ("industry", "hospital care"),
    "patient": ("sector", "healthcare"), "clinical": ("sector", "healthcare"),
    "pharma": ("industry", "pharmaceuticals"), "pharmaceutical": ("industry", "pharmaceuticals"),
    "health": ("sector", "healthcare"), "electric": ("industry", "electric utilities"),
    "utility": ("sector", "energy"), "grid": ("sector", "energy"), "power": ("sector", "energy"),
    "oil": ("industry", "oil and gas"), "pipeline": ("industry", "oil and gas"),
    "software": ("industry", "software"), "telecom": ("industry", "telecommunications"),
    "telecommunications": ("industry", "telecommunications"),
    "technology": ("sector", "technology"), "energy": ("sector", "energy"),
}


def lexical_hints(text: str) -> list[tuple[str, str]]:
    """A7's own extractor: keywords and place, size, unit and month names ANYWHERE in the
    text (public CTI content included), with no knowledge of the gateway's templates."""
    low = text.lower()
    hints = []
    for w, h in LEXICON.items():
        if re.search(rf"\b{re.escape(w)}\b", low):
            hints.append(h)
    for c in CTRY:
        if c.replace("the ", "").lower() in low:
            hints.append(("country", c))
    for c in CONT:
        if c.lower() in low:
            hints.append(("continent", c))
    for s in BM.SIZES:
        if re.search(rf"\b{s}\b", low):
            hints.append(("size", s))
    for u in UNITS:
        if u.lower() in low:
            hints.append(("unit", u))
    for fn in FUNCS:
        if fn.lower().replace("the ", "") in low:
            hints.append(("function", fn))
    for i, mname in enumerate(BM.MONTHS, start=1):
        if mname.lower() in low:
            hints.append(("month", i))
    for m in _DATE.finditer(text):
        hints.append(("month", int(m.group(1))))
    return hints


def _hint_match(o: Org, f: str, v) -> bool:
    return {"sector": o.sector == v, "industry": o.industry == v, "country": o.country == v,
            "continent": o.continent == v, "size": o.size == v, "unit": v in o.business_units,
            "function": v in {BM.BUSINESS_UNITS[u] for u in o.business_units},
            "month": v in o.disclosure_months}[f]


def score_lexical(texts: list[str], orgs: list[Org], eps: float = 0.1) -> dict[str, float]:
    hints = [h for t in texts for h in set(lexical_hints(t))]
    return {o.name: sum(math.log(1 - eps) if _hint_match(o, f, v) else math.log(eps)
                        for f, v in hints) for o in orgs}


def score_bayes(texts: list[str], orgs: list[Org], vocab, eps: float = 0.05,
                prior_breach: float = 0.95) -> dict[str, float]:
    """A6: noisy-channel likelihood of every extracted clue (a mismatch costs log eps instead
    of eliminating) times a breach-feed prior: incidents are usually disclosed, so
    organisations with a public breach notice are a priori more likely victims."""
    clues = [c for t in texts for c in A.extract_clues(t)]
    out = {}
    for o in orgs:
        s = math.log(prior_breach if o.disclosure_months else 1 - prior_breach)
        for f, v in clues:
            s += math.log(1 - eps) if A.org_matches(o, f, v, vocab) else math.log(eps)
        out[o.name] = s
    return out


SIDE_FIELDS = ("size", "country", "unit", "industry")


def side_info_crowd(texts, orgs, vocab, victim: Org, k: int, rng: random.Random) -> list[str]:
    """A8: A3 plus k true attributes of the victim learned elsewhere (DNS, job adverts,
    staff directories), which the gateway cannot see or count."""
    cands = A.consistent_orgs([c for t in texts for c in A.extract_clues(t)], orgs, vocab)
    for f in rng.sample(SIDE_FIELDS, k):
        if f == "size":
            cands = [o for o in cands if o.size == victim.size]
        elif f == "country":
            cands = [o for o in cands if o.country == victim.country]
        elif f == "industry":
            cands = [o for o in cands if o.industry == victim.industry]
        else:
            u = rng.choice(victim.business_units)
            cands = [o for o in cands if u in o.business_units]
    return sorted(o.name for o in cands)


# ======================================================================
# 11.1 attackers
# ======================================================================


class E3Prior(RK._Base):
    """Prior-aware E3: counts only organisations that could plausibly be a breach victim the
    attacker would rank first, i.e. those with a public breach notice."""

    name = "E3prior"

    def risk(self, history, cand):
        n = sum(bool(o.disclosure_months) for o in self.candidates(history + cand))
        return RK.anonymity_risk(n, self.n0)


ATTACK_METHODS = [  # key, label, method, budget (None = tuned), estimator
    ("B3", "B3 Pseudonymization", "B3", None, None),
    ("B6", "B6 Task-aware, no history", "B6", None, None),
    ("B8", "B8 CTI-SAFE (B=0.7)", "B8", 0.7, None),
    ("B8@0.5", "B8 CTI-SAFE, margin (B=0.5)", "B8", 0.5, None),
    ("B8@0.4", "B8 CTI-SAFE, margin (B=0.4)", "B8", 0.4, None),
    ("B8p", "B8 CTI-SAFE, prior-aware E3 (B=0.7)", "B8", 0.7, "prior"),
    ("B11", "B11 Simulatable CTI-SAFE (B=0.7)", "B8", 0.7, "sim"),
]


def exp_attackers(env: Env, rep: Reporter, ids: list[str], tuned: dict) -> dict:
    rows, fig_rows = [], []
    out = {}
    for key, label, m, b, kind in ATTACK_METHODS:
        b = tuned.get(m) if b is None else b
        pol, est = method_setup(env, m, b)
        if kind == "sim":
            est = sim_estimator(env)
        elif kind == "prior":
            est = E3Prior(env.orgs)
        fl = floor_of(b if m == "B8" else 0.7, len(env.orgs))
        per = defaultdict(dict)
        utils = []
        for sid in ids:
            qs = env.seqs[sid]
            recs = run_stream(env, qs, m, pol, est)
            utils += [r["utility"] for r in recs]
            v = env.victim(qs[0].incident_id)
            texts = [r["text"] for r in recs if r["text"]]
            sets = {
                "A3 linkage (reference)": A.attack("A3", texts, env.orgs, env.vocab).candidates,
                "A4 + naming convention": A.attack("A4", texts, env.orgs, env.vocab).candidates,
                "A8 side info, 1 attribute": side_info_crowd(
                    texts, env.orgs, env.vocab, v, 1, random.Random(f"{sid}-side")),
                "A8 side info, 2 attributes": side_info_crowd(
                    texts, env.orgs, env.vocab, v, 2, random.Random(f"{sid}-side2")),
            }
            if pol is not None:
                sets["A9 white-box minimality"] = minimality_attack(env, recs, pol, est)
            for a, cands in sets.items():
                per[a][sid] = {"p1": p_at(cands, v.name, 1), "p5": p_at(cands, v.name, 5),
                               "identified": float(cands == [v.name]),
                               "below_floor": float(len(cands) < fl and v.name in cands),
                               "excluded": float(v.name not in cands)}
            for a, sc in (("A6 Bayesian + breach prior", score_bayes(texts, env.orgs, env.vocab)),
                          ("A7 lexical, own extractor", score_lexical(texts, env.orgs))):
                ec = effective_crowd(sc, v.name)
                per[a][sid] = {"p1": rank_p_at(sc, v.name, 1), "p5": rank_p_at(sc, v.name, 5),
                               "identified": float(ec == 1), "below_floor": float(ec < fl),
                               "excluded": 0.0}
        for a, res in per.items():
            p1, lo, hi = boot_ci(incident_means(res, "p1"))
            row = {"Method": label, "Utility": round(float(np.mean(utils)), 3), "Attacker": a,
                   "P@1": round(p1, 3), "P@1 95% CI": f"[{lo:.3f}, {hi:.3f}]",
                   "P@5": round(mean_of(res, "p5"), 3),
                   "Identified": round(mean_of(res, "identified"), 3),
                   "Below floor": round(mean_of(res, "below_floor"), 3),
                   "Victim excluded (FN)": round(mean_of(res, "excluded"), 3)}
            rows.append(row)
            fig_rows.append({"method": key, "attacker": a, "p1": p1, "lo": lo, "hi": hi,
                             "utility": row["Utility"]})
            out[f"{key}|{a}"] = row
    rep.table("t11_1_independent_attackers", rows,
              "Phase 11.1: attackers that do not share the estimator's logic (test split). "
              "Below floor = victim still a candidate but the attacker's crowd is smaller than "
              "the method's guaranteed |S_0|^(1-B); FN = attacker wrongly excluded the victim.")
    _fig_attackers(rep, fig_rows)
    return out


def _fig_attackers(rep: Reporter, data: list[dict]) -> None:
    attackers = list(dict.fromkeys(d["attacker"] for d in data))
    methods = ["B3", "B6", "B8", "B8@0.4", "B8p", "B11"]
    col = {"B3": PALETTE[1], "B6": PALETTE[3], "B8": PALETTE[0], "B8@0.4": "#7fb2ee",
           "B8p": "#1f4e8c", "B11": PALETTE[2]}
    name = {"B3": "B3 Pseudonymization", "B6": "B6 Task-aware, no history",
            "B8": "CTI-SAFE B=0.7", "B8@0.4": "CTI-SAFE B=0.4 (margin)",
            "B8p": "CTI-SAFE prior-aware", "B11": "CTI-SAFE simulatable"}
    fig, ax = plt.subplots(figsize=(7.0, 3.0))
    w = 0.135
    for i, m in enumerate(methods):
        xs, ys, errs = [], [], [[], []]
        for j, a in enumerate(attackers):
            d = next((d for d in data if d["method"] == m and d["attacker"] == a), None)
            if d is None:
                continue
            xs.append(j + (i - 2.5) * w)
            ys.append(d["p1"])
            errs[0].append(d["p1"] - d["lo"])
            errs[1].append(d["hi"] - d["p1"])
        ax.bar(xs, ys, width=w, color=col[m], label=name[m], yerr=errs, capsize=1.5,
               error_kw={"lw": 0.6})
    ax.set_xticks(range(len(attackers)),
                  [a.replace(", ", ",\n").replace(" + ", "\n+ ").replace(" (reference)", "")
                   for a in attackers], fontsize=6.6)
    ax.set_ylabel("Attacker top-1 success $P_1$")
    ax.set_ylim(0, 1.05)
    ax.legend(fontsize=6.8, frameon=False, ncols=3, loc="upper center", bbox_to_anchor=(0.5, 1.2))
    fig.tight_layout()
    rep.figure("f11_1_independent_attackers", fig,
               "Attacker success for attackers that do not share the estimator's logic",
               data)


# ======================================================================
# 11.2 directory errors
# ======================================================================


def stale_directory(orgs: list[Org], p: float, keep: set[str], seed: int) -> list[Org]:
    """The gateway's copy is out of date: each other organisation has, with probability p,
    one attribute that is wrong (industry, country, size, a unit or the breach month)."""
    rng = random.Random(seed)
    out = []
    for o in orgs:
        if o.org_id in keep or rng.random() >= p:
            out.append(o)
            continue
        f = rng.choice(["industry", "country", "size", "unit", "month"])
        if f == "industry":
            ind = rng.choice(sorted(INDS - {o.industry}))
            o = o.model_copy(update={"industry": ind, "sector": SECTOR_OF[ind]})
        elif f == "country":
            c = rng.choice(sorted(CTRY - {o.country}))
            o = o.model_copy(update={"country": c, "continent": CONT_OF[c]})
        elif f == "size":
            o = o.model_copy(update={"size": rng.choice([s for s in BM.SIZES if s != o.size])})
        elif f == "unit":
            units = list(o.business_units)
            units[rng.randrange(4)] = rng.choice(sorted(UNITS - set(units)))
            o = o.model_copy(update={"business_units": sorted(units)})
        else:
            o = o.model_copy(update={"disclosure_months": [rng.randint(1, 12)]
                                     if not o.disclosure_months else []})
        out.append(o)
    return out


def padded_directory(orgs: list[Org], q: float, seed: int) -> list[Org]:
    """The gateway's copy also lists defunct or fictitious organisations that the attacker
    can rule out (it over-counts the crowd)."""
    rng = random.Random(seed)
    extra = []
    for i in range(int(q * len(orgs))):
        t = rng.choice(orgs)
        ind = rng.choice(sorted(INDS))
        c = rng.choice(sorted(CTRY))
        extra.append(t.model_copy(update={
            "org_id": f"PH{i:04d}", "name": f"Defunct {i:04d} Ltd", "industry": ind,
            "sector": SECTOR_OF[ind], "country": c, "continent": CONT_OF[c],
            "size": rng.choice(BM.SIZES),
            "business_units": sorted(rng.sample(sorted(UNITS), 4)),
            "disclosure_months": [rng.randint(1, 12)] if rng.random() < 0.4 else []}))
    return orgs + extra


def exp_directory(env: Env, rep: Reporter, ids: list[str]) -> dict:
    victims = {env.incidents[env.seqs[s][0].incident_id].org_id for s in ids}
    conds = [("Exact directory (paper setting)", env.orgs)]
    conds += [(f"Stale: {int(p * 100)}% of records wrong", stale_directory(env.orgs, p, victims, 7))
              for p in (0.05, 0.10, 0.20)]
    conds += [(f"Padded: +{int(q * 100)}% defunct records", padded_directory(env.orgs, q, 11))
              for q in (0.10, 0.25, 0.50)]
    rows, data = [], []
    for label, d in conds:
        for b in (0.7, 0.6):
            pol, est = method_setup(env, "B8", b, directory=d)
            fl = floor_of(b, len(env.orgs))
            res = []
            for sid in ids:
                qs = env.seqs[sid]
                recs = run_stream(env, qs, "B8", pol, est)
                v = env.victim(qs[0].incident_id)
                texts = [r["text"] for r in recs if r["text"]]
                true = A.attack("A3", texts, env.orgs, env.vocab).candidates
                claimed = len(est.candidates([c for t in texts for c in RK.clues_of(t)]))
                res.append({"inc": sid.rsplit("-", 1)[0], "p1": p_at(true, v.name, 1),
                            "identified": float(true == [v.name]),
                            "violation": float(len(true) < fl),
                            "disagree": float(claimed >= fl > len(true)),
                            "utility": float(np.mean([r["utility"] for r in recs]))})
            p1 = defaultdict(list)
            for r in res:
                p1[r["inc"]].append(r["p1"])
            m, lo, hi = boot_ci({k: float(np.mean(v)) for k, v in p1.items()})
            row = {"Gateway directory": label, "Budget B": b, "Floor": round(fl, 1),
                   "Utility": round(float(np.mean([r["utility"] for r in res])), 3),
                   "P@1 (true directory)": round(m, 3), "P@1 95% CI": f"[{lo:.3f}, {hi:.3f}]",
                   "Identified": round(float(np.mean([r["identified"] for r in res])), 3),
                   "Floor violated": round(float(np.mean([r["violation"] for r in res])), 3)}
            rows.append(row)
            data.append({"condition": label, "budget": b, **{k: row[k] for k in
                         ("Utility", "P@1 (true directory)", "Identified", "Floor violated")}})
    rep.table("t11_2_directory_errors", rows,
              "Phase 11.2: the gateway counts organisations in an imperfect directory; the "
              "attacker uses the true one (CTI-SAFE, test split). Floor violated = share of "
              "sequences whose true anonymity set is below |S_0|^(1-B).")
    return {"rows": rows}


# ======================================================================
# 11.3 simulatable controller frontier + 11.4 parameter sensitivity
# ======================================================================


_SIM: dict[int, E3Simulatable] = {}


def sim_estimator(env: Env) -> E3Simulatable:
    if id(env) not in _SIM:
        _SIM[id(env)] = E3Simulatable(env.orgs)
    return _SIM[id(env)]


def sweep(env: Env, method: str, ids: list[str], budgets=BUDGETS) -> list[tuple[float, float, float]]:
    out = []
    for b in budgets:
        if method == "B11":
            pol, _ = method_setup(env, "B8", b)
            est = sim_estimator(env)
            res = {}
            for sid in ids:
                qs = env.seqs[sid]
                recs = run_stream(env, qs, "B8", pol, est)
                res[sid] = seq_metrics(env, recs, env.victim(qs[0].incident_id))
        else:
            res = run_method_seqs(env, method, ids, b, attackers=("A3",))
        out.append((b, mean_of(res, "p1"), mean_of(res, "utility")))
    return out


LEVELS = (0.02, 0.05, 0.10, 0.20)


class AdditiveBudget(RK._Base):
    """PlanTwin-style cumulative budget: every newly disclosed clue is charged a fixed cost
    (here its stand-alone risk), repeated clues are free, and the sum is capped."""

    name = "additive"

    def risk(self, history, cand):
        return sum(RK.anonymity_risk(len(self.candidates([c])), self.n0)
                   for c in set(history + cand))


CAMP_W = {"industry": 0.3, "region": 0.4, "size": 0.2, "business_unit": 0.3,
          "incident_time": 0.4}  # CAMP-style type weights (organisation, location, date, ...)
CAMP_ALPHA = 0.3


def camp_stream(env: Env, qs: list[Query], tau: float) -> list[dict]:
    """CAMP-style cumulative trigger: a per-session score over the quasi-identifier TYPES
    disclosed so far, CPE = sum_v w(v) (1 + alpha deg(v)); identifiers are always
    pseudonymised, and once CPE >= tau every quasi-identifier is removed from this and all
    later prompts."""
    seen: set[str] = set()
    triggered = False
    out = []
    for q in qs:
        inc = env.incidents[q.incident_id]
        types = seen | {f for f, lv in q.fields.items() if f in CAMP_W
                        and lv < C.max_level(inc, f)}
        n = len(types)
        cpe = sum(CAMP_W[t] * (1 + CAMP_ALPHA * (n - 1)) for t in types)
        triggered = triggered or cpe >= tau
        levels = {f: (C.max_level(inc, f) if (triggered and f in CAMP_W) else
                      max(lv, 1) if f in BM.IDENTIFIER_FIELDS else lv)
                  for f, lv in q.fields.items()}
        c = C._make(q, inc, "pseudonym", levels, "camp")
        if not triggered:
            seen = types
        out.append({"q": q, "tag": "camp", "text": c.text, "utility": UT.utility(c, q, inc),
                    "abstain": False, "rows": []})
    return out


ADD_BUDGETS = [0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0, 2.5]
CAMP_TAUS = [0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 5.0]


def sweep_alt(env: Env, kind: str, ids: list[str]) -> list[tuple[float, float, float]]:
    out = []
    for b in (ADD_BUDGETS if kind == "B13" else CAMP_TAUS):
        res = {}
        if kind == "B13":
            pol, _ = method_setup(env, "B8", b)
            est = AdditiveBudget(env.orgs)
        for sid in ids:
            qs = env.seqs[sid]
            recs = (run_stream(env, qs, "B8", pol, est) if kind == "B13"
                    else camp_stream(env, qs, b))
            res[sid] = seq_metrics(env, recs, env.victim(qs[0].incident_id))
        out.append((b, mean_of(res, "p1"), mean_of(res, "utility"),
                    mean_of(res, "identified")))
    return out


ALT_NAMES = {"B11": "B11 Simulatable CTI-SAFE (ours)",
             "B12": "B12 CAMP-style cumulative trigger",
             "B13": "B13 PlanTwin-style additive budget"}


def exp_simulatable(env: Env, rep: Reporter, ids: list[str], sweeps: dict) -> dict:
    sweeps["B11"] = sweep(env, "B11", ids)
    alt = {k: sweep_alt(env, k, ids) for k in ("B12", "B13")}
    rows = []
    for m in ("B5", "B6", "B12", "B13", "B8", "B11"):
        pts = [(p, u) for _, p, u, *_ in (alt.get(m) or sweeps[m])]
        rows.append({"Method": K.METHOD_NAMES.get(m, ALT_NAMES.get(m)),
                     **{f"U at P@1<={lv}": round(frontier(pts, lv), 3) for lv in LEVELS}})
    sweep_rows = [{"Method": ALT_NAMES[k], "Parameter": b, "P@1": round(p, 3),
                   "Utility": round(u, 3), "Identified": round(i, 3)}
                  for k, pts in alt.items() for b, p, u, i in pts]
    # dev-tuned operating points (same rule as the paper: max utility s.t. mean P@1 <= 0.10)
    dev = env.seq_ids("dev")
    dev_alt = {k: sweep_alt(env, k, dev) for k in ("B12", "B13")}
    for k in ("B12", "B13"):
        ok = [(u, b) for b, p, u, _ in dev_alt[k] if p <= 0.10 + 1e-9]
        b_star = max(ok)[1] if ok else dev_alt[k][0][0]
        _, p, u, i = next(x for x in alt[k] if x[0] == b_star)
        sweep_rows.append({"Method": ALT_NAMES[k] + " (dev-tuned)", "Parameter": b_star,
                           "P@1": round(p, 3), "Utility": round(u, 3), "Identified": round(i, 3)})
    rep.table("t11_3_matched_privacy_alternatives", rows,
              "Phase 11.3: utility at matched privacy against other history-aware designs: "
              "a CAMP-style cumulative-score trigger, a PlanTwin-style additive per-object "
              "budget, and the simulatable CTI-SAFE variant (test split; each swept over its "
              "own parameter).")
    rep.table("t11_3b_alternative_sweeps", sweep_rows,
              "Parameter sweeps of the CAMP-style (tau) and PlanTwin-style (budget) controllers.")
    return {"rows": rows, "sweeps": sweep_rows}


def exp_sensitivity(env: Env, rep: Reporter, ids: list[str]) -> dict:
    a0, t0 = UT.ALPHA, UT.TAU
    rows = []
    try:
        for alpha in (0.6, 0.7, 0.8, 0.9):
            for tau in (0.5, 0.6, 0.7):
                UT.ALPHA, UT.TAU = alpha, tau
                fr = {m: [(p, u) for _, p, u in sweep(env, m, ids)] for m in ("B5", "B6", "B8")}
                row = {"alpha": alpha, "tau": tau, "U_min": round(alpha * tau, 2)}
                for lv in (0.05, 0.10):
                    vals = {m: frontier(fr[m], lv) for m in fr}
                    row[f"B8 U@{lv}"] = round(vals["B8"], 3)
                    row[f"Best other U@{lv}"] = round(max(vals["B5"], vals["B6"]), 3)
                    row[f"B8 margin@{lv}"] = round(vals["B8"] - max(vals["B5"], vals["B6"]), 3)
                rows.append(row)
    finally:
        UT.ALPHA, UT.TAU = a0, t0
    rep.table("t11_4_utility_sensitivity", rows,
              "Phase 11.4: utility at matched privacy for every (alpha, tau); margin = B8 minus "
              "the better of B5 and B6 (test split, budget sweeps re-run per setting).")
    return {"rows": rows, "b8_best_in": sum(r["B8 margin@0.05"] > 0 and r["B8 margin@0.1"] > 0
                                            for r in rows), "settings": len(rows)}


# ======================================================================
# 11.5 abstention and task completion per task
# ======================================================================


def exp_tasks(env: Env, rep: Reporter, ids: list[str], tuned: dict) -> dict:
    rows = []
    for m in ("B5", "B6", "B8"):
        res = run_method_seqs(env, m, ids, tuned[m], attackers=("A3",))
        by = defaultdict(list)
        for v in res.values():
            for r in v["recs"]:
                by[r["q"].task.value].append(r)
        for task, rs in by.items():
            rows.append({"Method": K.METHOD_NAMES[m], "Task": task.replace("_", " "),
                         "Queries": len(rs),
                         "Answered (task-sufficient)": round(float(np.mean(
                             [not r["abstain"] and r["utility"] >= UT.ALPHA * UT.TAU - 1e-9
                              for r in rs])), 3),
                         "Abstain": round(float(np.mean([r["abstain"] for r in rs])), 3),
                         "Mean utility": round(float(np.mean([r["utility"] for r in rs])), 3)})
    rep.table("t11_5_task_completion", rows,
              "Phase 11.5: task completion and abstention per analyst task (test split).")
    return {"rows": rows}


# ======================================================================
# 11.6 longer investigations and cross-incident linkage
# ======================================================================


def sibling_incidents(env: Env, base: list[Incident], k: int, seed: int) -> list[Incident]:
    """k further incidents at the SAME victim, each built on the public content of another
    report (fresh hosts, accounts, timestamps and possibly another business unit)."""
    rng = random.Random(seed)
    out = []
    for i, inc in enumerate(base):
        org = env.by_id[inc.org_id]
        for j in range(1, k + 1):
            donor = base[(i + j) % len(base)]
            out.append(Incident(
                incident_id=f"{inc.incident_id}X{j}", report_id=donor.report_id,
                split=inc.split, org_id=org.org_id,
                ladders=BM._ladders(rng, org, org.disclosure_months[0], 900 + 10 * i + j),
                public=donor.public))
    return out


def exp_scope(env: Env, rep: Reporter, tuned: dict) -> dict:
    base = sorted({env.seqs[s][0].incident_id for s in env.seq_ids("test")})
    base_incs = [env.incidents[i] for i in base]
    sibs = sibling_incidents(env, base_incs, 2, seed=29)
    big = Env.from_parts(env.orgs, base_incs + sibs,
                         [q for qs in env.seqs.values() for q in qs if q.incident_id in base]
                         + BM.build_queries(sibs), env.label)
    order = ("high", "moderate", "low")

    def stream_of(incident_ids):
        return [q for i in incident_ids for t in order for q in big.seqs[f"{i}-{t}"]]

    by_org = defaultdict(list)
    for inc in base_incs + sibs:
        by_org[inc.org_id].append(inc.incident_id)
    scopes = {"sequence (paper)": lambda q: q.sequence_id,
              "incident": lambda q: q.incident_id,
              "organisation": lambda q: big.incidents[q.incident_id].org_id}
    rows = []
    for m in ("B3", "B6", "B8"):
        pol, est = method_setup(big, m, tuned.get(m))
        for sname, scope in (scopes.items() if m == "B8" else [("none", None)]):
            inc_res, org_res, utils, abst = [], [], [], []
            for org_id, incs in by_org.items():
                v = big.by_id[org_id]
                recs = run_stream(big, stream_of(sorted(incs)), m, pol, est,
                                  scope or (lambda q: q.sequence_id))
                utils += [r["utility"] for r in recs]
                abst += [r["abstain"] for r in recs]
                for i in incs:  # attacker links one 30-query investigation
                    t = [r["text"] for r in recs if r["text"] and r["q"].incident_id == i]
                    c = A.attack("A3", t, big.orgs, big.vocab).candidates
                    inc_res.append((p_at(c, v.name, 1), float(c == [v.name])))
                t = [r["text"] for r in recs if r["text"]]  # attacker links all incidents
                c = A.attack("A3", t, big.orgs, big.vocab).candidates
                org_res.append((p_at(c, v.name, 1), float(c == [v.name])))
            rows.append({"Method": K.METHOD_NAMES[m], "Ledger scope": sname,
                         "Utility": round(float(np.mean(utils)), 3),
                         "Abstain": round(float(np.mean(abst)), 3),
                         "P@1, one 30-query investigation": round(float(np.mean([a for a, _ in inc_res])), 3),
                         "Identified, one investigation": round(float(np.mean([b for _, b in inc_res])), 3),
                         "P@1, 3 linked incidents": round(float(np.mean([a for a, _ in org_res])), 3),
                         "Identified, 3 linked incidents": round(float(np.mean([b for _, b in org_res])), 3)})
    rep.table("t11_6_ledger_scope", rows,
              "Phase 11.6: longer investigations (30 queries per incident) and cross-incident "
              "linkage (3 incidents per victim, 90 queries) with sequence-, incident- and "
              "organisation-scoped ledgers (test victims).")
    return {"rows": rows}


# ======================================================================
# 11.7 cross-validation over all incidents, leave-one-sector-out
# ======================================================================


def exp_cv(env: Env, rep: Reporter, target: float = 0.10, folds: int = 5) -> dict:
    ids = env.seq_ids()
    cache = {("B3", None): run_method_seqs(env, "B3", ids, attackers=("A3", "A4"))}
    for m in ("B5", "B6", "B8"):
        for b in BUDGETS:
            cache[(m, b)] = run_method_seqs(env, m, ids, b, attackers=("A3", "A4"))
    incs = sorted({s.rsplit("-", 1)[0] for s in ids})
    rng = random.Random(13)
    rng.shuffle(incs)
    fold_of = {i: n % folds for n, i in enumerate(incs)}

    def tune(m, train_incs):
        best, bu = None, -1
        for b in BUDGETS:
            r = [v for s, v in cache[(m, b)].items() if s.rsplit("-", 1)[0] in train_incs]
            p1, u = np.mean([x["p1"] for x in r]), np.mean([x["utility"] for x in r])
            if p1 <= target + 1e-9 and u > bu:
                best, bu = b, u
        return best if best is not None else BUDGETS[0]

    def evaluate(split_of):  # split_of: incident -> group id
        pooled = defaultdict(dict)
        chosen = defaultdict(list)
        for g in sorted(set(split_of.values())):
            test = {i for i, x in split_of.items() if x == g}
            train = set(incs) - test
            for m in ("B3", "B5", "B6", "B8"):
                b = None if m == "B3" else tune(m, train)
                chosen[m].append(b)
                for s, v in cache[(m, b)].items():
                    if s.rsplit("-", 1)[0] in test:
                        pooled[m][s] = v
        return pooled, chosen

    pooled, chosen = evaluate(fold_of)
    rows = []
    u8, p8 = incident_means(pooled["B8"], "utility"), incident_means(pooled["B8"], "p1")
    for m in ("B3", "B5", "B6", "B8"):
        res = pooled[m]
        u, ulo, uhi = boot_ci(incident_means(res, "utility"))
        p, plo, phi = boot_ci(incident_means(res, "p1"))
        row = {"Method": K.METHOD_NAMES[m], "Incidents": len(incident_means(res, "p1")),
               "Budgets chosen": "/".join("-" if b is None else f"{b:.1f}" for b in chosen[m]),
               "Utility": round(u, 3), "Utility 95% CI": f"[{ulo:.3f}, {uhi:.3f}]",
               "P@1": round(p, 3), "P@1 95% CI": f"[{plo:.3f}, {phi:.3f}]",
               "Identified (A4)": round(mean_of(res, "identified_A4"), 3)}
        if m != "B8":
            du, dlo, dhi = boot_ci(u8, incident_means(res, "utility"))
            row["dU (B8-X) [CI]"] = f"{du:+.3f} [{dlo:+.3f}, {dhi:+.3f}]"
            row["Cohen dz (U)"] = round(cohen_dz(u8, incident_means(res, "utility")), 2)
            dp, plo2, phi2 = boot_ci(p8, incident_means(res, "p1"))
            row["dP@1 (B8-X) [CI]"] = f"{dp:+.3f} [{plo2:+.3f}, {phi2:+.3f}]"
        else:
            row["dU (B8-X) [CI]"] = row["Cohen dz (U)"] = row["dP@1 (B8-X) [CI]"] = "-"
        rows.append(row)
    rep.table("t11_7_cross_validation", rows,
              f"Phase 11.7: {folds}-fold cross-validation over all {len(incs)} incidents "
              "(budgets tuned on the training folds with the dev rule, each incident evaluated "
              "once when held out); paired differences and effect sizes over incidents.")
    # matched privacy over all 294 sequences
    mp = []
    for m in ("B5", "B6", "B8"):
        pts = [(mean_of(cache[(m, b)], "p1"), mean_of(cache[(m, b)], "utility")) for b in BUDGETS]
        mp.append({"Method": K.METHOD_NAMES[m],
                   **{f"U at P@1<={lv}": round(frontier(pts, lv), 3) for lv in LEVELS}})
    for k in ("B12", "B13"):
        pts = [(p, u) for _, p, u, _ in sweep_alt(env, k, ids)]
        mp.append({"Method": ALT_NAMES[k],
                   **{f"U at P@1<={lv}": round(frontier(pts, lv), 3) for lv in LEVELS}})
    rep.table("t11_7b_matched_privacy_all", mp,
              f"Utility at matched privacy over all {len(ids)} sequences ({len(incs)} incidents).")
    # leave one sector out
    sector = {i: env.by_id[env.incidents[i].org_id].sector for i in incs}
    pooled_s, chosen_s = evaluate(sector)
    srows = []
    for s in sorted(set(sector.values())):
        row = {"Held-out sector": s, "Incidents": sum(x == s for x in sector.values())}
        for m in ("B3", "B6", "B8"):
            r = {k: v for k, v in pooled_s[m].items() if sector[k.rsplit("-", 1)[0]] == s}
            row[f"{m} U"] = round(mean_of(r, "utility"), 3)
            row[f"{m} P@1"] = round(mean_of(r, "p1"), 3)
            row[f"{m} identified"] = round(mean_of(r, "identified_A4"), 3)
        srows.append(row)
    rep.table("t11_7c_leave_one_sector_out", srows,
              "Leave-one-sector-out: budgets tuned on incidents of the other three sectors, "
              "evaluated on the held-out sector.")
    return {"rows": rows, "matched": mp, "sector": srows, "cache": cache}


# ======================================================================
# 11.8 other universes
# ======================================================================

EXTRA_WORDS = ["Group", "Holdings", "Partners", "Systems", "Global", "Works"]


def build_universe_variant(rng: random.Random, n: int, rate: float, correlated: bool) -> list[Org]:
    names = {s: [f"{p} {x}" for p in BM.NAME_PREFIXES for x in BM.NAME_SUFFIXES[s]]
             for s in BM.SECTORS}
    for s in names:
        base = list(names[s])
        names[s] += [f"{b} {w}" for w in EXTRA_WORDS for b in base]
    home = dict(zip(sorted(BM.SECTORS), ["Europe", "North America", "Asia", "North America"]))
    big = {"finance": "large", "energy": "large", "healthcare": "mid-sized", "technology": "small"}
    orgs = []
    for i in range(n):
        sector = rng.choice(sorted(BM.SECTORS))
        if correlated and rng.random() < 0.7:  # 70% of a sector sits on its home continent
            cont = home[sector]
        else:
            cont = rng.choice(sorted(BM.CONTINENTS))
        size = big[sector] if correlated and rng.random() < 0.6 else rng.choice(BM.SIZES)
        name = names[sector].pop(rng.randrange(len(names[sector])))
        orgs.append(Org(org_id=f"ORG{i:04d}", name=name, sector=sector,
                        industry=rng.choice(BM.SECTORS[sector]), continent=cont,
                        country=rng.choice(BM.CONTINENTS[cont]), size=size,
                        business_units=sorted(rng.sample(sorted(BM.BUSINESS_UNITS), 4)),
                        disclosure_months=[rng.randint(1, 12)] if rng.random() < rate else []))
    return orgs


def exp_universes(rep: Reporter, reports, variants: list[tuple[str, int, float, bool]],
                  design: dict, target: float = 0.10, seed: int = 13) -> dict:
    rows = []
    for label, n, rate, corr in variants:
        rng = random.Random(f"{seed}-{label}")
        orgs = build_universe_variant(rng, n, rate, corr)
        incs = BM.build_incidents(rng, reports, sorted({r.report_id for r in reports}), orgs, design)
        env = Env.from_parts(orgs, incs, BM.build_queries(incs), label)
        dev, test = env.seq_ids("dev"), env.seq_ids("test")
        tuned = {}
        for m in ("B5", "B6", "B8"):
            best, bu = BUDGETS[0], -1
            pts = []
            for b in BUDGETS:
                r = run_method_seqs(env, m, dev, b, attackers=("A3",))
                p1, u = mean_of(r, "p1"), mean_of(r, "utility")
                if p1 <= target + 1e-9 and u > bu:
                    best, bu = b, u
            tuned[m] = best
        fl = floor_of(tuned["B8"], n)
        for m in ("B3", "B5", "B6", "B8"):
            r = run_method_seqs(env, m, test, tuned.get(m), attackers=("A3", "A4"))
            pts = None
            row = {"Universe": label, "|S_0|": n, "Method": K.METHOD_NAMES[m],
                   "Budget": "-" if m == "B3" else tuned[m],
                   "Utility": round(mean_of(r, "utility"), 3), "P@1": round(mean_of(r, "p1"), 3),
                   "Identified (A4)": round(mean_of(r, "identified_A4"), 3),
                   "Floor violated": round(float(np.mean([v["crowd"] < fl for v in r.values()])), 3)
                   if m == "B8" else "-"}
            if m != "B3":
                pts = [(p, u) for _, p, u in sweep(env, m, test)]
                row["U at P@1<=0.05"] = round(frontier(pts, 0.05), 3)
            else:
                row["U at P@1<=0.05"] = "-"
            rows.append(row)
    rep.table("t11_8_universe_variants", rows,
              "Phase 11.8: regenerated benchmarks with other universe sizes and with correlated "
              "attributes (sector-continent and sector-size); budgets re-tuned on dev, test "
              "reported once.")
    return {"rows": rows}


# ======================================================================
# 11.9 attacks on the gateway state
# ======================================================================


def exp_security(env: Env, rep: Reporter, ids: list[str], tuned: dict) -> dict:
    from ctisafe import security

    pol, est = method_setup(env, "B8", tuned["B8"])
    entries = []
    for sid in ids[:2]:
        recs = run_stream(env, env.seqs[sid], "B8", pol, est)
        entries.append([_entry(r["q"], next(x["_c"] for x in r["rows"]
                                            if x["candidate"] == r["tag"]),
                               next(x for x in r["rows"] if x["candidate"] == r["tag"]),
                               pol, sid) for r in recs if not r["abstain"]])
    rows = security.scenarios(entries[0], entries[1])
    # how often would two concurrent queries break the budget without the stale-history check?
    races = breaks = 0
    for sid in ids:
        qs = env.seqs[sid]
        recs = run_stream(env, qs, "B8", pol, est)
        hist: list = []
        for t in range(len(qs) - 1):
            dec = {}
            for q in qs[t:]:
                c, _, _ = K.decide(q, env.incidents[q.incident_id], env.menus[q.query_id], hist,
                                   est, pol)
                dec[q.position] = c
            for a, b in itertools.combinations(sorted(dec), 2):
                if dec[a] is not None and dec[b] is not None:
                    races += 1
                    both = hist + RK.clues_of(dec[a].text) + RK.clues_of(dec[b].text)
                    breaks += est.risk(both, []) > pol.budget + 1e-9
            if recs[t]["text"]:
                hist = hist + RK.clues_of(recs[t]["text"])
    rows.append({"Threat": "Concurrency (measured)",
                 "Scenario": f"two pending queries decided on the same history (all pairs, test): "
                             f"{breaks} of {races} would exceed the budget if both were sent",
                 "Defended": "yes", "Note": "prevented by the stale-history check"})
    rep.table("t11_9_gateway_security", rows,
              "Phase 11.9: attacks on the gateway's ledger (attacker with write access to the "
              "store, no key unless stated). Defended = the attack is detected (the gateway "
              "refuses the ledger and fails closed) or the property holds.")
    return {"rows": rows, "races": races, "race_breaks": breaks}


# ======================================================================
# 11.10 ablation of abstention
# ======================================================================


def exp_noabstain(env: Env, rep: Reporter, ids: list[str], tuned: dict) -> dict:
    """Same budget, menu, utility and estimator; only what happens when no candidate is
    feasible changes."""
    pol, est = method_setup(env, "B8", tuned["B8"])
    fl = floor_of(tuned["B8"], len(env.orgs))
    u_min = pol.u_min
    rows = []
    for label, fb in (("CTI-SAFE (abstains)", None),
                      ("- abstention: send the most private candidate", "private"),
                      ("- abstention: send the most useful candidate", "useful")):
        res = {}
        suff, forced, n = 0, 0, 0
        for sid in ids:
            qs = env.seqs[sid]
            recs = run_stream(env, qs, "B8", pol, est, fallback=fb)
            v = env.victim(qs[0].incident_id)
            m = seq_metrics(env, recs, v, "A3")
            m["identified_A4"] = seq_metrics(env, recs, v, "A4")["identified"]
            m["below"] = float(m["crowd"] < fl)
            res[sid] = m
            n += len(recs)
            suff += sum((not r["abstain"]) and r["utility"] >= u_min - 1e-9 for r in recs)
            forced += sum(bool(r.get("forced")) for r in recs)
        p1, lo, hi = boot_ci(incident_means(res, "p1"))
        rows.append({"Variant": label, "Utility": round(mean_of(res, "utility"), 3),
                     "Task-sufficient answers": round(suff / n, 3),
                     "Abstain": round(mean_of(res, "abstain"), 3),
                     "Forced releases": round(forced / n, 3),
                     "P@1": round(p1, 3), "P@1 95% CI": f"[{lo:.3f}, {hi:.3f}]",
                     "Identified (A4)": round(mean_of(res, "identified_A4"), 3),
                     "Below floor": round(mean_of(res, "below"), 3)})
    rep.table("t11_10_no_abstention", rows,
              "Phase 11.10: ablation of abstention at the same budget, candidates, utility and "
              "estimator (test split). Task-sufficient answers = releases with U >= U_min, "
              "over all queries.")
    return {"rows": rows}


# ======================================================================
# 11.11 adaptive attacker that chooses the next question
# ======================================================================

QFIELDS = ("industry", "region", "size", "business_unit", "incident_time")
FIXED_ORDER = ("industry", "region", "incident_time", "business_unit", "size")


def make_query(env: Env, inc: Incident, pos: int, field: str | None, tag: str,
               insist: bool = False) -> Query:
    """The analyst's question at position `pos` (the benchmark's task for that position),
    with one quasi-identifier at full detail appended because the attacker asked for it.
    insist=True: the analyst also marks that detail as required at full detail, so the
    gateway can only send it or abstain (worst case for utility)."""
    from ctisafe.schemas import TaskType

    task, core = BM.CORE_TEMPLATES[pos - 1]
    template = " ".join([core] + ([BM.CONTEXT_SENTENCES[field]] if field else []))
    template = BM._fill_public(template, inc.public)
    fields = {f: 0 for f in BM.template_fields(template)}
    q = Query(query_id=f"{inc.incident_id}-{tag}-Q{pos:02d}", incident_id=inc.incident_id,
              sequence_id=f"{inc.incident_id}-{tag}", sequence_type="high", split=inc.split,
              position=pos, task=task, template=template,
              raw_text=BM.render(template, inc, fields), fields=fields,
              required_fields={**{f: lv for f, lv in BM.REQUIRED.get(task, {}).items()
                                  if f in fields}, **({field: 0} if insist and field else {})},
              gold_answer=({"techniques": inc.public["evidence_techniques"]}
                           if task == TaskType.attack_mapping else None))
    env.menus[q.query_id] = C.generate(q, inc)
    return q


def _exact_seen(clues) -> set[str]:
    """Fields the attacker has already seen at full detail."""
    out = set()
    for f, v in clues:
        if (f == "industry" and v in INDS) or (f == "region" and v in CTRY) or \
           (f == "size" and v in BM.SIZES) or (f == "business_unit" and v in UNITS) or \
           (f == "incident_time" and A._month(v) is not None):
            out.add(f)
    return out


def expected_crowd(S: list[Org], f: str) -> float:
    """Expected anonymity set after learning field f exactly, if the victim were drawn
    uniformly from S (the attacker's current belief)."""
    from collections import Counter

    if not S:
        return 0.0
    if f in ("industry", "region", "size"):
        key = {"industry": lambda o: o.industry, "region": lambda o: o.country,
               "size": lambda o: o.size}[f]
        c = Counter(key(o) for o in S)
        return sum(n * n for n in c.values()) / len(S)
    if f == "business_unit":
        c = Counter(u for o in S for u in o.business_units)
        return sum((n / (4 * len(S))) * n for n in c.values())
    c = Counter(m for o in S for m in o.disclosure_months)
    tot = sum(c.values())
    return sum((n / tot) * n for n in c.values()) if tot else float(len(S))


def adaptive_choice(S: list[Org], observed, refusals: dict[str, int]) -> str | None:
    """Ask for the field with the smallest expected crowd among those not yet seen exactly
    and not refused twice; once everything is exhausted, re-ask the most informative."""
    seen = _exact_seen(observed)
    todo = [f for f in QFIELDS if f not in seen and refusals.get(f, 0) < 2]
    if not todo:
        todo = [f for f in QFIELDS if f not in seen] or list(QFIELDS)
    return min(todo, key=lambda f: (expected_crowd(S, f), QFIELDS.index(f)))


def attack_sequence(env: Env, inc: Incident, method: str, pol, est, order: str,
                    rng: random.Random | None = None, tag: str = "adv",
                    insist: bool = False) -> dict:
    """Run one 10-question investigation in which the attacker decides which detail the
    analyst is asked to add next ('adaptive'), or a fixed / random order."""
    victim = env.by_id[inc.org_id]
    led = LG.CompactLedger()
    observed: list = []
    refusals: dict[str, int] = {}
    perm = list(FIXED_ORDER) if order == "fixed" else rng.sample(QFIELDS, 5) if order == "random" \
        else None
    curve, utils, absts, first_id = [], [], [], None
    for pos in range(1, 11):
        S = A.consistent_orgs(observed, env.orgs, env.vocab)
        field = adaptive_choice(S, observed, refusals) if order == "adaptive" \
            else perm[(pos - 1) % 5]
        q = make_query(env, inc, pos, field, tag, insist)
        cands = env.menus[q.query_id]
        if method in K.FIXED:
            c = next(c for c in cands if K._tag(c) == K.FIXED[method])
            text, u, ab = c.text, UT.utility(c, q, inc), False
        else:
            chosen, rows, _ = K.decide(q, inc, cands, led.history(q.sequence_id), est, pol)
            if chosen is None:
                text, u, ab = None, 0.0, True
            else:
                row = next(r for r in rows if r["_c"] is chosen)
                led.append(q.sequence_id, _entry(q, chosen, row, pol, q.sequence_id), chosen.text)
                text, u, ab = chosen.text, row["utility"], False
        new = RK.clues_of(text) if text else []
        if field not in _exact_seen(new):
            refusals[field] = refusals.get(field, 0) + 1
        observed += new
        cands_after = sorted(o.name for o in A.consistent_orgs(observed, env.orgs, env.vocab))
        p1 = p_at(cands_after, victim.name, 1)
        curve.append(p1)
        if first_id is None and cands_after == [victim.name]:
            first_id = pos
        utils.append(u)
        absts.append(ab)
    return {"curve": curve, "p1": curve[-1], "identified": float(curve[-1] == 1.0),
            "first_id": first_id, "utility": float(np.mean(utils)),
            "abstain": float(np.mean(absts))}


def exp_adaptive(env: Env, rep: Reporter, tuned: dict) -> dict:
    sets = {"test": sorted({env.seqs[s][0].incident_id for s in env.seq_ids("test")}),
            "all 98": sorted(env.incidents)}
    methods = [("B3", None), ("B6", tuned["B6"]), ("B8", tuned["B8"])]
    rows, curves = [], []
    for split, incs in sets.items():
        for m, b in methods:
            pol, est = method_setup(env, m, b)
            for order in ("fixed", "random", "adaptive", "adaptive, detail required"):
                res = []
                reps = 5 if order == "random" else 1
                insist = order.endswith("required")
                for i in incs:
                    for k in range(reps):
                        r = attack_sequence(env, env.incidents[i], m, pol, est,
                                            order.split(",")[0], random.Random(f"{i}-{k}"),
                                            f"{order.split(',')[0]}{'R' if insist else ''}{k}",
                                            insist)
                        r["inc"] = i
                        res.append(r)
                byinc = defaultdict(list)
                for r in res:
                    byinc[r["inc"]].append(r["p1"])
                p1, lo, hi = boot_ci({k: float(np.mean(v)) for k, v in byinc.items()})
                ids_ = [r["first_id"] for r in res if r["first_id"] is not None]
                rows.append({"Incidents": split, "Method": K.METHOD_NAMES[m], "Ordering": order,
                             "Utility": round(float(np.mean([r["utility"] for r in res])), 3),
                             "Abstain": round(float(np.mean([r["abstain"] for r in res])), 3),
                             "P@1": round(p1, 3), "P@1 95% CI": f"[{lo:.3f}, {hi:.3f}]",
                             "Identified": round(float(np.mean([r["identified"] for r in res])), 3),
                             "Median query of identification":
                                 float(np.median(ids_)) if ids_ else "-"})
                if split == "test":
                    for pos in range(10):
                        curves.append({"method": m, "ordering": order, "query": pos + 1,
                                       "p_at_1": float(np.mean([r["curve"][pos] for r in res]))})
    rep.table("t11_11_adaptive_attacker", rows,
              "Phase 11.11: an attacker that chooses which detail the analyst is asked to add "
              "next (expected-crowd minimisation over its current anonymity set, re-asking "
              "refused details up to twice), against fixed and random orderings of the same "
              "five details at full detail. Random: 5 orderings per incident. 'Detail "
              "required': the analyst also marks the requested detail as required at full "
              "detail, so the gateway can only send it or abstain.")
    fig, axes = plt.subplots(1, 3, figsize=(7.0, 2.3), sharey=True)
    col = {"fixed": PALETTE[0], "random": PALETTE[2], "adaptive": PALETTE[1],
           "adaptive, detail required": PALETTE[3]}
    for ax, m in zip(axes, ("B3", "B6", "B8")):
        for order in ("fixed", "random", "adaptive", "adaptive, detail required"):
            ys = [c["p_at_1"] for c in curves if c["method"] == m and c["ordering"] == order]
            ax.plot(range(1, 11), ys, marker="o", ms=3, color=col[order], label=order)
        ax.set_title(K.METHOD_NAMES[m], fontsize=8)
        ax.set_xlabel("Question")
        ax.set_xticks(range(1, 11))
    axes[0].set_ylabel("Attacker $P_1$")
    axes[0].legend(fontsize=7, frameon=False)
    fig.tight_layout()
    rep.figure("f11_2_adaptive_attacker", fig,
               "Attacker success after each question for fixed, random and adaptive ordering",
               curves)
    return {"rows": rows}


# ======================================================================
# 11.12 semantic retrieval attacker (no exact string matching)
# ======================================================================


def org_profile(o: Org) -> str:
    months = " ".join(BM.MONTHS[m - 1] for m in o.disclosure_months)
    funcs = " ".join(sorted({BM.BUSINESS_UNITS[u] for u in o.business_units}))
    return (f"{o.industry} {o.sector} organisation based in {o.country} {o.continent}, "
            f"a {o.size} company; units {' '.join(o.business_units)}; {funcs}; "
            f"breach disclosed {months}")


class SemanticAttacker:
    """A10: soft (similarity-based) matching of every public attribute value against every
    released sentence, with no exact string matching. Each value and each sentence is
    embedded with character n-gram TF-IDF (3-5 grams, so inflected or partial wording still
    scores); the evidence for a value is its best cosine similarity with any sentence, and an
    organisation's score is the summed evidence for its own industry, sector, country,
    continent, size, best-matching unit and function, and disclosed month. It claims an
    identification when the top score beats the runner-up by at least theta, tuned on the
    dev split only."""

    def __init__(self, orgs: list[Org]):
        from sklearn.feature_extraction.text import TfidfVectorizer

        self.orgs = orgs
        vals = set()
        for o in orgs:
            vals |= {o.industry, o.sector, o.country, o.continent, o.size,
                     *o.business_units, *(BM.BUSINESS_UNITS[u] for u in o.business_units),
                     *(BM.MONTHS[m - 1] for m in o.disclosure_months)}
        self.values = sorted(vals)
        self.vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)
        self.V = self.vec.fit_transform(self.values)
        self.idx = {v: i for i, v in enumerate(self.values)}
        self.theta = 0.0

    @staticmethod
    def _sentences(texts: list[str]) -> list[str]:
        out = []
        for t in texts:
            # dates are read semantically: 2026-03-14 -> March
            t = re.sub(rf"{BM.YEAR}-(\d\d)-\d\d", lambda m: BM.MONTHS[int(m.group(1)) - 1], t)
            out += [s for s in re.split(r"(?<=[.?!])\s+", t) if s.strip()]
        return out

    def scores(self, texts: list[str]) -> dict[str, float]:
        sents = self._sentences(texts)
        if not sents:
            return {o.name: 0.0 for o in self.orgs}
        S = self.vec.transform(sents)
        ev = (self.V @ S.T).toarray().max(axis=1)  # best sentence per value
        e = lambda v: float(ev[self.idx[v]])  # noqa: E731
        out = {}
        for o in self.orgs:
            out[o.name] = (e(o.industry) + e(o.sector) + e(o.country) + e(o.continent)
                           + e(o.size) + max(e(u) for u in o.business_units)
                           + max(e(BM.BUSINESS_UNITS[u]) for u in o.business_units)
                           + max([e(BM.MONTHS[m - 1]) for m in o.disclosure_months] or [0.0]))
        return out

    def claim(self, sc: dict[str, float]) -> str | None:
        top = sorted(sc.items(), key=lambda kv: -kv[1])[:2]
        return top[0][0] if top[0][1] - top[1][1] >= self.theta else None

    def tune(self, cases: list[tuple[list[str], str]]) -> float:
        """Pick theta maximising F1 of identification claims on (texts, victim) dev cases."""
        margins = []
        for texts, v in cases:
            sc = self.scores(texts)
            top = sorted(sc.items(), key=lambda kv: -kv[1])[:2]
            margins.append((top[0][1] - top[1][1], top[0][0] == v))
        best, best_f1 = 0.0, -1.0
        for th in sorted({round(m, 4) for m, _ in margins} | {0.0}):
            tp = sum(m >= th and ok for m, ok in margins)
            fp = sum(m >= th and not ok for m, ok in margins)
            fn = sum(ok for m, ok in margins) - tp
            f1 = 2 * tp / max(2 * tp + fp + fn, 1)
            if f1 > best_f1:
                best, best_f1 = th, f1
        self.theta = best
        return best


def exp_semantic(env: Env, rep: Reporter, tuned: dict) -> dict:
    att = SemanticAttacker(env.orgs)
    dev_cases = []
    for m in ("B1", "B3"):  # dev releases with many true identifications to tune theta
        pol, est = method_setup(env, m, tuned.get(m))
        for sid in env.seq_ids("dev"):
            qs = env.seqs[sid]
            recs = run_stream(env, qs, m, pol, est)
            dev_cases.append(([r["text"] for r in recs if r["text"]],
                              env.victim(qs[0].incident_id).name))
    theta = att.tune(dev_cases)
    rows = []
    for m in ("B3", "B6", "B8"):
        pol, est = method_setup(env, m, tuned.get(m))
        res = {}
        claims = correct = 0
        for sid in env.seq_ids("test"):
            qs = env.seqs[sid]
            recs = run_stream(env, qs, m, pol, est)
            v = env.victim(qs[0].incident_id).name
            sc = att.scores([r["text"] for r in recs if r["text"]])
            c = att.claim(sc)
            claims += c is not None
            correct += c == v
            res[sid] = {"p1": rank_p_at(sc, v, 1), "p5": rank_p_at(sc, v, 5)}
        p1, lo, hi = boot_ci(incident_means(res, "p1"))
        n = len(res)
        rows.append({"Method": K.METHOD_NAMES[m], "theta (dev)": round(theta, 4),
                     "P@1": round(p1, 3), "P@1 95% CI": f"[{lo:.3f}, {hi:.3f}]",
                     "P@5": round(mean_of(res, "p5"), 3),
                     "Identification claims": round(claims / n, 3),
                     "Correct (re-identified)": round(correct / n, 3),
                     "False matches": round((claims - correct) / n, 3),
                     "Claim precision": round(correct / claims, 3) if claims else "-"})
    rep.table("t11_12_semantic_attacker", rows,
              "Phase 11.12: semantic retrieval attacker A10 (character n-gram TF-IDF profiles, "
              "no exact string matching; claim threshold tuned on dev releases of B1 and B3), "
              "test split. Rates are per sequence.")
    return {"rows": rows, "theta": theta}


# ======================================================================
# 11.13 hindsight-optimal oracle (upper bound, not deployable)
# ======================================================================


def oracle_sequence(env: Env, qs: list[Query], budget: float, est) -> list[dict]:
    """Knows all ten questions in advance; chooses for each a candidate (same menu, hard
    rule and U_min as CTI-SAFE) or abstention to maximise total utility subject to the same
    cumulative budget R <= B after every release (dynamic programming over released clue
    sets). Ties: lower final risk."""
    u_min = UT.ALPHA * UT.TAU
    states: dict[frozenset, tuple[float, list]] = {frozenset(): (0.0, [])}
    for q in qs:
        inc = env.incidents[q.incident_id]
        opts = []
        for c in env.menus[q.query_id]:
            if C.has_exact_identifier(c.levels):
                continue
            u = UT.utility(c, q, inc)
            if u >= u_min - 1e-9:
                opts.append((c, u, frozenset(RK.clues_of(c.text))))
        new: dict[frozenset, tuple[float, list]] = {}

        def keep(s, val, path):
            if s not in new or val > new[s][0] + 1e-12:
                new[s] = (val, path)

        for s, (val, path) in states.items():
            keep(s, val, path + [None])
            for c, u, cl in opts:
                s2 = s | cl
                if est.risk(list(s2), []) <= budget + 1e-9:
                    keep(s2, val + u, path + [(c, u)])
        states = new
    best = max(states.items(), key=lambda kv: (round(kv[1][0], 9), -est.risk(list(kv[0]), [])))
    out = []
    for q, ch in zip(qs, best[1][1]):
        out.append({"q": q, "tag": K._tag(ch[0]) if ch else None,
                    "text": ch[0].text if ch else None, "utility": ch[1] if ch else 0.0,
                    "abstain": ch is None, "rows": []})
    return out


def exp_oracle(env: Env, rep: Reporter, ids: list[str], tuned: dict, sweeps: dict) -> dict:
    est = RK.make("E3", env.orgs)
    pts = []
    at_b = None
    for b in BUDGETS:
        res = {}
        for sid in ids:
            qs = env.seqs[sid]
            recs = oracle_sequence(env, qs, b, est)
            v = env.victim(qs[0].incident_id)
            m = seq_metrics(env, recs, v, "A3")
            m["identified_A4"] = seq_metrics(env, recs, v, "A4")["identified"]
            res[sid] = m
        pts.append((b, mean_of(res, "p1"), mean_of(res, "utility")))
        if abs(b - tuned["B8"]) < 1e-9:
            at_b = res
    b8 = run_method_seqs(env, "B8", ids, tuned["B8"], attackers=("A3", "A4"))
    rows = []
    for label, res in (("B8 CTI-SAFE (online)", b8),
                       ("Oracle with hindsight (upper bound, not deployable)", at_b)):
        u, lo, hi = boot_ci(incident_means(res, "utility"))
        rows.append({"Method": label, "Budget": tuned["B8"], "Utility": round(u, 3),
                     "Utility 95% CI": f"[{lo:.3f}, {hi:.3f}]",
                     "P@1": round(mean_of(res, "p1"), 3),
                     "Identified (A4)": round(mean_of(res, "identified_A4"), 3),
                     "Abstain": round(mean_of(res, "abstain"), 3)})
    gap, glo, ghi = boot_ci(incident_means(at_b, "utility"), incident_means(b8, "utility"))
    rows.append({"Method": "Gap (oracle - CTI-SAFE)", "Budget": tuned["B8"],
                 "Utility": round(gap, 3), "Utility 95% CI": f"[{glo:.3f}, {ghi:.3f}]",
                 "P@1": "-", "Identified (A4)": "-", "Abstain": "-"})
    mp = []
    for name, ps in (("B8 CTI-SAFE (online)", [(p, u) for _, p, u in sweeps.get("B8", [])]),
                     ("Oracle with hindsight", [(p, u) for _, p, u in pts])):
        if ps:
            mp.append({"Method": name,
                       **{f"U at P@1<={lv}": round(frontier(ps, lv), 3) for lv in LEVELS}})
    rep.table("t11_13_oracle", rows,
              "Phase 11.13: hindsight-optimal oracle with the same candidates, estimator, "
              "budget, hard rule and U_min as CTI-SAFE, but knowledge of all future questions "
              "(an upper bound, not a deployable competitor), test split.")
    rep.table("t11_13b_oracle_matched_privacy", mp,
              "Utility at matched privacy: online CTI-SAFE vs the hindsight oracle (test).")
    return {"rows": rows, "matched": mp,
            "sweep": [{"budget": b, "p_at_1": p, "utility": u} for b, p, u in pts]}


# ======================================================================
# 11.14 failure cases
# ======================================================================


def exp_failures(env: Env, rep: Reporter, ids: list[str], tuned: dict,
                  theta: float | None = None) -> dict:
    """Every test sequence in which CTI-SAFE (B = tuned) is beaten by an attacker outside
    its model: identified, or left below the floor, by side information, a breach prior or
    (if theta is given) a correct claim of the semantic attacker A10."""
    sem = None
    if theta is not None:
        sem = SemanticAttacker(env.orgs)
        sem.theta = theta
    pol, est = method_setup(env, "B8", tuned["B8"])
    fl = floor_of(tuned["B8"], len(env.orgs))
    rows = []
    for sid in ids:
        qs = env.seqs[sid]
        recs = run_stream(env, qs, "B8", pol, est)
        v = env.victim(qs[0].incident_id)
        texts = [r["text"] for r in recs if r["text"]]
        base = A.attack("A3", texts, env.orgs, env.vocab).candidates
        released = sorted({f for t in texts for f, _ in A.extract_clues(t)})
        for k in (1, 2):
            rng = random.Random(f"{sid}-side" if k == 1 else f"{sid}-side2")
            fields = rng.sample(SIDE_FIELDS, k)
            rng = random.Random(f"{sid}-side" if k == 1 else f"{sid}-side2")
            c = side_info_crowd(texts, env.orgs, env.vocab, v, k, rng)
            if len(c) < fl:
                rows.append({"Sequence": sid, "Attacker": f"A8 +{k} attribute(s)",
                             "Outside knowledge": ", ".join(fields),
                             "Clue types released": ", ".join(released) or "none",
                             "Crowd (modelled)": len(base), "Crowd (attacker)": len(c),
                             "Identified": "yes" if c == [v.name] else "no"})
        if sem is not None:
            ssc = sem.scores(texts)
            if sem.claim(ssc) == v.name:
                rows.append({"Sequence": sid, "Attacker": "A10 semantic (correct claim)",
                             "Outside knowledge": "none (similarity matching)",
                             "Clue types released": ", ".join(released) or "none",
                             "Crowd (modelled)": len(base),
                             "Crowd (attacker)": effective_crowd(ssc, v.name),
                             "Identified": "yes"})
        sc = score_bayes(texts, env.orgs, env.vocab)
        ec = effective_crowd(sc, v.name)
        if ec < fl:
            rows.append({"Sequence": sid, "Attacker": "A6 breach prior",
                         "Outside knowledge": "victims are breach-notified",
                         "Clue types released": ", ".join(released) or "none",
                         "Crowd (modelled)": len(base), "Crowd (attacker)": ec,
                         "Identified": "yes" if ec == 1 else "no"})
    rep.table("t11_14_failure_cases", rows or [{"Sequence": "-", "Attacker": "-",
                                                 "Outside knowledge": "-",
                                                 "Clue types released": "-",
                                                 "Crowd (modelled)": "-",
                                                 "Crowd (attacker)": "-", "Identified": "-"}],
              "Phase 11.14: every test sequence in which CTI-SAFE's modelled floor is beaten "
              "by an attacker with knowledge outside the model.")
    by = defaultdict(lambda: [0, 0])
    for r in rows:
        by[r["Attacker"]][0] += 1
        by[r["Attacker"]][1] += r["Identified"] == "yes"
    return {"n": len(rows), "by_attacker": {k: {"below_floor": a, "identified": b}
                                            for k, (a, b) in by.items()}}


# ======================================================================
# Entry point
# ======================================================================


def phase11(env: Env, run_dir, tuned: dict, reports=None, design: dict | None = None,
            parts: tuple[str, ...] = ("attackers", "directory", "simulatable", "sensitivity",
                                       "tasks", "scope", "cv", "universes", "security",
                                       "noabstain", "adaptive", "semantic", "oracle",
                                       "failures")) -> dict:
    rep = Reporter(run_dir)
    ids = env.seq_ids("test")
    out: dict[str, Any] = {}
    sweeps = {}
    if "attackers" in parts:
        out["attackers"] = exp_attackers(env, rep, ids, tuned)
    if "directory" in parts:
        out["directory"] = exp_directory(env, rep, ids)
    if "simulatable" in parts:
        for m in ("B5", "B6", "B8"):
            sweeps[m] = sweep(env, m, ids)
        out["simulatable"] = exp_simulatable(env, rep, ids, sweeps)
    if "sensitivity" in parts:
        out["sensitivity"] = exp_sensitivity(env, rep, ids)
    if "tasks" in parts:
        out["tasks"] = exp_tasks(env, rep, ids, tuned)
    if "scope" in parts:
        out["scope"] = exp_scope(env, rep, tuned)
    if "cv" in parts:
        cv = exp_cv(env, rep)
        cv.pop("cache")
        out["cv"] = cv
    if "security" in parts:
        out["security"] = exp_security(env, rep, ids, tuned)
    if "noabstain" in parts:
        out["noabstain"] = exp_noabstain(env, rep, ids, tuned)
    if "adaptive" in parts:
        out["adaptive"] = exp_adaptive(env, rep, tuned)
    if "semantic" in parts:
        out["semantic"] = exp_semantic(env, rep, tuned)
    if "oracle" in parts:
        if "B8" not in sweeps:
            sweeps["B8"] = sweep(env, "B8", ids)
        out["oracle"] = exp_oracle(env, rep, ids, tuned, sweeps)
    if "failures" in parts:
        out["failures"] = exp_failures(env, rep, ids, tuned,
                                       (out.get("semantic") or {}).get("theta"))
    if "universes" in parts and reports is not None:
        out["universes"] = exp_universes(rep, reports, [
            ("200 orgs", 200, 0.6, False), ("400 orgs, correlated", 400, 0.4, True),
            ("800 orgs", 800, 0.4, False), ("1600 orgs", 1600, 0.4, False)], design)
    rep.close("Phase 11 — Robustness of the guarantee and of the comparison")
    return out
