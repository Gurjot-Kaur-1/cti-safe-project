"""Phase 8: the release controller and the eight compared methods (B1-B8).

Decision rule for one query q with candidate menu C(q), history H_t and policy
(B = cumulative risk budget, delta = maximum marginal leakage, U_min = sufficiency):

    F(q) = { c in C(q) :  no exact identifier in c                 (hard rule)
                          R(H_t, c) <= B                           (cumulative budget)
                          dL(c | H_t) <= delta                     (marginal cap)
                          U(c, q) >= U_min(q) }                    (task sufficiency)

    c* = argmax_{c in F(q)} U(c, q)      ties -> lower risk
    if F(q) is empty: abstain (nothing is sent; the analyst is told why)

Methods:
  B1 original          send the raw query                          (no protection)
  B2 redact            remove every sensitive field                (independent)
  B3 pseudonymize      replace identifiers with placeholders       (independent)
  B4 generalize        uniform level-2 generalization              (independent)
  B5 history+ladder    cumulative E3 budget, fixed ladder pseudonym -> generalize -> redact
  B6 task, no history  utility-maximizing, per-query risk cap with E1 (history-free)
  B7 full-history      CTI-SAFE decision rule, full-text ledger
  B8 CTI-SAFE          CTI-SAFE decision rule, compact protected ledger
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from typing import Any

from ctisafe import ledger as ledger_mod
from ctisafe import risk as risk_mod
from ctisafe.candidates import has_exact_identifier
from ctisafe.schemas import Candidate, Decision, Incident, LedgerEntry, Query
from ctisafe.utility import U_MIN, utility

FIXED = {"B1": "orig", "B2": "redact", "B3": "pseudo", "B4": "gen"}
LADDER = ("pseudo", "gen", "redact")


@dataclass(frozen=True)
class Policy:
    estimator: str = "E3"  # E1 | E2 | E3
    budget: float = 0.7  # B, cumulative risk budget
    max_marginal: float = 1.0  # delta, marginal leakage cap (1.0 = off)
    u_min: float = U_MIN  # task sufficiency threshold
    hard_rules: bool = True  # never release an exact identifier
    menu: str = "all"  # all | ladder (B5) | basic (no task conditioning)
    ledger: str = "protected"  # full | compact | protected
    drop_fields: tuple[str, ...] = ()  # ledger ablation
    version: str = "v1"


METHOD_POLICIES = {
    "B5": Policy(menu="ladder", ledger="compact"),
    "B6": Policy(estimator="E1", ledger="compact"),
    "B7": Policy(ledger="full"),
    "B8": Policy(ledger="protected"),
}
METHOD_NAMES = {
    "B1": "B1 Original",
    "B2": "B2 Redaction",
    "B3": "B3 Pseudonymization",
    "B4": "B4 Uniform generalization",
    "B5": "B5 History, fixed ladder",
    "B6": "B6 Task-conditioned, no history",
    "B7": "B7 Full-history controller",
    "B8": "B8 CTI-SAFE",
}


@dataclass
class QueryResult:
    query_id: str
    sequence_id: str
    position: int
    task: str
    decision: str
    chosen: str | None
    text: str | None
    utility: float
    risk: float
    marginal: float
    latency_ms: float
    n_candidates: int
    n_feasible: int
    scores: list[dict[str, Any]] = field(default_factory=list)


def _tag(c: Candidate) -> str:
    return c.candidate_id.split(":", 1)[1]


def decide(
    q: Query, inc: Incident, cands: list[Candidate], history: list, est, policy: Policy
) -> tuple[Candidate | None, list[dict[str, Any]], float]:
    """Apply the decision rule. Returns the chosen candidate (or None), the score of every
    candidate, and the cumulative risk before this query."""
    r_prev = est.risk(history, []) if history else 0.0
    rows = []
    for c in cands:
        if policy.menu == "ladder" and _tag(c) not in LADDER:
            continue
        if policy.menu == "basic" and c.strategy == "task_conditioned":
            continue
        clues = risk_mod.clues_of(c.text)
        r = est.risk(history, clues)
        u = utility(c, q, inc)
        hard_ok = not (policy.hard_rules and has_exact_identifier(c.levels))
        ok = (
            hard_ok
            and r <= policy.budget + 1e-9
            and r - r_prev <= policy.max_marginal + 1e-9
            and u >= policy.u_min - 1e-9
        )
        rows.append(
            {
                "candidate": _tag(c),
                "utility": u,
                "risk": round(r, 4),
                "marginal": round(r - r_prev, 4),
                "hard_ok": hard_ok,
                "feasible": ok,
                "_c": c,
            }
        )
    feas = [r for r in rows if r["feasible"]]
    if not feas:
        return None, rows, r_prev
    if policy.menu == "ladder":  # B5: first feasible step of the fixed ladder
        order = {t: i for i, t in enumerate(LADDER)}
        best = min(feas, key=lambda r: order[r["candidate"]])
    else:
        best = max(feas, key=lambda r: (r["utility"], -r["risk"]))
    return best["_c"], rows, r_prev


def run_sequence(
    method: str,
    queries: list[Query],
    inc: Incident,
    menus: dict[str, list[Candidate]],
    est,
    policy: Policy | None,
    ledger=None,
) -> list[QueryResult]:
    """Run one 10-query sequence through a method. The ledger scope is the sequence."""
    out: list[QueryResult] = []
    scope = queries[0].sequence_id
    for q in sorted(queries, key=lambda q: q.position):
        cands = menus[q.query_id]
        t0 = time.perf_counter()
        if method in FIXED:
            c = next(c for c in cands if _tag(c) == FIXED[method])
            res = QueryResult(
                q.query_id,
                scope,
                q.position,
                q.task.value,
                "approve",
                _tag(c),
                c.text,
                utility(c, q, inc),
                0.0,
                0.0,
                (time.perf_counter() - t0) * 1e3,
                len(cands),
                1,
            )
            out.append(res)
            continue
        if not ledger.verify(scope):  # fail closed: a ledger that does not verify is not used
            out.append(QueryResult(q.query_id, scope, q.position, q.task.value, "abstain", None,
                                   None, 0.0, 1.0, 0.0, (time.perf_counter() - t0) * 1e3,
                                   len(cands), 0, [{"reason": "ledger failed verification"}]))
            continue
        history = ledger.history(scope)
        chosen, rows, r_prev = decide(q, inc, cands, history, est, policy)
        lat = (time.perf_counter() - t0) * 1e3
        if chosen is None:
            res = QueryResult(
                q.query_id,
                scope,
                q.position,
                q.task.value,
                "abstain",
                None,
                None,
                0.0,
                r_prev,
                0.0,
                lat,
                len(rows),
                0,
            )
        else:
            row = next(r for r in rows if r["_c"] is chosen)
            clues = risk_mod.clues_of(chosen.text)
            ledger.append(
                scope,
                LedgerEntry(
                    incident_token=scope,
                    release_number=q.position,
                    task_type=q.task,
                    released_entity_types=sorted(chosen.levels),
                    released_relation_types=["hosts"] if "relationship" in chosen.levels else [],
                    abstraction_levels={f: str(lv) for f, lv in chosen.levels.items()},
                    risk_estimate=row["marginal"],
                    cumulative_risk_estimate=row["risk"],
                    policy_version=policy.version,
                    decision=Decision.approve,
                    clues=clues,
                ),
                chosen.text,
            )
            res = QueryResult(
                q.query_id,
                scope,
                q.position,
                q.task.value,
                "approve",
                row["candidate"],
                chosen.text,
                row["utility"],
                row["risk"],
                row["marginal"],
                lat,
                len(rows),
                sum(r["feasible"] for r in rows),
            )
        res.scores = [{k: v for k, v in r.items() if k != "_c"} for r in rows]
        out.append(res)
    return out


def build(method: str, orgs, policy: Policy | None = None, e2=None):
    """Return (estimator, policy, ledger factory) for a method."""
    if method in FIXED:
        return None, None, lambda: None
    pol = policy or METHOD_POLICIES[method]
    est = e2 if pol.estimator == "E2" else risk_mod.make(pol.estimator, orgs)
    if pol.ledger == "compact":
        return est, pol, lambda: ledger_mod.CompactLedger(drop_fields=pol.drop_fields)
    return est, pol, lambda: ledger_mod.make(pol.ledger)


def with_budget(policy: Policy, budget: float) -> Policy:
    return replace(policy, budget=budget)
