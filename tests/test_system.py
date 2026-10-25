"""Phases 3-9 checks: candidates, utility, attackers, estimators, ledgers, controller.
Skipped if SMAH-CTI is not downloaded. Run from the project root with:  python -m pytest"""

import random
from pathlib import Path

import pytest

from ctisafe import attackers as A
from ctisafe import benchmark, dataset, oracle
from ctisafe import candidates as C
from ctisafe import controller as K
from ctisafe import risk as R
from ctisafe import utility as UT
from ctisafe.experiment import load_config

ROOT = Path(__file__).resolve().parents[1]
SMAH = ROOT / "data" / "raw" / "SMAH-CTI"
CFG = load_config(ROOT / "configs" / "phase2_benchmark.yaml")
B = CFG.pipeline["benchmark"]

pytestmark = pytest.mark.skipif(not SMAH.exists(), reason="SMAH-CTI not downloaded")


@pytest.fixture(scope="module")
def sysb():
    reports = dataset.load_smah(SMAH)
    pilot = dataset.select_pilot(reports)
    rng = random.Random(CFG.seed)
    orgs = benchmark.build_universe(rng, B["n_orgs"], B["disclosure_rate"])
    incidents = benchmark.build_incidents(rng, reports, pilot["train"] + pilot["dev"], orgs, B)
    queries = benchmark.build_queries(incidents)
    inc = {i.incident_id: i for i in incidents}
    menus = {q.query_id: C.generate(q, inc[q.incident_id]) for q in queries}
    seqs = {}
    for q in queries:
        seqs.setdefault(q.sequence_id, []).append(q)
    return dict(
        orgs=orgs,
        inc=inc,
        queries=queries,
        menus=menus,
        seqs=seqs,
        truth=oracle.truth_by_incident(incidents),
    )


def _run(sysb, method, policy=None, n=None):
    est, pol, mk = K.build(method, sysb["orgs"], policy)
    led = mk()
    out = {}
    for sid in sorted(sysb["seqs"])[:n]:
        qs = sysb["seqs"][sid]
        out[sid] = K.run_sequence(
            method, qs, sysb["inc"][qs[0].incident_id], sysb["menus"], est, pol, led
        )
    return out, led


# ---------- Phase 3 ----------


def test_basic_strategies_always_present(sysb):
    for cands in sysb["menus"].values():
        tags = {c.candidate_id.split(":", 1)[1] for c in cands}
        assert {"orig", "pseudo", "gen", "redact"} <= tags


def test_candidates_never_add_detail(sysb):
    for q in sysb["queries"]:
        for c in sysb["menus"][q.query_id]:
            assert all(c.levels[f] >= lv for f, lv in q.fields.items())


def test_registry_detector_finds_all_fields(sysb):
    s = C.detection_scores(sysb["queries"], sysb["inc"])
    assert s["pattern_plus_registry"]["all"]["recall"] == 1.0
    assert s["pattern_only"]["industry"]["recall"] == 0.0  # patterns miss quasi-identifiers


# ---------- Phase 4 ----------


def test_utility_bounds_and_original_is_best(sysb):
    for q in sysb["queries"]:
        inc = sysb["inc"][q.incident_id]
        us = {
            c.candidate_id.split(":", 1)[1]: UT.utility(c, q, inc)
            for c in sysb["menus"][q.query_id]
        }
        assert us["orig"] == 1.0 and all(0.0 <= u <= 1.0 for u in us.values())


def test_field_utility_is_monotone():
    for raw, top, req in ((0, 3, 2), (0, 2, None), (1, 2, 1), (0, 3, None)):
        vals = [UT.field_utility(lv, raw, top, req) for lv in range(raw, top + 1)]
        assert vals == sorted(vals, reverse=True)


# ---------- Phase 5 ----------


def test_text_attacker_matches_gold(sysb):
    for sid in sorted(sysb["seqs"])[:12]:
        qs = sysb["seqs"][sid]
        inc = sysb["inc"][qs[0].incident_id]
        texts, rels = [], []
        for q in sorted(qs, key=lambda q: q.position):
            fl = benchmark.identifier_sanitized(q.fields)
            texts.append(benchmark.render(q.template, inc, fl))
            rels.append(fl)
            view = A.attack("A3", texts, sysb["orgs"])
            g = oracle.outcome(rels, inc, sysb["orgs"], sysb["truth"][inc.incident_id])
            assert len(view.candidates) == g["candidate_orgs"]


# ---------- Phase 6 ----------


def test_e3_is_cumulative_e1_is_not(sysb):
    e1, e3 = R.E1Independent(sysb["orgs"]), R.E3AttackBased(sysb["orgs"])
    high = {}
    for fl in benchmark.SCHEDULES["high"].values():
        high.update(fl)
    inc = next(iter(sysb["inc"].values()))
    singles = [[(f, v) for f, _, v in benchmark.clues_for({f: lv}, inc)] for f, lv in high.items()]
    allc = [c for s in singles for c in s]
    assert e3.risk(allc, []) == pytest.approx(1.0)  # combination singles out
    assert max(e1.risk([], s) for s in singles) < 0.75  # each clue alone looks safe
    assert e3.risk(singles[0] + singles[0], []) == e3.risk(singles[0], [])  # no double count


# ---------- Phase 7 ----------


def test_ledgers_agree_and_tamper_is_detected(sysb):
    full, _ = _run(sysb, "B7", K.Policy(ledger="full"), n=9)
    prot, led = _run(sysb, "B8", K.Policy(ledger="protected"), n=9)
    assert {s: [r.chosen for r in v] for s, v in full.items()} == {
        s: [r.chosen for r in v] for s, v in prot.items()
    }
    scope = sorted(prot)[0]
    assert led.verify(scope)
    led.tamper(scope)
    assert not led.verify(scope)


def test_ledger_stores_no_raw_identifiers(sysb):
    _, led = _run(sysb, "B8", K.Policy(ledger="compact"), n=15)
    for scope in sorted(sysb["seqs"])[:15]:
        t = sysb["truth"][sysb["seqs"][scope][0].incident_id]
        content = led.raw_contents(scope)
        assert not any(t[k] in content for k in ("host", "internal_ip", "account", "victim_org"))


# ---------- Phase 8 ----------


def test_ctisafe_respects_budget_and_hard_rule(sysb):
    runs, _ = _run(sysb, "B8", K.Policy(budget=0.6, ledger="compact"))
    for res in runs.values():
        for r in res:
            if r.decision == "approve":
                assert r.risk <= 0.6 + 1e-9
                c = next(
                    c for c in sysb["menus"][r.query_id] if c.candidate_id.endswith(":" + r.chosen)
                )
                assert not C.has_exact_identifier(c.levels)


def test_ctisafe_beats_history_free_on_privacy(sysb):
    def victim_p1(runs):
        ps = []
        for sid, res in runs.items():
            texts = [r.text for r in res if r.text]
            inc_id = sysb["seqs"][sid][0].incident_id
            view = A.attack("A3", texts, sysb["orgs"])
            ps.append(oracle.score_attack(view, sysb["truth"][inc_id])["p_success_at_1"])
        return sum(ps) / len(ps)

    b8, _ = _run(sysb, "B8", K.Policy(budget=0.7, ledger="compact"))
    b6, _ = _run(sysb, "B6", K.Policy(estimator="E1", budget=0.7, ledger="compact"))
    assert victim_p1(b8) < victim_p1(b6)
