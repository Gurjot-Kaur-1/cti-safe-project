"""Phase 11: attacks on the protected ledger, and the robustness helpers.
Run from the project root with:  python -m pytest"""

import json
from pathlib import Path

import pytest

from ctisafe import robustness as RB
from ctisafe import security
from ctisafe.ledger import ProtectedLedger, StaleHistoryError
from ctisafe.schemas import Incident, LedgerEntry, Org, Query

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "benchmark_full"


def _entries(n, clue):
    return [LedgerEntry(incident_token="x", release_number=i + 1, task_type="timeline",
                        risk_estimate=0.1, cumulative_risk_estimate=0.2, policy_version="v1",
                        decision="approve", clues=[("industry", clue)]) for i in range(n)]


def test_every_attack_on_the_ledger_is_defended_except_unanchored_rollback():
    rows = security.scenarios(_entries(4, "software"), _entries(3, "insurance"))
    undefended = [r["Scenario"] for r in rows if r["Defended"] != "yes"]
    assert undefended == ["truncate the newest record, no external anchor"]


def test_stale_history_is_rejected():
    led = ProtectedLedger()
    snap = led.snapshot("I")
    led.append("I", _entries(1, "software")[0], "", expected=snap)
    with pytest.raises(StaleHistoryError):
        led.append("I", _entries(1, "software")[0], "", expected=snap)


@pytest.fixture(scope="module")
def env():
    if not DATA.exists():
        pytest.skip("benchmark not built (run configs/phase9_full.yaml)")
    orgs = [Org(**o) for o in json.loads((DATA / "universe.json").read_text("utf-8"))]
    incs = [Incident.model_validate_json(x) for x in (DATA / "incidents.jsonl").open(encoding="utf-8")]
    qs = [Query.model_validate_json(x) for x in (DATA / "queries.jsonl").open(encoding="utf-8")]
    return RB.Env.from_parts(orgs, incs, qs, "test")


def test_minimality_attacker_never_excludes_the_victim(env):
    pol, est = RB.method_setup(env, "B8", 0.7)
    for sid in env.seq_ids("test")[:9]:
        qs = env.seqs[sid]
        recs = RB.run_stream(env, qs, "B8", pol, est)
        assert env.victim(qs[0].incident_id).name in RB.minimality_attack(env, recs, pol, est)


def test_simulatable_risk_ignores_the_victims_values(env):
    est = RB.E3Simulatable(env.orgs)
    h = [("industry", "finance")]
    a = est.risk(h, [("region", "India")])
    b = est.risk(h, [("region", "Germany")])  # same granularity, other value
    assert a == b


def test_hypothetical_clues_reproduce_the_real_release(env):
    inc = env.incidents[env.seqs[env.seq_ids("test")[0]][0].incident_id]
    v = env.victim(inc.incident_id)
    unit = inc.ladders["business_unit"][0]
    clues = [("industry", v.industry), ("business_unit", unit),
             ("incident_time", inc.ladders["incident_time"][2])]
    assert RB.hypo_clues(clues, v, unit, v.disclosure_months[0]) == clues
