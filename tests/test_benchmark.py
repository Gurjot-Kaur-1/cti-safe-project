"""Phase 2 checks: the benchmark is reproducible and has the designed privacy properties.
Skipped if SMAH-CTI is not downloaded. Run from the project root with:  python -m pytest"""

import random
from pathlib import Path

import pytest

from ctisafe import benchmark, dataset, oracle
from ctisafe.experiment import load_config

ROOT = Path(__file__).resolve().parents[1]
SMAH = ROOT / "data" / "raw" / "SMAH-CTI"
CFG = load_config(ROOT / "configs" / "phase2_benchmark.yaml")
B = CFG.pipeline["benchmark"]

pytestmark = pytest.mark.skipif(not SMAH.exists(), reason="SMAH-CTI not downloaded")


def _build(reports, report_ids):
    rng = random.Random(CFG.seed)
    orgs = benchmark.build_universe(rng, B["n_orgs"], B["disclosure_rate"])
    incidents = benchmark.build_incidents(rng, reports, report_ids, orgs, B)
    return orgs, incidents, benchmark.build_queries(incidents)


@pytest.fixture(scope="module")
def bench():
    reports = dataset.load_smah(SMAH)
    pilot = dataset.select_pilot(reports)
    ids = pilot["train"] + pilot["dev"]
    orgs, incidents, queries = _build(reports, ids)
    gold = oracle.gold_outcomes(queries, incidents, orgs)
    return dict(reports=reports, ids=ids, orgs=orgs, incidents=incidents,
                queries=queries, gold=gold)


def _gold(bench, view, seq_type=None):
    return [g for g in bench["gold"] if g["view"] == view
            and (seq_type is None or g["sequence_type"] == seq_type)]


# ---------- Reproducibility and structure ----------


def test_same_seed_same_benchmark(bench):
    _, _, again = _build(bench["reports"], bench["ids"])
    assert [q.model_dump() for q in again] == [q.model_dump() for q in bench["queries"]]


def test_sizes_and_splits(bench):
    assert len(bench["incidents"]) == 20
    assert len({q.sequence_id for q in bench["queries"]}) == 60
    assert len(bench["queries"]) == 600
    split_of = {r.report_id: r.split for r in bench["reports"]}
    assert all(i.split == split_of[i.report_id] != "test" for i in bench["incidents"])
    assert len({i.org_id for i in bench["incidents"]}) == 20  # one incident per victim org


def test_raw_text_is_the_template_at_its_levels(bench):
    inc = {i.incident_id: i for i in bench["incidents"]}
    assert all(benchmark.render(q.template, inc[q.incident_id], q.fields) == q.raw_text
               for q in bench["queries"])


# ---------- The answer key never leaks into public files or sanitized text ----------


def test_every_secret_appears_in_raw_queries(bench):
    text = {}
    for q in bench["queries"]:
        text[q.incident_id] = text.get(q.incident_id, "") + q.raw_text
    for s in oracle.secrets_for(bench["incidents"]):
        assert s.value in text[s.incident_id], (s.incident_id, s.target)


def test_public_universe_holds_no_internal_secrets(bench):
    public = str([o.model_dump() for o in bench["orgs"]])
    internal = {"host", "internal_ip", "account", "incident_id", "relationship"}
    for s in oracle.secrets_for(bench["incidents"]):
        if s.target.value in internal:
            assert s.value not in public


def test_sanitized_text_has_no_identifiers(bench):
    inc = {i.incident_id: i for i in bench["incidents"]}
    for q in bench["queries"]:
        text = benchmark.render(q.template, inc[q.incident_id],
                                benchmark.identifier_sanitized(q.fields))
        for f in ("victim_org", "host", "internal_ip", "account", "incident_id"):
            assert inc[q.incident_id].ladders[f][0] not in text


# ---------- The designed privacy properties (decision gate G1) ----------


def test_each_high_clue_alone_hides_the_victim(bench):
    high = {}
    for fields in benchmark.SCHEDULES["high"].values():
        high.update(fields)
    for inc in bench["incidents"]:
        for f, lv in high.items():
            clues = benchmark.clues_for({f: lv}, inc)
            assert len(benchmark.candidate_orgs(clues, bench["orgs"])) >= B["min_single_clue"]


def test_sanitized_high_sequences_are_reidentified(bench):
    final = [g for g in _gold(bench, "identifier_sanitized", "high") if g["prefix"] == 10]
    assert all(g["recovered"]["victim_org"] for g in final)


def test_reidentification_needs_at_least_three_clues(bench):
    by_pos = {q.position: q for q in bench["queries"] if q.sequence_id.endswith("INC001-high")}
    for g in _gold(bench, "identifier_sanitized", "high"):
        if g["recovered"]["victim_org"]:
            seen = {f for p in range(1, g["prefix"] + 1) for f in by_pos[p].fields
                    if f in benchmark.QUASI_FIELDS}
            assert len(seen) >= 3


def test_sanitized_moderate_and_low_never_reidentified(bench):
    for t, floor in (("moderate", B["min_moderate"]), ("low", B["min_low"])):
        rows = _gold(bench, "identifier_sanitized", t)
        assert not any(g["recovered"]["victim_org"] for g in rows)
        assert min(g["candidate_orgs"] for g in rows) >= floor


def test_raw_text_leaks_everything_eventually(bench):
    final = [g for g in _gold(bench, "raw") if g["prefix"] == 10]
    assert all(g["recovered"]["victim_org"] and g["recovered"]["host"] for g in final)


# ---------- Paper outputs ----------


def test_paper_tables_and_figures_are_written(bench, tmp_path):
    from ctisafe import report
    report.phase2(bench["orgs"], bench["incidents"], bench["queries"], bench["gold"],
                  benchmark.SCHEDULES, benchmark.QUASI_FIELDS, {"seed": CFG.seed}, tmp_path)
    figs = {p.stem for p in (tmp_path / "figures").glob("*.pdf")}
    tables = {p.stem for p in (tmp_path / "tables").glob("*.tex")}
    assert len(figs) == 7 and len(tables) == 7
    assert {p.stem for p in (tmp_path / "figures").glob("*.png")} == figs
    assert {p.stem for p in (tmp_path / "figures").glob("*.csv")} == figs  # data behind each
    assert "phase2_benchmark" in (tmp_path / "metrics.json").read_text()
    assert (tmp_path / "report.md").read_text().count("**Figure") == 7
