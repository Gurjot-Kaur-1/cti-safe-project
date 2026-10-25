"""End-to-end pipeline: the trusted harness. Each phase turns one placeholder stage into
real code; how experiments are launched (python run.py <config>) never changes.

Implemented so far:
  Phase 1  load_data        (runs when the config sets pipeline.smah_dir)
  Phase 2  build_benchmark  (runs when the config has a pipeline.benchmark section)

This is the only module besides oracle.py that may call the oracle: it builds the answer
key and, later, scores results. Modules it calls never receive oracle data.
"""

from __future__ import annotations

import json
import logging
import random
from pathlib import Path
from typing import Any

from ctisafe import benchmark, dataset, oracle, report
from ctisafe.experiment import DecisionLogger, ExperimentConfig
from ctisafe.schemas import Report

STAGES = [
    "load_data",            # Phase 1
    "build_benchmark",      # Phase 2
    "generate_candidates",  # Phase 3
    "score_utility",        # Phase 4
    "estimate_risk",        # Phase 5-6
    "select_release",       # Phase 8
    "update_ledger",        # Phase 7
    "evaluate",             # Phase 9
]


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def _write_jsonl(path: Path, models: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        f.writelines(m.model_dump_json() + "\n" for m in models)


# ---------- Phase 1 ----------


def load_data(cfg: ExperimentConfig, run_dir: Path, logger: logging.Logger
              ) -> tuple[dict[str, Any], list[Report], dict[str, list[str]]]:
    """Load + validate the CTI corpus (SMAH-CTI or AnnoCTR), profile it, check ATT&CK IDs,
    fix the pilot."""
    p = cfg.pipeline
    name = p.get("dataset", "smah")
    data_dir = p.get("data_dir") or p["smah_dir"]
    report.DATASET["name"] = dataset.DATASET_NAMES[name]
    reports = dataset.load_dataset(name, data_dir)
    logger.info("loaded %d sentences of %s from %s", len(reports), report.DATASET["name"],
                data_dir)

    prof = dataset.profile(reports)
    if p.get("attack_bundles"):
        prof["attack_check"] = dataset.check_attack_ids(reports, p["attack_bundles"])
        t = prof["attack_check"]["techniques"]
        logger.info("ATT&CK check: %d techniques active, %d revoked, %d deprecated, %d unknown",
                    t["active"], len(t["revoked"]), len(t["deprecated"]), len(t["unknown"]))
    _write_json(run_dir / "dataset_profile.json", prof)

    # The pilot list is frozen on first creation and committed to Git.
    pilot_file = Path(p.get("pilot_file", "data/pilot.json"))
    if pilot_file.exists():
        pilot = json.loads(pilot_file.read_text("utf-8"))
        logger.info("using frozen pilot list %s", pilot_file)
    else:
        pilot = dataset.select_pilot(reports, p.get("pilot_train", 15), p.get("pilot_dev", 5))
        _write_json(pilot_file, pilot)
        logger.info("created pilot list %s (commit it)", pilot_file)
    _write_json(run_dir / "pilot.json", pilot)
    report.phase1(reports, prof, pilot, run_dir)  # tables, figures, metrics

    summary = {"sentences": len(reports), "pilot_reports": sum(len(v) for v in pilot.values())}
    return summary, reports, pilot


# ---------- Phase 2 ----------


def build_benchmark(cfg: ExperimentConfig, reports: list[Report], pilot: dict[str, list[str]],
                    run_dir: Path, logger: logging.Logger) -> dict[str, Any]:
    """Generate universe, incidents and query sequences; write the answer key and gold."""
    b = cfg.pipeline["benchmark"]
    rng = random.Random(cfg.seed)  # the ONLY source of randomness: same seed, same benchmark
    orgs = benchmark.build_universe(rng, b["n_orgs"], b["disclosure_rate"])
    report_ids = (pilot["train"] + pilot["dev"] if b.get("reports", "pilot") == "pilot"
                  else sorted({r.report_id for r in reports}))
    incidents = benchmark.build_incidents(rng, reports, report_ids, orgs, b)
    queries = benchmark.build_queries(incidents)

    out = Path(b.get("out_dir", "data/benchmark"))
    _write_json(out / "universe.json", [o.model_dump() for o in orgs])  # public knowledge
    _write_jsonl(out / "incidents.jsonl", incidents)                   # local, trusted
    _write_jsonl(out / "queries.jsonl", queries)                       # local, trusted
    gold = oracle.gold_outcomes(queries, incidents, orgs)
    manifest = oracle.write_manifest(oracle.secrets_for(incidents), gold, name=out.name)
    logger.info("benchmark: %d orgs, %d incidents, %d queries -> %s; answer key -> %s",
                len(orgs), len(incidents), len(queries), out, manifest)

    params = {k: v for k, v in b.items() if k != "out_dir"} | {"seed": cfg.seed}
    report.phase2(orgs, incidents, queries, gold, benchmark.SCHEDULES, benchmark.QUASI_FIELDS,
                  params, run_dir)  # tables, figures, metrics
    return {"incidents": len(incidents), "queries": len(queries),
            "_data": (orgs, incidents, queries)}



# ---------- Orchestration ----------


def run_pipeline(cfg: ExperimentConfig, run_dir: Path, decisions: DecisionLogger,
                 logger: logging.Logger) -> dict[str, Any]:
    summary: dict[str, Any] = {"status": "ok", "experiment": cfg.name}
    done = set()

    if "smah_dir" in cfg.pipeline or "data_dir" in cfg.pipeline:
        summary["load_data"], reports, pilot = load_data(cfg, run_dir, logger)
        done.add("load_data")
        if "benchmark" in cfg.pipeline:
            bench = build_benchmark(cfg, reports, pilot, run_dir, logger)
            orgs, incidents, queries = bench.pop("_data")
            summary["build_benchmark"] = bench
            done.add("build_benchmark")
            if "evaluation" in cfg.pipeline:  # Phases 3-9
                from ctisafe import experiments
                ctx = experiments.Ctx(cfg.pipeline["evaluation"], reports, orgs,
                                      {i.incident_id: i for i in incidents}, queries, run_dir,
                                      logger, decisions)
                m = experiments.run_all(ctx)
                summary["evaluation"] = {k: v for k, v in m.get("phase8_tuning", {}).items()}
                done.update(STAGES[2:])

    for stage in STAGES:
        if stage not in done:
            logger.info("stage %-20s no-op", stage)

    if not cfg.pipeline:  # smoke config: prove the decision log works
        decisions.log(query_id="SMOKE-Q1", incident_id="SMOKE-INC", candidates=[],
                      risk_scores={}, utility_scores={}, decision="abstain",
                      reason="smoke test: no-op pipeline")
    return summary
