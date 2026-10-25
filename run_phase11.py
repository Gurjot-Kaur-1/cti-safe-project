"""Phase 11: robustness experiments on an existing benchmark and run.

Usage (from the project root, after `python run.py configs/phase9_full.yaml`):

  python run_phase11.py --run experiments/runs/<phase9 run folder>
  python run_phase11.py --run <run> --parts attackers directory      # only some experiments

Reads the public universe and the local incident/query files of the benchmark (never the
answer key) and the budgets frozen on dev by that run. Writes tables t11_* and figures f11_*
into a new run folder experiments/runs/<time>_phase11/.
"""

from __future__ import annotations

import argparse
import json
import logging
import time
from pathlib import Path

import yaml

from ctisafe import dataset, robustness
from ctisafe.schemas import Incident, Org, Query

ALL = ("attackers", "directory", "simulatable", "sensitivity", "tasks", "scope", "cv",
       "universes", "security", "noabstain", "adaptive", "semantic", "oracle", "failures")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True, help="the phase-9 run folder (for frozen budgets)")
    ap.add_argument("--parts", nargs="*", default=list(ALL), choices=ALL)
    a = ap.parse_args()
    run = Path(a.run)
    cfg = yaml.safe_load((run / "config.yaml").read_text("utf-8"))
    pipe = cfg["pipeline"]
    data = Path(pipe["benchmark"]["out_dir"])
    orgs = [Org(**o) for o in json.loads((data / "universe.json").read_text("utf-8"))]
    incs = [Incident.model_validate_json(x) for x in (data / "incidents.jsonl").open(encoding="utf-8")]
    qs = [Query.model_validate_json(x) for x in (data / "queries.jsonl").open(encoding="utf-8")]
    tuned_raw = json.loads((run / "metrics.json").read_text("utf-8"))["phase8_tuning"]
    tuned = {k.replace("budget_", ""): v for k, v in tuned_raw.items()}
    name = dataset.DATASET_NAMES[pipe.get("dataset", "smah")]
    env = robustness.Env.from_parts(orgs, incs, qs, f"{name}, seed {cfg['seed']}")
    reports = None
    if "universes" in a.parts:
        reports = dataset.load_dataset(pipe.get("dataset", "smah"),
                                       pipe.get("data_dir") or pipe["smah_dir"])
    out_dir = Path(cfg.get("runs_dir", "experiments/runs")) / \
        f"{time.strftime('%Y%m%d-%H%M%S')}_phase11_{run.name.split('_', 1)[1]}"
    out_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        handlers=[logging.FileHandler(out_dir / "run.log"),
                                  logging.StreamHandler()])
    logging.info("phase 11 on %s (%d sequences), tuned budgets %s, parts %s", env.label,
                 len(env.seqs), tuned, a.parts)
    t0 = time.time()
    res = robustness.phase11(env, out_dir, tuned, reports, pipe["benchmark"], tuple(a.parts))
    (out_dir / "phase11.json").write_text(json.dumps(res, indent=2, default=str), "utf-8")
    logging.info("done in %.0f s -> %s", time.time() - t0, out_dir)


if __name__ == "__main__":
    main()
