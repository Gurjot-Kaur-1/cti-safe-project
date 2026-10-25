"""Run one experiment.  Usage:  python run.py configs/smoke.yaml"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ctisafe.experiment import (
    DecisionLogger,
    create_run_dir,
    load_config,
    set_seed,
    setup_logging,
)
from ctisafe.pipeline import run_pipeline


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a CTI-SAFE experiment")
    parser.add_argument("config", type=Path, help="path to a YAML config")
    parser.add_argument("--runs-dir", type=Path, default=None, help="override runs_dir")
    args = parser.parse_args()

    cfg = load_config(args.config)
    if args.runs_dir:
        cfg.runs_dir = args.runs_dir
    set_seed(cfg.seed)
    run_dir = create_run_dir(cfg, args.config)
    logger = setup_logging(run_dir)
    logger.info("experiment=%s seed=%d run_dir=%s", cfg.name, cfg.seed, run_dir)

    with DecisionLogger(run_dir / "decisions.jsonl") as decisions:
        summary = run_pipeline(cfg, run_dir, decisions, logger)

    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    logger.info("done: %s", summary)
    print(run_dir)


if __name__ == "__main__":
    main()
