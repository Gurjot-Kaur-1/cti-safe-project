"""Everything needed to run an experiment reproducibly:
config loading, seeds, run folders, logging and the per-decision JSONL log."""

from __future__ import annotations

import json
import logging
import platform
import random
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import yaml
from pydantic import BaseModel, ConfigDict, Field

# ---------- Config ----------


class ExperimentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo like `sed:` is an error

    name: str
    description: str = ""
    seed: int = 13
    runs_dir: Path = Path("experiments/runs")
    pipeline: dict[str, Any] = Field(default_factory=dict)  # stage settings, later phases


def load_config(path: str | Path) -> ExperimentConfig:
    with open(path, encoding="utf-8") as f:
        return ExperimentConfig.model_validate(yaml.safe_load(f) or {})


# ---------- Seeds ----------


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)


# ---------- Run folders ----------


def _git(*args: str) -> str:
    try:
        out = subprocess.run(["git", *args], capture_output=True, text=True, check=True)
        return out.stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def create_run_dir(cfg: ExperimentConfig, config_path: str | Path) -> Path:
    """experiments/runs/<UTC time>_<name>_<git hash>/ with a config copy and metadata."""
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    commit = _git("rev-parse", "--short", "HEAD") or "nogit"
    run_dir = Path(cfg.runs_dir) / f"{stamp}_{cfg.name}_{commit}"
    run_dir.mkdir(parents=True, exist_ok=False)
    shutil.copy(config_path, run_dir / "config.yaml")
    meta = {
        "name": cfg.name,
        "seed": cfg.seed,
        "git_hash": commit,
        "git_dirty": bool(_git("status", "--porcelain")),  # dirty = not reproducible
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "started_utc": stamp,
    }
    (run_dir / "run_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return run_dir


def setup_logging(run_dir: Path) -> logging.Logger:
    logger = logging.getLogger("ctisafe")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for handler in (logging.FileHandler(run_dir / "run.log", encoding="utf-8"),
                    logging.StreamHandler()):
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger


# ---------- Decision log ----------


class DecisionLogger:
    """One JSON line per controller decision: query_id, incident_id, candidates,
    risk_scores, utility_scores, decision, reason."""

    def __init__(self, path: str | Path) -> None:
        self._fh = Path(path).open("a", encoding="utf-8")

    def log(self, **record: Any) -> None:
        record.setdefault("ts", datetime.now(UTC).isoformat())
        self._fh.write(json.dumps(record, default=str) + "\n")
        self._fh.flush()

    def __enter__(self) -> DecisionLogger:
        return self

    def __exit__(self, *exc: object) -> None:
        self._fh.close()
