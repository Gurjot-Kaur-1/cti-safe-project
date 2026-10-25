"""Core checks. Run from the project root with:  python -m pytest"""

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from ctisafe.schemas import EntitySpan, LedgerEntry, Report, Secret

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "ctisafe"


# ---------- 1. Schemas reject bad data ----------


def make_report(**overrides):
    text = "The actor used Mimikatz for credential dumping."
    base = dict(
        report_id="R001", sent_id="R001-S001", source="mitre", sentence_index=1,
        split="train", text=text, relevant=True,
        entities=[{"start": 15, "end": 23, "type": "MalwareTool", "text": "Mimikatz"}],
        tactics=["TA0006"], techniques=["T1003"],
    )
    base.update(overrides)
    return Report.model_validate(base)


def test_valid_report_roundtrip():
    r = make_report()
    assert Report.model_validate_json(r.model_dump_json()) == r


def test_offset_mismatch_rejected():
    with pytest.raises(ValidationError):
        make_report(entities=[{"start": 0, "end": 8, "type": "MalwareTool", "text": "Mimikatz"}])


def test_bad_span_rejected():
    with pytest.raises(ValidationError):
        EntitySpan(start=5, end=5, type="X", text="")


def test_unknown_field_rejected():
    with pytest.raises(ValidationError):
        make_report(colour="blue")


def test_secret_must_be_synthetic():
    with pytest.raises(ValidationError):
        Secret(incident_id="INC-1", target="host", value="FIN-SRV-07", synthetic=False)


def test_ledger_entry_bounds():
    with pytest.raises(ValidationError):
        LedgerEntry(incident_token="T", release_number=1, task_type="timeline",
                    risk_estimate=0.1, cumulative_risk_estimate=1.5,
                    policy_version="v1", decision="approve")


# ---------- 2. Only the oracle may touch the answer key ----------

# oracle.py holds the answer key; pipeline.py is the trusted harness that builds it and,
# later, scores results. Everything else (attackers, estimators, controller) is forbidden.
ALLOWED = {"oracle.py", "pipeline.py", "experiments.py"}  # experiments.py = evaluation harness


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{a.name}" for a in node.names)
    return names


def test_only_oracle_mentions_manifest_path():
    offenders = [p.name for p in PKG.rglob("*.py")
                 if p.name not in ALLOWED and "private_manifest" in p.read_text(encoding="utf-8")]
    assert not offenders, f"manifest path referenced outside the oracle: {offenders}"


def test_nobody_else_imports_oracle():
    offenders = [p.name for p in PKG.rglob("*.py")
                 if p.name not in ALLOWED and any("oracle" in n for n in _imports(p))]
    assert not offenders, f"oracle imported by a non-evaluation module: {offenders}"


# ---------- 3. The run command works end to end ----------


def test_smoke_run(tmp_path):
    out = subprocess.run(
        [sys.executable, "run.py", "configs/smoke.yaml", "--runs-dir", str(tmp_path)],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    run_dir = Path(out.stdout.strip().splitlines()[-1])
    for name in ("config.yaml", "run_meta.json", "run.log", "decisions.jsonl", "summary.json"):
        assert (run_dir / name).exists(), name
    assert json.loads((run_dir / "summary.json").read_text())["status"] == "ok"
    lines = (run_dir / "decisions.jsonl").read_text().splitlines()
    assert len(lines) == 1
    expected = {"query_id", "candidates", "risk_scores", "utility_scores", "decision", "reason"}
    assert expected <= set(json.loads(lines[0]))
