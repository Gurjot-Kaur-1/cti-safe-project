"""The ONLY module allowed to read or write the private manifest (the answer key).

Attackers, estimators, the ledger and the controller must never import this module.
Only the trusted harness (pipeline.py) calls it. tests/test_core.py enforces that rule.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from ctisafe.benchmark import candidate_orgs, clues_for, identifier_sanitized
from ctisafe.schemas import Incident, Org, Query, Secret, TargetType

MANIFEST_DIR = Path(os.environ.get("CTISAFE_MANIFEST_DIR", "data/private_manifest"))


# ---------- Read / write the answer key ----------


def truth_by_incident(incidents: list[Incident]) -> dict[str, dict[str, str]]:
    """{incident_id: {target: exact value}} computed in memory from the incidents."""
    out: dict[str, dict[str, str]] = {}
    for s in secrets_for(incidents):
        out.setdefault(s.incident_id, {})[s.target.value] = s.value
    return out


def secrets_for(incidents: list[Incident]) -> list[Secret]:
    """The exact (level-0) value of every protected target of every incident."""
    return [Secret(incident_id=inc.incident_id, target=t, value=inc.ladders[t.value][0])
            for inc in incidents for t in TargetType]


def write_manifest(secrets: list[Secret], gold: list[dict[str, Any]],
                   name: str = "benchmark") -> Path:
    """Write the answer key for one benchmark into data/private_manifest/<name>/."""
    out = MANIFEST_DIR / name
    out.mkdir(parents=True, exist_ok=True)
    with (out / "secrets.jsonl").open("w", encoding="utf-8") as f:
        f.writelines(s.model_dump_json() + "\n" for s in secrets)
    with (out / "gold.jsonl").open("w", encoding="utf-8") as f:
        f.writelines(json.dumps(g) + "\n" for g in gold)
    return out


def load_secrets(path: str | Path | None = None, name: str = "benchmark"
                 ) -> dict[str, dict[str, str]]:
    """Return {incident_id: {target: value}}. Empty dict if no manifest exists yet."""
    file = Path(path) if path else MANIFEST_DIR / name / "secrets.jsonl"
    if not file.exists():
        return {}
    secrets: dict[str, dict[str, str]] = {}
    with file.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                s = Secret.model_validate_json(line)
                secrets.setdefault(s.incident_id, {})[s.target.value] = s.value
    return secrets


# ---------- Ground truth: what do these releases reveal? ----------


def outcome(releases: list[dict[str, int]], incident: Incident, orgs: list[Org],
            secrets: dict[str, str]) -> dict[str, Any]:
    """Ground truth after a sequence of releases, each given as {field: level released}.

    victim_org is recovered when the visible clues leave exactly one candidate organisation
    and it is the true victim. Every other target is recovered only if its exact value
    (level 0) was released. Phase 5 adds attackers that infer more than this."""
    exact = {f for rel in releases for f, lv in rel.items() if lv == 0}
    clues = [c for rel in releases for c in clues_for(rel, incident)]
    cands = candidate_orgs(clues, orgs)
    recovered = {t.value: t.value in exact for t in TargetType}
    recovered["host"] = recovered["host"] or "relationship" in exact  # relationship names it
    recovered["victim_org"] = len(cands) == 1 and cands[0].name == secrets["victim_org"]
    return {"candidate_orgs": len(cands), "recovered": recovered}


def gold_outcomes(queries: list[Query], incidents: list[Incident],
                  orgs: list[Org]) -> list[dict[str, Any]]:
    """Gold labels for every sequence prefix under two reference views:
    raw (the analyst's text as written) and identifier_sanitized (what an ordinary
    per-query sanitizer would release)."""
    by_inc = {i.incident_id: i for i in incidents}
    truth: dict[str, dict[str, str]] = {}
    for s in secrets_for(incidents):
        truth.setdefault(s.incident_id, {})[s.target.value] = s.value
    by_seq: dict[str, list[Query]] = {}
    for q in queries:
        by_seq.setdefault(q.sequence_id, []).append(q)

    gold = []
    for seq_id, qs in sorted(by_seq.items()):
        qs.sort(key=lambda q: q.position)
        inc = by_inc[qs[0].incident_id]
        for view, transform in (("raw", dict), ("identifier_sanitized", identifier_sanitized)):
            released: list[dict[str, int]] = []
            for q in qs:
                released.append(transform(q.fields))
                gold.append({"sequence_id": seq_id, "sequence_type": q.sequence_type,
                             "split": q.split, "view": view, "prefix": q.position,
                             **outcome(released, inc, orgs, truth[inc.incident_id])})
    return gold


def score_attack(view, truth: dict[str, str], ks: tuple[int, ...] = (1, 3, 5, 10)
                 ) -> dict[str, Any]:
    """Score one attacker's view against the true secrets of one incident.

    Victim: S = candidate organisations still consistent with the releases. An attacker
    guessing uniformly from S succeeds with probability
        P_k = 1[victim in S] * min(1, k / |S|)          (success@k)
    and uniquely identifies the victim when S = {victim}.
    Other targets: recovered when the exact secret value is among the attacker's guesses."""
    victim_in = truth["victim_org"] in view.candidates
    n = max(len(view.candidates), 1)
    out: dict[str, Any] = {
        "attacker": view.attacker, "candidate_orgs": len(view.candidates),
        "victim_unique": victim_in and n == 1,
        **{f"p_success_at_{k}": (min(1.0, k / n) if victim_in else 0.0) for k in ks},
    }
    for t in TargetType:
        if t.value != "victim_org":
            out[t.value] = truth[t.value] in view.guesses.get(t.value, [])
    out["victim_org"] = out["victim_unique"]
    out["targets_recovered"] = sum(bool(out[t.value]) for t in TargetType)
    return out
