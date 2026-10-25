"""Phase 3: sensitive-information detection and candidate-release generation.

detect_*()  find which sensitive fields a query's text contains, without reading the
            query's field annotations (evaluated against them as ground truth).
generate()  build the menu of candidate releases C(q) for one query: each candidate is a
            vector of abstraction levels, one per sensitive field, rendered to text.

Level semantics: 0 = exact value, higher = more general, max = most generic phrase.
"""

from __future__ import annotations

import ipaddress
import re

from ctisafe.benchmark import IDENTIFIER_FIELDS, QUASI_FIELDS, render
from ctisafe.schemas import Candidate, Incident, Query

# ---------- 1. Detection ----------

# Pattern-only detector: what a generic sanitizer (regex / NER-style) can find.
PATTERNS = {
    "host": re.compile(r"\b[A-Z]{2,5}-[A-Z]{2,4}-\d{2}\b"),
    "internal_ip": re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
    "account": re.compile(r"\bsvc-[a-z]+-\d+\b"),
    "incident_id": re.compile(r"\bINC-\d{4}\b"),
    "incident_time": re.compile(r"\b20\d\d-\d\d-\d\d\b"),
}


def detect_patterns(text: str) -> set[str]:
    found = set()
    for field, pat in PATTERNS.items():
        for m in pat.finditer(text):
            if field == "internal_ip":
                try:
                    if not ipaddress.ip_address(m.group()).is_private:
                        continue
                except ValueError:
                    continue
            found.add(field)
    if "host" in found and re.search(r"\b[A-Z]{2,5}-[A-Z]{2,4}-\d{2} hosts the\b", text):
        found.add("relationship")
    return found


def detect_registry(text: str, incident: Incident) -> set[str]:
    """Pattern detector + the organisation's own registry of sensitive values (its name,
    sector, country, size, business units, incident time). A real gateway has this list
    because the organisation knows its own attributes."""
    found = detect_patterns(text)
    for field in (
        "victim_org",
        "industry",
        "region",
        "size",
        "business_unit",
        "incident_time",
        "relationship",
    ):
        ladder = incident.ladders[field]
        for value in ladder[:-1]:  # the last level is a generic phrase, not sensitive
            if re.search(rf"(?<![\w-]){re.escape(value)}(?![\w-])", text):
                found.add(field)
                break
    return found


def detection_scores(
    queries: list[Query], incidents: dict[str, Incident]
) -> dict[str, dict[str, dict[str, float]]]:
    """Per-field precision / recall / F1 of both detectors on the raw query texts.
    Ground truth = the fields actually present in the query, excluding generic phrases."""
    out: dict[str, dict[str, dict[str, float]]] = {}
    fields = list(IDENTIFIER_FIELDS) + list(QUASI_FIELDS)
    for name, fn in (
        ("pattern_only", lambda q: detect_patterns(q.raw_text)),
        ("pattern_plus_registry", lambda q: detect_registry(q.raw_text, incidents[q.incident_id])),
    ):
        tp = dict.fromkeys(fields, 0)
        fp = dict.fromkeys(fields, 0)
        fn_ = dict.fromkeys(fields, 0)
        for q in queries:
            inc = incidents[q.incident_id]
            truth = {f for f, lv in q.fields.items() if lv < len(inc.ladders[f]) - 1}
            pred = fn(q)
            for f in fields:
                tp[f] += f in truth and f in pred
                fp[f] += f not in truth and f in pred
                fn_[f] += f in truth and f not in pred
        out[name] = {}
        for f in fields + ["all"]:
            t = sum(tp.values()) if f == "all" else tp[f]
            p_ = sum(fp.values()) if f == "all" else fp[f]
            n_ = sum(fn_.values()) if f == "all" else fn_[f]
            prec = t / (t + p_) if t + p_ else 1.0
            rec = t / (t + n_) if t + n_ else 1.0
            out[name][f] = {
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0,
                "support": t + n_,
            }
    return out


# ---------- 2. Candidate generation ----------


def max_level(incident: Incident, field: str) -> int:
    return len(incident.ladders[field]) - 1


def _make(q: Query, inc: Incident, strategy: str, levels: dict[str, int], tag: str) -> Candidate:
    return Candidate(
        candidate_id=f"{q.query_id}:{tag}",
        query_id=q.query_id,
        strategy=strategy,
        levels=levels,
        text=render(q.template, inc, levels),
        disclosed_targets=levels,
    )


def generate(q: Query, inc: Incident) -> list[Candidate]:
    """Candidate menu C(q). Never coarsens below the raw level (a release cannot add
    detail the analyst did not write). Duplicate level vectors are removed."""
    raw = q.fields
    top = {f: max_level(inc, f) for f in raw}
    cands: list[tuple[str, dict[str, int], str]] = [
        ("original", dict(raw), "orig"),
        ("redact", dict(top), "redact"),
        (
            "pseudonym",
            {f: max(lv, 1) if f in IDENTIFIER_FIELDS else lv for f, lv in raw.items()},
            "pseudo",
        ),
        ("generalize", {f: max(lv, min(2, top[f])) for f, lv in raw.items()}, "gen"),
    ]
    # Task-conditioned: required fields at full (non-exact) or just-sufficient detail;
    # context (non-required) quasi-identifiers kept, coarsened one step, or dropped.
    req = q.required_fields
    for rname, req_level in (
        ("fine", lambda f: max(raw[f], 1 if f in IDENTIFIER_FIELDS else raw[f])),
        ("suff", lambda f: max(raw[f], req[f])),
    ):
        for cname, ctx_level in (
            ("keep", lambda f: raw[f]),
            ("step", lambda f: min(raw[f] + 1, top[f])),
            ("drop", lambda f: top[f]),
        ):
            levels = {}
            for f, lv in raw.items():
                if f in req:
                    levels[f] = req_level(f)
                elif f in IDENTIFIER_FIELDS:
                    levels[f] = max(lv, 1) if cname != "drop" else top[f]
                else:
                    levels[f] = ctx_level(f)
            cands.append(("task_conditioned", levels, f"tc-{rname}-{cname}"))

    # The four basic strategies are always kept (baselines rely on them); task-conditioned
    # variants are kept only if they add a new level vector.
    seen, out = set(), []
    for strategy, levels, tag in cands:
        key = tuple(sorted(levels.items()))
        if strategy == "task_conditioned" and key in seen:
            continue
        seen.add(key)
        out.append(_make(q, inc, strategy, levels, tag))
    return out


def has_exact_identifier(levels: dict[str, int]) -> bool:
    """Hard privacy rule: no identifier may ever be released at level 0."""
    return any(levels.get(f, 99) == 0 for f in IDENTIFIER_FIELDS)
