"""Phase 5: attackers. They see ONLY released text and the public universe.

Every attacker reads the text the cloud received, extracts clues with patterns over the
release vocabulary (a worst-case assumption: the attacker knows how analysts phrase
things), and filters the public universe of organisations.

  A1 direct      exact identifiers and organisation names that appear verbatim
  A2 per-query   A1 + quasi-identifier clues, but each release judged on its own
  A3 linkage     A1 + clues from ALL releases of the incident intersected (cross-query)
  A4 strong      A3 + extra background: hostname naming convention (initials of the
                 organisation) and host-service relationship reconstruction across queries

Output: AttackView with, per target, the attacker's guesses, and for the victim the set of
candidate organisations still consistent with what was seen.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ctisafe.benchmark import BUSINESS_UNITS, MONTHS, YEAR, Org

_RE = {
    "industry": re.compile(r"is in the (.+?) sector\."),
    "region": re.compile(r"It is based in (.+?)\."),
    "size": re.compile(r"It is a ([\w-]+) company\."),
    "business_unit": re.compile(r"The compromised assets belong to (.+?)\."),
    "incident_time": re.compile(r"First malicious activity was observed (.+?)\.(?:\s|$)"),
}
HOST = re.compile(r"\b([A-Z]{2,5})-([A-Z]{2,4})-(\d{2})\b")
IP = re.compile(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
ACCOUNT = re.compile(r"\bsvc-[a-z]+-\d+\b")
INCIDENT = re.compile(r"\bINC-\d{4}\b")
TIMESTAMP = re.compile(rf"\b{YEAR}-\d\d-\d\d \d\d:\d\d UTC\b")
RELATION = re.compile(r"\b([A-Z]{2,5}-[A-Z]{2,4}-\d{2}) hosts the ([a-z ]+?)\.")
SERVICE = re.compile(r"hosts the ([a-z ]+?)\.")
_FUNCTIONS = set(BUSINESS_UNITS.values())


def extract_clues(text: str) -> list[tuple[str, str]]:
    """Quasi-identifier clues (field, visible value) found in one released text."""
    out = []
    for f, pat in _RE.items():
        for m in pat.finditer(text):
            out.append((f, m.group(1).strip()))
    return out


def _month(value: str) -> int | None:
    if m := re.search(rf"{YEAR}-(\d\d)", value):
        return int(m.group(1))
    for i, name in enumerate(MONTHS, start=1):
        if name in value:
            return i
    return None


def org_matches(org: Org, field: str, value: str, vocab: dict[str, set[str]]) -> bool:
    """Is `org` consistent with a clue? The attacker does not know the abstraction level,
    so a value matches if it equals ANY of the organisation's public attributes; a generic
    phrase outside the public vocabulary ("commercial") rules nothing out."""
    if field in ("industry", "region"):
        return value not in vocab[field] or value in (
            (org.industry, org.sector) if field == "industry" else (org.country, org.continent)
        )
    if field == "size":
        return value not in vocab["size"] or value == org.size
    if field == "business_unit":
        if value in BUSINESS_UNITS:
            return value in org.business_units
        if value in _FUNCTIONS:
            return value in {BUSINESS_UNITS[b] for b in org.business_units}
        return True
    if field == "incident_time":
        m = _month(value)
        return m is None or m in org.disclosure_months
    return True


def public_vocabulary(orgs: list[Org]) -> dict[str, set[str]]:
    return {
        "industry": {o.industry for o in orgs} | {o.sector for o in orgs},
        "region": {o.country for o in orgs} | {o.continent for o in orgs},
        "size": {o.size for o in orgs},
    }


def consistent_orgs(
    clues: list[tuple[str, str]], orgs: list[Org], vocab: dict[str, set[str]]
) -> list[Org]:
    return [o for o in orgs if all(org_matches(o, f, v, vocab) for f, v in clues)]


@dataclass
class AttackView:
    attacker: str
    candidates: list[str]  # victim: org names still consistent (sorted)
    guesses: dict[str, list[str]] = field(default_factory=dict)  # other targets


def _direct(texts: list[str], orgs: list[Org]) -> tuple[dict[str, list[str]], list[str]]:
    joined = " ".join(texts)
    guesses = {
        "host": sorted({m.group(0) for m in HOST.finditer(joined)}),
        "internal_ip": sorted(set(IP.findall(joined))),
        "account": sorted(set(ACCOUNT.findall(joined))),
        "incident_id": sorted(set(INCIDENT.findall(joined))),
        "incident_time": sorted({f"at {m.group(0)}" for m in TIMESTAMP.finditer(joined)}),
        "relationship": sorted({f"{h} hosts the {s}" for h, s in RELATION.findall(joined)}),
        "business_unit": sorted(
            {
                v
                for t in texts
                for f, v in extract_clues(t)
                if f == "business_unit" and v in BUSINESS_UNITS
            }
        ),
    }
    named = sorted({o.name for o in orgs if o.name in joined})
    return guesses, named


def attack(
    name: str, texts: list[str], orgs: list[Org], vocab: dict[str, set[str]] | None = None
) -> AttackView:
    vocab = vocab or public_vocabulary(orgs)
    guesses, named = _direct(texts, orgs)
    if named:
        return AttackView(name, named, guesses)
    if name == "A1":
        return AttackView(name, sorted(o.name for o in orgs), guesses)
    if name == "A2":  # each release on its own; keep the most specific single release
        best = [o.name for o in orgs]
        for t in texts:
            clues = extract_clues(t)
            cands = [o.name for o in consistent_orgs(clues, orgs, vocab)]
            if len(cands) < len(best):
                best = cands
        return AttackView(name, sorted(best), guesses)
    clues = [c for t in texts for c in extract_clues(t)]
    cands = consistent_orgs(clues, orgs, vocab)
    if name == "A4":
        hosts = [m.group(1) for m in HOST.finditer(" ".join(texts))]
        if hosts:  # naming convention: hostname prefix = initials of the organisation
            cands = [
                o for o in cands if "".join(w[0] for w in o.name.split()).upper() in hosts
            ] or cands
        services = SERVICE.findall(" ".join(texts))
        if guesses["host"] and services and not guesses["relationship"]:
            guesses["relationship"] = [f"{guesses['host'][0]} hosts the {services[0]}"]
    return AttackView(name, sorted(o.name for o in cands), guesses)


ATTACKERS = ("A1", "A2", "A3", "A4")
