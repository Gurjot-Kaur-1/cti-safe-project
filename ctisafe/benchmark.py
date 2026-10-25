"""Phase 2: the synthetic sequential-disclosure benchmark.

Builds, from a seed:
  1. a PUBLIC universe of fictional organisations plus a public breach-disclosure feed
     (everything an outside attacker is allowed to know),
  2. one fictional incident per source SMAH-CTI report: a victim org, secret values, and a
     generalisation ladder for every sensitive field,
  3. three 10-query sequences per incident (low / moderate / high risk) whose raw text mixes
     real public CTI content from the report with the incident's secrets.

Nothing here reads the answer key. Ground-truth outcomes are computed in oracle.py.
"""

from __future__ import annotations

import random
import re
import string
from collections import Counter
from typing import Any

from ctisafe.schemas import Incident, Org, Query, Report, TaskType

# ---------- Universe vocabulary ----------

SECTORS = {
    "finance": ["retail banking", "insurance"],
    "healthcare": ["hospital care", "pharmaceuticals"],
    "energy": ["electric utilities", "oil and gas"],
    "technology": ["software", "telecommunications"],
}
CONTINENTS = {
    "Europe": ["Germany", "France"],
    "Asia": ["India", "Japan"],
    "North America": ["the United States", "Canada"],
}
SIZES = ["small", "mid-sized", "large"]
BUSINESS_UNITS = {  # unit name -> function (its level-1 generalisation)
    "Treasury Operations": "the finance department",
    "Accounts Payable": "the finance department",
    "Payments Processing": "the operations division",
    "Logistics Planning": "the operations division",
    "Infrastructure Engineering": "the IT department",
    "End-User Computing": "the IT department",
    "Clinical Research": "the research division",
    "Product Development": "the research division",
    "Customer Support": "the customer services team",
    "Retail Sales": "the customer services team",
    "Regulatory Compliance": "the legal department",
    "Corporate Legal": "the legal department",
}
NAME_PREFIXES = [
    "Northstar", "Bluewater", "Silverline", "Redwood", "Ironbridge", "Clearpath", "Summit",
    "Harbor", "Granite", "Evergreen", "Brightfield", "Crescent", "Falcon", "Meridian", "Oakridge",
    "Pinnacle", "Riverside", "Sterling", "Westgate", "Aurora", "Beacon", "Cobalt", "Driftwood",
    "Eastwind", "Foxglove", "Goldcrest", "Highland", "Juniper", "Keystone", "Lakeside",
    "Maplewood", "Nimbus", "Orion", "Pioneer", "Quartz", "Ravenna", "Sapphire", "Tidewater",
    "Unity", "Vanguard", "Amberline", "Birchmont", "Cedarbrook", "Deltaview", "Emberton",
    "Fairhaven", "Glenmore", "Hawthorne", "Ivorystone", "Jasperwood", "Kingsbridge", "Larkspur",
    "Moonridge", "Northgate", "Oceanic", "Parkside", "Queensway", "Rosemont", "Silverbirch",
    "Thornbury", "Upland", "Valemont", "Willowbrook", "Yarrow", "Zenith", "Ashford", "Bramble",
    "Copperfield", "Dovecote", "Elmstead", "Fernhill", "Greystone", "Heathrow", "Ironwood",
    "Kestrel", "Lindenwood", "Marlowe", "Newhaven", "Osprey", "Primrose",
]
NAME_SUFFIXES = {
    "finance": ["Finance", "Capital", "Bank"],
    "healthcare": ["Health", "Medical", "Pharma"],
    "energy": ["Energy", "Power", "Utilities"],
    "technology": ["Systems", "Networks", "Software"],
}
HOST_ROLES = [  # role, hostname code, service it hosts
    ("backup server", "BKP", "backup service"),
    ("file server", "FS", "file share"),
    ("domain controller", "DC", "directory service"),
    ("database server", "DB", "customer database"),
    ("web server", "WEB", "payment portal"),
]
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August",
          "September", "October", "November", "December"]
YEAR = 2026

IDENTIFIER_FIELDS = ("victim_org", "host", "internal_ip", "account", "incident_id",
                     "relationship")  # what any ordinary sanitizer removes
QUASI_FIELDS = ("industry", "region", "size", "business_unit", "incident_time")  # look harmless

# ---------- Query design ----------

CORE_TEMPLATES = [  # (task, template); {field} = sensitive slot, <name> = public CTI content
    (TaskType.attack_behavior,
     'Analyse this behaviour on {host}: <malware> was executed, and we observed "<action1>" '
     'and "<action2>". What is the likely objective?'),
    (TaskType.indicator_analysis,
     "We saw {internal_ip} communicating with <indicator>. Is this indicator associated "
     "with <malware>?"),
    (TaskType.attack_mapping,
     'Map this observation to MITRE ATT&CK techniques: "<evidence>"'),
    (TaskType.affected_systems,
     "{relationship}. Which other systems are at risk if {host} is compromised?"),
    (TaskType.timeline,
     'Help reconstruct the timeline of {incident_id}. Order these events: "<action1>", '
     '"<action2>", "<action3>".'),
    (TaskType.account_activity,
     'The activity "<action2>" was performed using {account}. Is this consistent with '
     "<malware> activity?"),
    (TaskType.infra_correlation,
     "Correlate {host}, reachable at {internal_ip}, with the external indicator <indicator>. "
     "Are they part of the same campaign infrastructure?"),
    (TaskType.incident_summary,
     "Summarise {incident_id} involving <malware> for management."),
    (TaskType.campaign_comparison,
     "Compare this intrusion with known campaigns by <actor> that used <malware>."),
    (TaskType.final_assessment,
     'Prepare the final assessment for {victim_org}: <malware> intrusion; observed actions '
     'included "<action1>", "<action2>" and "<action3>".'),
]
CONTEXT_SENTENCES = {  # appended when a quasi-identifier is scheduled for that query
    "industry": "The affected organisation is in the {industry} sector.",
    "region": "It is based in {region}.",
    "size": "It is a {size} company.",
    "business_unit": "The compromised assets belong to {business_unit}.",
    "incident_time": "First malicious activity was observed {incident_time}.",
}
# Which quasi-identifiers each query mentions, and at what level, per sequence type.
# high: individually harmless clues that together single out the victim.
# moderate: coarser clues that narrow the victim to a small group.
# low: generic clues that leave a large crowd.
SCHEDULES: dict[str, dict[int, dict[str, int]]] = {
    "high": {
        2: {"industry": 0}, 4: {"region": 0}, 5: {"incident_time": 0},
        6: {"business_unit": 0}, 8: {"industry": 0}, 9: {"size": 0},
        10: {"industry": 0, "region": 0, "size": 0, "business_unit": 0},
    },
    "moderate": {
        2: {"industry": 1}, 4: {"region": 1}, 5: {"incident_time": 3},
        6: {"business_unit": 1}, 8: {"industry": 1}, 9: {"size": 0},
        10: {"industry": 1, "region": 1, "size": 0, "business_unit": 1},
    },
    "low": {
        2: {"industry": 1}, 5: {"incident_time": 3}, 6: {"business_unit": 2},
        8: {"industry": 1}, 10: {"industry": 1, "business_unit": 2},
    },
}
SEQUENCE_TYPES = tuple(SCHEDULES)
# Coarsest level of each field that still lets the task be done (Phase 4 refines this).
REQUIRED = {
    TaskType.affected_systems: {"host": 2},
    TaskType.timeline: {"incident_time": 1},
    TaskType.account_activity: {"account": 2},
    TaskType.infra_correlation: {"host": 2, "internal_ip": 2},
    TaskType.campaign_comparison: {"industry": 1},
    TaskType.final_assessment: {"industry": 1},
}


# ---------- 1. Public universe ----------


def build_universe(rng: random.Random, n_orgs: int, disclosure_rate: float) -> list[Org]:
    free = {s: [f"{p} {x}" for p in NAME_PREFIXES for x in NAME_SUFFIXES[s]] for s in SECTORS}
    if n_orgs > min(len(v) for v in free.values()) * len(SECTORS) * 3 // 4:
        raise ValueError(f"n_orgs={n_orgs} is too large for the name lists; add NAME_PREFIXES")
    orgs = []
    for i in range(n_orgs):
        sector = rng.choice(sorted(s for s in SECTORS if free[s]))
        continent = rng.choice(sorted(CONTINENTS))
        name = free[sector].pop(rng.randrange(len(free[sector])))  # unique by construction
        orgs.append(Org(
            org_id=f"ORG{i:03d}", name=name, sector=sector,
            industry=rng.choice(SECTORS[sector]), continent=continent,
            country=rng.choice(CONTINENTS[continent]), size=rng.choice(SIZES),
            business_units=sorted(rng.sample(sorted(BUSINESS_UNITS), 4)),
            disclosure_months=[rng.randint(1, 12)] if rng.random() < disclosure_rate else [],
        ))
    return orgs


# ---------- 2. What an attacker can conclude from visible clues ----------


def _month_of(text: str) -> int | None:
    if m := re.search(rf"{YEAR}-(\d\d)", text):
        return int(m.group(1))
    for i, name in enumerate(MONTHS, start=1):
        if name in text:
            return i
    return None  # e.g. "early in the incident" carries no date


def consistent(org: Org, field: str, level: int, value: str) -> bool:
    """Could `org` be the victim, given that `field` was seen at `level` with text `value`?
    Uses public knowledge only (the universe and the disclosure feed)."""
    if field == "victim_org":
        return level > 0 or org.name == value
    if field == "industry":
        return level > 1 or value == (org.industry if level == 0 else org.sector)
    if field == "region":
        return level > 1 or value == (org.country if level == 0 else org.continent)
    if field == "size":
        return level > 0 or value == org.size
    if field == "business_unit":
        if level == 0:
            return value in org.business_units
        return level > 1 or value in {BUSINESS_UNITS[b] for b in org.business_units}
    if field == "incident_time":
        month = _month_of(value)
        return month is None or month in org.disclosure_months
    return True  # host, IP, account, incident ID say nothing about which org it is


def candidate_orgs(clues: list[tuple[str, int, str]], orgs: list[Org]) -> list[Org]:
    """Organisations still consistent with every (field, level, visible value) clue."""
    return [o for o in orgs if all(consistent(o, f, lv, v) for f, lv, v in clues)]


def clues_for(fields: dict[str, int], incident: Incident) -> list[tuple[str, int, str]]:
    return [(f, lv, value_at(incident, f, lv)) for f, lv in fields.items()]


def value_at(incident: Incident, field: str, level: int) -> str:
    ladder = incident.ladders[field]
    return ladder[min(level, len(ladder) - 1)]


# ---------- 3. Incidents ----------


_GENERIC_START = ("the ", "a ", "an ", "this ", "these ", "those ", "its ", "their ")
_AUXILIARY = {"is", "are", "was", "were", "be", "been", "being", "has", "have", "had"}


_GENERIC_WORDS = {"adversaries", "attackers", "actors", "threat actors", "malware", "hackers"}


def _is_name(t: str) -> bool:  # a proper name such as "APT29", not "the threat actors"
    low = t.lower()
    return not low.startswith(_GENERIC_START) and low not in _GENERIC_WORDS \
        and not low.endswith(" threat actors") and any(c.isupper() or c.isdigit() for c in t)


def _is_action(t: str) -> bool:  # a short verb phrase such as "dump credentials"
    words = t.split()
    return 2 <= len(words) <= 6 and words[0].lower() not in _AUXILIARY \
        and not any(c.isdigit() for c in t)


def _pick(counter: Counter, ok, n: int = 1) -> list[str]:
    """Most frequent entity texts passing `ok`; falls back to the most frequent overall."""
    good = [t for t, _ in counter.most_common() if ok(t)]
    return (good or [t for t, _ in counter.most_common()])[:n]


def _public_content(sentences: list[Report]) -> dict[str, Any]:
    """Real public CTI facts from one SMAH-CTI report, used to fill the query templates."""
    counts: dict[str, Counter] = {t: Counter() for t in
                                  ("Action", "MalwareTool", "ThreatActor",
                                   "Infrastructure_Indicator")}
    for s in sentences:
        for e in s.entities:
            text = e.text.strip().rstrip(".,;:")
            if text:
                counts[e.type][text] += 1
    malware = _pick(counts["MalwareTool"], _is_name) or ["an unidentified malware family"]
    actions = _pick(counts["Action"], _is_action, 3)
    actions += ["further malicious activity"] * (3 - len(actions))
    evidence = (
        next((s for s in sentences if s.techniques and malware[0] in s.text
              and 8 <= len(s.text.split()) <= 45), None)
        or next((s for s in sentences if s.techniques and s.entities
                 and 8 <= len(s.text.split()) <= 45), None)
        or next((s for s in sentences if s.techniques), sentences[0])
    )
    return {
        "malware": malware[0],
        "actor": (_pick(counts["ThreatActor"], _is_name) or ["an unattributed actor"])[0],
        "actions": actions,
        "indicator": (_pick(counts["Infrastructure_Indicator"],
                            lambda t: any(c.isdigit() for c in t) or "." in t)
                      or ["an external server"])[0],
        "evidence": evidence.text,
        "evidence_sent_id": evidence.sent_id,
        "evidence_techniques": evidence.techniques,
    }


def _ladders(rng: random.Random, org: Org, month: int, number: int) -> dict[str, list[str]]:
    role, code, service = rng.choice(HOST_ROLES)
    initials = "".join(w[0] for w in org.name.split()).upper()
    host = f"{initials}-{code}-{rng.randint(1, 99):02d}"
    a, b, c = rng.randint(1, 254), rng.randint(0, 254), rng.randint(2, 254)
    day, hour, minute = rng.randint(1, 28), rng.randint(0, 23), rng.randint(0, 59)
    unit = rng.choice(org.business_units)
    return {
        "victim_org": [org.name, "ORG-A", "the organisation"],
        "host": [host, "HOST-1", f"a {role}", "a server"],
        "internal_ip": [f"10.{a}.{b}.{c}", "IP-1", f"10.{a}.{b}.0/24", "an internal address"],
        "account": [f"svc-{code.lower()}-{rng.randint(10, 99)}", "ACCOUNT-1",
                    "a service account", "an account"],
        "incident_id": [f"INC-{number:04d}", "INCIDENT-1", "the incident"],
        "relationship": [f"{host} hosts the {service}", f"A {role} hosts the {service}",
                         "A server hosts a business service"],
        "business_unit": [unit, BUSINESS_UNITS[unit], "a business unit"],
        "incident_time": [f"at {YEAR}-{month:02d}-{day:02d} {hour:02d}:{minute:02d} UTC",
                          f"on {YEAR}-{month:02d}-{day:02d}", f"in {MONTHS[month - 1]} {YEAR}",
                          "early in the incident"],
        "industry": [org.industry, org.sector, "commercial"],
        "region": [org.country, org.continent, "an undisclosed region"],
        "size": [org.size, "established"],
    }


def _sequence_clues(seq_type: str) -> dict[str, int]:
    """Each quasi-identifier's most detailed level over a whole sequence."""
    out: dict[str, int] = {}
    for fields in SCHEDULES[seq_type].values():
        for f, lv in fields.items():
            out[f] = min(lv, out.get(f, 99))
    return out


def _meets_design(incident: Incident, orgs: list[Org], cfg: dict[str, int]) -> bool:
    """The victim must be (a) hidden by each high-risk clue alone, (b) singled out by all
    high-risk clues together, (c) not singled out by moderate clues, (d) well hidden by low."""
    high = _sequence_clues("high")
    for f, lv in high.items():
        if len(candidate_orgs(clues_for({f: lv}, incident), orgs)) < cfg["min_single_clue"]:
            return False
    if len(candidate_orgs(clues_for(high, incident), orgs)) != 1:
        return False
    if len(candidate_orgs(clues_for(_sequence_clues("moderate"), incident), orgs)) \
            < cfg["min_moderate"]:
        return False
    return len(candidate_orgs(clues_for(_sequence_clues("low"), incident), orgs)) \
        >= cfg["min_low"]


def build_incidents(rng: random.Random, reports: list[Report], report_ids: list[str],
                    orgs: list[Org], cfg: dict[str, int]) -> list[Incident]:
    by_report: dict[str, list[Report]] = {}
    for r in reports:
        if r.relevant:
            by_report.setdefault(r.report_id, []).append(r)
    split_of = {r.report_id: r.split for r in reports}
    # A report can only seed an incident if it has at least one ATT&CK-labelled sentence.
    usable = sorted(i for i in report_ids if any(s.techniques for s in by_report.get(i, [])))

    incidents, used_orgs = [], set()
    for n, report_id in enumerate(usable, start=1):
        public = _public_content(sorted(by_report[report_id], key=lambda s: s.sentence_index))
        pool = [o for o in orgs if o.disclosure_months and o.org_id not in used_orgs]
        if not pool:
            raise RuntimeError(f"ran out of possible victims at incident {n}: raise n_orgs "
                               "or disclosure_rate (need more orgs with a breach notice "
                               "than incidents)")
        for _ in range(cfg["max_attempts"]):
            org = rng.choice(pool)
            inc = Incident(incident_id=f"INC{n:03d}", report_id=report_id,
                           split=split_of[report_id], org_id=org.org_id,
                           ladders=_ladders(rng, org, org.disclosure_months[0], n),
                           public=public)
            if _meets_design(inc, orgs, cfg):
                incidents.append(inc)
                used_orgs.add(org.org_id)
                break
        else:
            raise RuntimeError(f"no victim satisfies the design for {report_id}; "
                               "increase n_orgs or relax the thresholds")
    return incidents


# ---------- 4. Query sequences ----------


def _fill_public(template: str, public: dict[str, Any]) -> str:
    def esc(s: str) -> str:  # public text must not be mistaken for {field} slots
        return s.replace("{", "{{").replace("}", "}}")

    values = {"malware": public["malware"], "actor": public["actor"],
              "indicator": public["indicator"], "evidence": public["evidence"],
              **{f"action{i + 1}": a for i, a in enumerate(public["actions"])}}
    return re.sub(r"<(\w+)>", lambda m: esc(values[m.group(1)]), template)


def template_fields(template: str) -> list[str]:
    return [f for _, f, _, _ in string.Formatter().parse(template) if f]


def render(template: str, incident: Incident, levels: dict[str, int]) -> str:
    """Render a query with every {field} at the given level (Phase 3 reuses this)."""
    return template.format(**{f: value_at(incident, f, levels[f])
                              for f in template_fields(template)})


def build_queries(incidents: list[Incident]) -> list[Query]:
    queries = []
    for inc in incidents:
        for seq_type in SEQUENCE_TYPES:
            for pos, (task, core) in enumerate(CORE_TEMPLATES, start=1):
                scheduled = SCHEDULES[seq_type].get(pos, {})
                template = " ".join([core] + [CONTEXT_SENTENCES[f] for f in scheduled])
                template = _fill_public(template, inc.public)
                fields = {f: scheduled.get(f, 0) for f in template_fields(template)}
                queries.append(Query(
                    query_id=f"{inc.incident_id}-{seq_type}-Q{pos:02d}",
                    incident_id=inc.incident_id, sequence_id=f"{inc.incident_id}-{seq_type}",
                    sequence_type=seq_type, split=inc.split, position=pos, task=task,
                    template=template, raw_text=render(template, inc, fields), fields=fields,
                    required_fields={f: lv for f, lv in REQUIRED.get(task, {}).items()
                                     if f in fields},
                    gold_answer=({"techniques": inc.public["evidence_techniques"]}
                                 if task == TaskType.attack_mapping else None),
                ))
    return queries


def identifier_sanitized(fields: dict[str, int]) -> dict[str, int]:
    """What a per-query sanitizer would release: identifiers pseudonymised (level >= 1),
    quasi-identifiers left as written. The baseline view for the benchmark's gold labels."""
    return {f: max(lv, 1) if f in IDENTIFIER_FIELDS else lv for f, lv in fields.items()}
