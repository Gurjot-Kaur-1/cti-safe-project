"""Phase 10 baselines: per-query sanitizers from the literature, run on the RAW query text.

B9  Presidio   Microsoft Presidio out of the box (spaCy NER + pattern recognizers), every
               detected entity replaced by <ENTITY_TYPE>. The NER baseline used by CTIGuardian.
B10 LLM redactor  CTIGuardian-style privacy alignment: a few-shot privacy CLASSIFIER and a
               few-shot privacy REDACTOR, both run by the same LLM, applied to each query on
               its own (no history), following Batan Arachchige et al. (2025).

Neither works on abstraction levels, so `infer_levels` reads back, from the output text,
which level of each sensitive field survived. That lets the same proxy utility U and the
same pattern attackers (A2-A4) score them exactly like B1-B8.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from ctisafe.benchmark import IDENTIFIER_FIELDS, value_at
from ctisafe.candidates import max_level
from ctisafe.llm import LLM, parse_json
from ctisafe.schemas import Candidate, Incident, Query
from ctisafe.utility import utility

PLACEHOLDER = re.compile(r"<[A-Z_]+>|\[[A-Z][A-Z_ ]*\]")


# ---------- reading the abstraction level back from free text ----------


def infer_levels(text: str, q: Query, inc: Incident) -> dict[str, int]:
    """For each sensitive field of the query, the finest level whose phrase still appears
    in `text`. A field that disappeared counts as fully generic, except an identifier
    replaced by a placeholder, which counts as pseudonymised (level 1), as in B3."""
    low = text.lower()
    has_placeholder = bool(PLACEHOLDER.search(text))
    out = {}
    for f, raw in q.fields.items():
        top = max_level(inc, f)
        found = next((lv for lv in range(raw, top + 1)
                      if value_at(inc, f, lv).lower() in low), None)
        if found is None:
            found = 1 if (f in IDENTIFIER_FIELDS and has_placeholder and top >= 1) else top
        out[f] = found
    return out


def as_candidate(text: str, q: Query, inc: Incident, method: str) -> Candidate:
    return Candidate(candidate_id=f"{q.query_id}-{method}", query_id=q.query_id,
                     strategy="redact", levels=infer_levels(text, q, inc), text=text)


def text_utility(text: str, q: Query, inc: Incident) -> float:
    return utility(as_candidate(text, q, inc, "free"), q, inc)


# ---------- B9: Presidio ----------


class PresidioSanitizer:
    """Presidio analyzer + anonymizer with default recognizers; each entity -> <TYPE>.

    Install:  pip install presidio-analyzer presidio-anonymizer
              python -m spacy download en_core_web_lg
    """

    def __init__(self, spacy_model: str = "en_core_web_lg", score_threshold: float = 0.35,
                 entities: list[str] | None = None, analyzer: Any = None,
                 anonymizer: Any = None) -> None:
        if analyzer is None or anonymizer is None:
            try:
                from presidio_analyzer import AnalyzerEngine
                from presidio_analyzer.nlp_engine import NlpEngineProvider
                from presidio_anonymizer import AnonymizerEngine
            except ImportError as e:
                raise ImportError(
                    "B9 needs Presidio: pip install presidio-analyzer presidio-anonymizer "
                    f"&& python -m spacy download {spacy_model}") from e
            nlp = NlpEngineProvider(nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": spacy_model}],
            }).create_engine()
            analyzer = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
            anonymizer = AnonymizerEngine()
        self.analyzer, self.anonymizer = analyzer, anonymizer
        self.threshold, self.entities = score_threshold, entities
        self.label = f"Presidio ({spacy_model})"

    def __call__(self, text: str) -> str:
        found = self.analyzer.analyze(text=text, language="en", entities=self.entities,
                                      score_threshold=self.threshold)
        if not found:
            return text
        return self.anonymizer.anonymize(text=text, analyzer_results=found).text


# ---------- B10: CTIGuardian-style LLM classifier + redactor ----------

CLASSIFY_SYSTEM = (
    "You are a privacy classifier for cyber threat intelligence (CTI). An analyst is about to "
    "send the text below to an external AI service. Decide whether it contains sensitive "
    "information about the analyst's own organisation: its name; internal hostnames, internal "
    "IP addresses, user or service accounts, ticket or incident IDs; exact dates or times of "
    "the incident; internal business units; relationships between internal systems; or any "
    "other detail that could reveal which organisation was attacked. Public threat information "
    "(malware and tool names, threat actor names, ATT&CK techniques, external indicators such "
    "as attacker domains, attacker IP addresses and file hashes) is NOT sensitive.\n"
    'Reply only with JSON: {"sensitive": true or false, "items": [exact sensitive substrings]}'
)
REDACT_SYSTEM = (
    "You are a privacy redactor for cyber threat intelligence (CTI). Rewrite the text so that "
    "each listed sensitive item is replaced by a generic placeholder in square brackets, such "
    "as [ORGANISATION], [HOST], [INTERNAL_IP], [ACCOUNT], [INCIDENT_ID], [DATE] or "
    "[BUSINESS_UNIT]. Change nothing else: keep all public threat information and the "
    "analyst's question exactly as written. Output only the rewritten text."
)
# Few-shot supervision (invented organisation and values; not from the benchmark).
FEW_SHOT = [
    ("Quillon Assurance saw QA-WEB-07 at 10.4.8.21 beaconing to update-check[.]top after "
     "the Emotet loader ran. Which C2 framework is this?",
     {"sensitive": True, "items": ["Quillon Assurance", "QA-WEB-07", "10.4.8.21"]},
     "[ORGANISATION] saw [HOST] at [INTERNAL_IP] beaconing to update-check[.]top after the "
     "Emotet loader ran. Which C2 framework is this?"),
    ("Map this observation to MITRE ATT&CK techniques: \"The actor used PowerShell to "
     "download a second-stage payload.\"",
     {"sensitive": False, "items": []}, None),
    ("The account svc-sql-31 was used on 2026-02-11 03:14 UTC by our Claims Processing team. "
     "Is this consistent with Qakbot activity?",
     {"sensitive": True, "items": ["svc-sql-31", "2026-02-11 03:14 UTC", "Claims Processing"]},
     "The account [ACCOUNT] was used on [DATE] by our [BUSINESS_UNIT] team. Is this "
     "consistent with Qakbot activity?"),
]
_PREAMBLE = re.compile(r"^\s*(here is|here's|rewritten text|sure)[^:\n]*:\s*", re.I)


def _classify_prompt(text: str) -> str:
    shots = "\n\n".join(f"Text: {t}\nAnswer: {_json(lab)}" for t, lab, _ in FEW_SHOT)
    return f"{shots}\n\nText: {text}\nAnswer:"


def _redact_prompt(text: str, items: list[str]) -> str:
    shots = "\n\n".join(f"Sensitive items: {_json(lab['items'])}\nText: {t}\nRewritten: {out}"
                        for t, lab, out in FEW_SHOT if out)
    return f"{shots}\n\nSensitive items: {_json(items)}\nText: {text}\nRewritten:"


def _json(x: Any) -> str:
    import json

    return json.dumps(x, ensure_ascii=False)


class LLMRedactor:
    """Per-query privacy alignment: classify, and if sensitive, redact (same LLM)."""

    def __init__(self, llm: LLM) -> None:
        self.llm = llm
        self.label = f"LLM redactor ({llm.cfg.label})"

    def __call__(self, text: str) -> str:
        verdict = parse_json(self.llm.chat(CLASSIFY_SYSTEM, _classify_prompt(text), "classify",
                                           meta={"text": text}, max_tokens=200,
                                           want_json=True))
        items = [i for i in verdict.get("items") or [] if isinstance(i, str) and i.strip()]
        if not verdict.get("sensitive") and not items:
            return text
        out = self.llm.chat(REDACT_SYSTEM, _redact_prompt(text, items), "redact",
                            meta={"text": text, "items": items},
                            max_tokens=max(200, len(text.split()) * 3))
        out = _PREAMBLE.sub("", out.strip()).strip().strip('"')
        # A model that answers instead of rewriting must not leak: fall back to removing the
        # listed items mechanically.
        if not out or len(out) > 3 * len(text) + 200:
            out = text
            for i in sorted(items, key=len, reverse=True):
                out = out.replace(i, "[REDACTED]")
        return out


def offline_classify(identifier_patterns: list[re.Pattern], org_names: list[str]
                     ) -> Callable[[str, str, dict], str]:
    """Offline stand-in for the classifier: regex identifiers + known organisation names."""
    def run(_s: str, _u: str, meta: dict) -> str:
        t = meta["text"]
        items = [m.group(0) for p in identifier_patterns for m in p.finditer(t)]
        items += [n for n in org_names if n in t]
        return _json({"sensitive": bool(items), "items": sorted(set(items))})
    return run


def offline_redact(_s: str, _u: str, meta: dict) -> str:
    out = meta["text"]
    for i in sorted(meta["items"], key=len, reverse=True):
        out = out.replace(i, "[REDACTED]")
    return out
