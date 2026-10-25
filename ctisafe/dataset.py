"""Phase 1: load SMAH-CTI into Report records, check it against ATT&CK,
profile it for the paper, and select the pilot reports."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from ctisafe.schemas import EntitySpan, Report

# SHA-256 of data/SMAH-CTI.json in the release we built against.
# If the upstream file ever changes, loading stops instead of silently using new data.
SMAH_SHA256 = "c32bd166e893683800121ae9e13197770a345987912dc9dc31f0be19d9693b5a"
SPLITS = ("train", "dev", "test")
ENTITY_TYPES = ("Action", "Infrastructure_Indicator", "MalwareTool", "ThreatActor")

# Technique IDs in SMAH-CTI that exist in none of the Enterprise, ICS or Mobile
# ATT&CK v20.0 bundles (likely annotation typos or IDs removed long ago).
# Phase 4 must decide how to handle them (e.g. drop from the label set).
KNOWN_INVALID_TECHNIQUES = {"T0870", "T1024.002", "T1207.006", "T1524", "T1940"}


# ---------- 1. Load ----------


def load_smah(smah_dir: str | Path) -> list[Report]:
    """Read the SMAH-CTI repository folder and return one validated Report per sentence."""
    smah_dir = Path(smah_dir)
    data_file = smah_dir / "data" / "SMAH-CTI.json"
    # Git on Windows may convert LF line endings to CRLF on checkout. Undo that before
    # hashing so the check verifies the content, not the operating system.
    raw_bytes = data_file.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    if digest != SMAH_SHA256:
        raise ValueError(f"{data_file} hash {digest} != expected {SMAH_SHA256}")

    split_file = json.loads((smah_dir / "splits" / "split_report_ids.json").read_text("utf-8"))
    split_of = {doc: s for s in SPLITS for doc in split_file[f"{s}_report_ids"]}

    reports = []
    for r in json.loads(raw_bytes):
        reports.append(Report(
            report_id=r["doc_id"],
            sent_id=r["uid"],
            source=r["source"],
            sentence_index=r["sentence_id"],
            split=split_of[r["doc_id"]],
            text=r["sentence_text"],
            prev_text=r["context_before"] or "",
            relevant=r["relevant"] == "yes",
            entities=[EntitySpan(start=e["start"], end=e["end"], type=e["label"], text=e["text"])
                      for e in r["entities"] or []],
            tactics=[t["id"] for t in r["tactic"] or []],
            techniques=[t["id"] for t in r["techniques"] or []],  # null = tactic-only -> []
            procedure=r["procedure"],
        ))
    return reports


# ---------- 1b. Second dataset: AnnoCTR (Lange et al., LREC-COLING 2024) ----------

# SHA-256 over the six AnnoCTR files we read (ner_json + linking_mitre_only, train/dev/test),
# concatenated in that order with CRLF normalised. Pins the release we built against.
ANNOCTR_SHA256 = "b06ec1b798f09806f1dd0825e8c154d7eea4608fdba6634e1f5df7bcdfaf8601"
ANNOCTR_FILES = [f"{layer}/{s}.{ext}" for layer, ext in (("ner_json", "json"),
                                                          ("linking_mitre_only", "jsonl"))
                 for s in SPLITS]
# AnnoCTR concept -> the four entity types the benchmark uses (same names as SMAH-CTI).
ANNOCTR_TYPES = {("ce", "MALWARE"): "MalwareTool", ("ce", "TOOL"): "MalwareTool",
                 ("ce", "GROUP"): "ThreatActor", ("ce", "TECHNIQUE"): "Action",
                 ("ci", "TECHNIQUE"): "Action"}
# Public indicators (domains, IPs, URLs, hashes) are not annotated in AnnoCTR, so they are
# found with patterns; reference links to vendor blogs and knowledge bases are not indicators.
_IOC = re.compile(
    r"\b(?:hxxps?|https?)://(?:\[\.\]|[^\s\)\]>\"'\[])+"
    r"|\b(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}\b"
    r"|\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b"
    r"|\b[a-z0-9][a-z0-9-]{1,62}(?:\.|\[\.\])(?:[a-z0-9-]{1,62}(?:\.|\[\.\]))*"
    r"(?:com|net|org|info|biz|ru|cn|top|xyz|io|cc|tk|pw|online|site|club)\b")
_NOT_IOC = ("proofpoint.com", "intel471.com", "zscaler.com", "lab52.io", "quointelligence.eu",
            "s2grupo.es", "mitre.org", "github.com", "twitter.com", "microsoft.com",
            "google.com", "virustotal.com", "coveware.com", "youtube.com", "linkedin.com")


def _ioc_spans(text: str) -> list[EntitySpan]:
    out = []
    for m in _IOC.finditer(text):
        val = m.group(0).rstrip(".,;:")
        if not val or text[max(0, m.start() - 2):m.start()] == "](" \
                or any(d in val.lower() for d in _NOT_IOC):
            continue
        out.append(EntitySpan(start=m.start(), end=m.start() + len(val),
                              type="Infrastructure_Indicator", text=val))
    return out


def _token_offsets(text: str, tokens: list[str]) -> list[tuple[int, int] | None]:
    """Character offsets of each token, found left to right (None if not found)."""
    out, pos = [], 0
    for tok in tokens:
        i = text.find(tok, pos)
        if i < 0:
            out.append(None)
            continue
        out.append((i, i + len(tok)))
        pos = i + len(tok)
    return out


def _bio_spans(text: str, offsets, tags: list[str], layer: str) -> list[EntitySpan]:
    spans, cur = [], None
    for off, tag in zip([*offsets, None], [*tags, "O"], strict=True):
        if cur and not (tag.startswith("I-") and tag[2:] == cur[2] and off):
            etype = ANNOCTR_TYPES.get((layer, cur[2]))
            if etype and cur[1] > cur[0]:
                spans.append(EntitySpan(start=cur[0], end=cur[1], type=etype,
                                        text=text[cur[0]:cur[1]]))
            cur = None
        if tag.startswith("B-") and off:
            cur = [off[0], off[1], tag[2:]]
        elif cur and tag.startswith("I-") and off:
            cur[1] = off[1]
    return spans


def _attack_id(link: str) -> tuple[str, str] | None:
    """https://attack.mitre.org/techniques/T1021/003 -> ("technique", "T1021.003")."""
    m = re.search(r"/(techniques|tactics)/(T[A0-9]\d{3,4})(?:/(\d{3}))?", link)
    if not m:
        return None
    eid = m.group(2) + (f".{m.group(3)}" if m.group(3) else "")
    return ("tactic" if m.group(1) == "tactics" else "technique", eid)


def load_annoctr(annoctr_dir: str | Path) -> list[Report]:
    """Read AnnoCTR (folder `AnnoCTR` of the official repository) into Report records:
    one per sentence, with malware/tool, group and technique mentions as entities, pattern-
    found indicators, and sentence-level ATT&CK labels from the expert entity linking."""
    root = Path(annoctr_dir)
    root = root / "AnnoCTR" if (root / "AnnoCTR").is_dir() else root
    blobs = {f: (root / f).read_bytes().replace(b"\r\n", b"\n") for f in ANNOCTR_FILES}
    digest = hashlib.sha256(b"".join(blobs[f] for f in ANNOCTR_FILES)).hexdigest()
    if digest != ANNOCTR_SHA256:
        raise ValueError(f"AnnoCTR files hash {digest} != expected {ANNOCTR_SHA256}")

    norm = lambda t: re.sub(r"\s+", " ", t).strip()  # noqa: E731
    reports: list[Report] = []
    for split in SPLITS:
        sents = [json.loads(x) for x in blobs[f"ner_json/{split}.json"].decode().splitlines()
                 if x.strip()]
        by_doc: dict[str, list[dict]] = {}
        for s in sents:
            by_doc.setdefault(s["id"].rsplit("__s", 1)[0], []).append(s)
        labels: dict[str, tuple[set[str], set[str]]] = {}  # sentence id -> (tactics, techs)
        for x in blobs[f"linking_mitre_only/{split}.jsonl"].decode().splitlines():
            if not x.strip():
                continue
            link = json.loads(x)
            got = _attack_id(link["label_link"])
            if not got:
                continue
            mention, left = norm(link["mention"]), norm(link["context_left"])[-25:]
            for s in by_doc.get(link["document"], []):
                t = norm(s["text"])
                if mention in t and left in t:
                    tac, tech = labels.setdefault(s["id"], (set(), set()))
                    (tac if got[0] == "tactic" else tech).add(got[1])
                    break
        for doc, ss in by_doc.items():
            ss.sort(key=lambda s: int(s["id"].rsplit("__s", 1)[1]))
            prev = ""
            for s in ss:
                text = s["text"]
                if not text.strip():
                    continue
                offs = _token_offsets(text, s["tokens"])
                ents = (_bio_spans(text, offs, s["ce_tags"], "ce")
                        + _bio_spans(text, offs, s["ci_tags"], "ci") + _ioc_spans(text))
                tac, tech = labels.get(s["id"], (set(), set()))
                reports.append(Report(
                    report_id=doc, sent_id=s["id"], source=doc.split("_", 1)[0], split=split,
                    sentence_index=int(s["id"].rsplit("__s", 1)[1]) + 1, text=text,
                    prev_text=prev, relevant=bool(tech or tac or ents),
                    entities=ents, tactics=sorted(tac), techniques=sorted(tech)))
                prev = text
    return reports


def load_dataset(name: str, data_dir: str | Path) -> list[Report]:
    """Dispatch on the config's `pipeline.dataset` (smah | annoctr)."""
    loaders = {"smah": load_smah, "annoctr": load_annoctr}
    if name not in loaders:
        raise ValueError(f"unknown dataset {name!r}; choose one of {sorted(loaders)}")
    return loaders[name](data_dir)


DATASET_NAMES = {"smah": "SMAH-CTI", "annoctr": "AnnoCTR"}


# ---------- 2. Check labels against the pinned ATT&CK release ----------


def check_attack_ids(reports: list[Report], bundle_paths: list[str | Path]) -> dict[str, Any]:
    """Classify every tactic/technique ID used in the data as active, revoked,
    deprecated or unknown across the given ATT&CK STIX bundles.

    SMAH-CTI mixes matrices: most labels are Enterprise, but some are ICS (T08xx)
    and Mobile, so pass all three bundles (enterprise, ics, mobile)."""
    objects: list[dict] = []
    versions: dict[str, str | None] = {}
    for path in bundle_paths:
        objs = json.loads(Path(path).read_text("utf-8"))["objects"]
        versions[Path(path).name] = next((o.get("x_mitre_version") for o in objs
                                          if o["type"] == "x-mitre-collection"), None)
        objects.extend(objs)

    def ext_id(o: dict) -> str | None:
        for ref in o.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                return ref.get("external_id")
        return None

    rank = {"active": 3, "deprecated": 2, "revoked": 1}  # if matrices disagree, best status wins
    status: dict[str, str] = {}
    stix_to_ext: dict[str, str] = {}
    for o in objects:
        if o["type"] in ("attack-pattern", "x-mitre-tactic") and (eid := ext_id(o)):
            stix_to_ext[o["id"]] = eid
            s = ("revoked" if o.get("revoked")
                 else "deprecated" if o.get("x_mitre_deprecated") else "active")
            if rank[s] > rank.get(status.get(eid, ""), 0):
                status[eid] = s
    revoked_by = {stix_to_ext.get(o["source_ref"]): stix_to_ext.get(o["target_ref"])
                  for o in objects
                  if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"}

    def classify(ids: set[str]) -> dict[str, Any]:
        out: dict[str, Any] = {"used": len(ids), "active": 0, "revoked": {}, "deprecated": [],
                               "unknown": []}
        for i in sorted(ids):
            s = status.get(i, "unknown")
            if s == "active":
                out["active"] += 1
            elif s == "revoked":
                out["revoked"][i] = revoked_by.get(i)  # old ID -> replacement ID
            else:
                out[s].append(i)
        return out

    techniques = classify({t for r in reports for t in r.techniques})
    bad = set(techniques["unknown"])
    techniques["sentences_with_unknown"] = sum(bool(bad & set(r.techniques)) for r in reports)
    return {
        "attack_versions": versions,
        "tactics": classify({t for r in reports for t in r.tactics}),
        "techniques": techniques,
    }


# ---------- 3. Profile (the paper's dataset table) ----------


def profile(reports: list[Report]) -> dict[str, Any]:
    by_split: dict[str, dict[str, int]] = {}
    for s in SPLITS:
        rs = [r for r in reports if r.split == s]
        by_split[s] = {
            "reports": len({r.report_id for r in rs}),
            "sentences": len(rs),
            "relevant": sum(r.relevant for r in rs),
            "entities": sum(len(r.entities) for r in rs),
            "labelled_with_technique": sum(bool(r.techniques) for r in rs),
        }
    by_split["total"] = {k: sum(by_split[s][k] for s in SPLITS) for k in by_split["train"]}

    tech_freq = Counter(t for r in reports for t in r.techniques)
    relevant = [r for r in reports if r.relevant]
    return {
        "by_split": by_split,
        "entity_types": dict(Counter(e.type for r in reports for e in r.entities).most_common()),
        "reports_by_source": dict(Counter(
            src for _, src in {(r.report_id, r.source) for r in reports}).most_common()),
        "distinct_tactics": len({t for r in reports for t in r.tactics}),
        "distinct_techniques": len(tech_freq),
        "distinct_subtechniques": sum("." in t for t in tech_freq),
        "rare_techniques_lt5": sum(c < 5 for c in tech_freq.values()),  # matters for macro-F1
        "top_techniques": dict(tech_freq.most_common(15)),
        "multi_technique_sentences": sum(len(r.techniques) > 1 for r in reports),
        "multi_tactic_sentences": sum(len(r.tactics) > 1 for r in reports),
        "tactic_only_sentences": sum(bool(r.tactics) and not r.techniques for r in reports),
        "mean_tokens_per_sentence": round(
            sum(len(r.text.split()) for r in reports) / len(reports), 1),
        "mean_entities_per_relevant_sentence": round(
            sum(len(r.entities) for r in relevant) / max(len(relevant), 1), 2),
    }



# ---------- 4. Pilot selection ----------


def select_pilot(reports: list[Report], n_train: int = 15, n_dev: int = 5) -> dict[str, list[str]]:
    """Pick the reports with the richest mix of the entity types the privacy benchmark
    needs (actions, infrastructure, malware). Deterministic: same data -> same pilot."""
    counts: dict[str, Counter] = {}
    split_of: dict[str, str] = {}
    for r in reports:
        counts.setdefault(r.report_id, Counter()).update(e.type for e in r.entities)
        split_of[r.report_id] = r.split

    def score(doc: str) -> tuple[int, int, str]:
        c = counts[doc]
        mix = min(c["Action"], c["Infrastructure_Indicator"], c["MalwareTool"])
        return (mix, sum(c.values()), doc)  # doc id breaks ties deterministically

    def top(split: str, n: int) -> list[str]:
        docs = [d for d in counts if split_of[d] == split]
        return sorted(sorted(docs, key=score, reverse=True)[:n])

    return {"train": top("train", n_train), "dev": top("dev", n_dev)}
