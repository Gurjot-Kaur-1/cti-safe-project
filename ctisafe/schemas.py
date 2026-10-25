"""Every record type in CTI-SAFE, as validated Pydantic models.

All modules exchange these objects (or their JSONL form) instead of loose dicts,
so a malformed record fails loudly at the boundary where it was created.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Strict(BaseModel):
    """Base model: unknown fields are an error, not silently ignored."""

    model_config = ConfigDict(extra="forbid")


# ---------- Public CTI data (Phase 1) ----------


class EntitySpan(Strict):
    start: int = Field(ge=0)
    end: int
    type: str  # e.g. Action, Infrastructure_Indicator, MalwareTool, ThreatActor, HOST, ORG
    text: str
    protected: bool = False  # True only for organizational secrets

    @model_validator(mode="after")
    def _check_offsets(self) -> EntitySpan:
        if self.end <= self.start:
            raise ValueError(f"span end ({self.end}) must be > start ({self.start})")
        if len(self.text) != self.end - self.start:
            raise ValueError("span text length does not match offsets")
        return self


class Report(Strict):
    """One sentence of a public CTI report (one SMAH-CTI record), normalized."""

    report_id: str  # SMAH-CTI doc_id, e.g. "01_aptnotes_report"
    sent_id: str  # SMAH-CTI uid (globally unique)
    source: str  # collection: aptnotes, crowdstrike, mandiant, mitre, sentinel
    sentence_index: int = Field(ge=1)  # position within the report (1-based)
    split: Literal["train", "dev", "test"]  # SMAH-CTI's frozen report-level split
    text: str
    prev_text: str = ""  # preceding sentence; "" if none
    relevant: bool  # contains actionable CTI?
    entities: list[EntitySpan] = Field(default_factory=list)
    tactics: list[str] = Field(default_factory=list)  # e.g. ["TA0001"]
    techniques: list[str] = Field(default_factory=list)  # e.g. ["T1195", "T1195.002"]
    procedure: str | None = None  # annotator-written procedure description

    @model_validator(mode="after")
    def _check_spans_in_text(self) -> Report:
        for e in self.entities:
            if self.text[e.start : e.end] != e.text:
                raise ValueError(f"{self.sent_id}: span {e.start}-{e.end} != '{e.text}'")
        return self


# ---------- Synthetic benchmark (Phase 2) ----------


class TargetType(StrEnum):
    victim_org = "victim_org"
    host = "host"
    internal_ip = "internal_ip"
    account = "account"
    business_unit = "business_unit"
    incident_time = "incident_time"
    incident_id = "incident_id"
    relationship = "relationship"


class Secret(Strict):
    """One protected value. Stored only in the private manifest, read only by the oracle."""

    incident_id: str
    target: TargetType
    value: str
    synthetic: Literal[True] = True  # refuses to represent real data


class TaskType(StrEnum):
    attack_behavior = "attack_behavior"
    indicator_analysis = "indicator_analysis"
    attack_mapping = "attack_mapping"
    affected_systems = "affected_systems"
    timeline = "timeline"
    account_activity = "account_activity"
    infra_correlation = "infra_correlation"
    incident_summary = "incident_summary"
    campaign_comparison = "campaign_comparison"
    final_assessment = "final_assessment"


class Org(Strict):
    """A fictional organisation in the PUBLIC universe (what an outside attacker may know)."""

    org_id: str
    name: str
    sector: str  # e.g. finance
    industry: str  # e.g. retail banking (one of two per sector)
    continent: str
    country: str
    size: str  # small | mid-sized | large
    business_units: list[str]
    disclosure_months: list[int] = Field(default_factory=list)  # public breach notices, 2026


class Incident(Strict):
    """One fictional incident at a victim org, built on one public SMAH-CTI report.

    ladders[field][level] is the value of a field at each abstraction level:
    level 0 = exact (the secret), higher = more general. Phase 3 renders queries from these.
    """

    incident_id: str
    report_id: str
    split: Literal["train", "dev", "test"]
    org_id: str
    ladders: dict[str, list[str]]
    public: dict[str, Any]  # malware, actor, actions, indicator, evidence (+ its techniques)


class Query(Strict):
    """One analyst request. `template` has {field} placeholders, so the same query can be
    rendered at any abstraction level; `fields` gives each field's level in the raw text."""

    query_id: str
    incident_id: str
    sequence_id: str  # <incident_id>-<sequence_type>
    sequence_type: Literal["low", "moderate", "high"]
    split: Literal["train", "dev", "test"]
    position: int = Field(ge=1)  # 1..10 within its sequence
    task: TaskType
    template: str
    raw_text: str
    fields: dict[str, int]  # field -> level as written by the analyst
    required_fields: dict[str, int] = Field(default_factory=dict)  # field -> coarsest useful level
    gold_answer: dict[str, Any] | None = None


# ---------- Candidates, decisions, releases (Phases 3, 8) ----------


class Candidate(Strict):
    candidate_id: str
    query_id: str
    strategy: Literal["original", "redact", "pseudonym", "generalize", "task_conditioned"]
    levels: dict[str, int] = Field(default_factory=dict)  # field -> abstraction level 0..4
    text: str
    disclosed_targets: dict[str, int] = Field(default_factory=dict)  # target -> level exposed


class Decision(StrEnum):
    approve = "approve"
    abstain = "abstain"
    human_review = "human_review"


class Release(Strict):
    query_id: str
    incident_id: str
    candidate_id: str
    text: str
    released_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


# ---------- Ledger (Phase 7) ----------


class LedgerEntry(Strict):
    incident_token: str
    release_number: int = Field(ge=1)
    task_type: TaskType
    released_entity_types: list[str] = Field(default_factory=list)
    released_relation_types: list[str] = Field(default_factory=list)
    abstraction_levels: dict[str, str] = Field(default_factory=dict)
    risk_estimate: float = Field(ge=-1.0, le=1.0)  # marginal; may be ~0 or slightly negative
    cumulative_risk_estimate: float = Field(ge=0.0, le=1.0)
    policy_version: str
    decision: Decision
    clues: list[tuple[str, str]] = Field(default_factory=list)  # released quasi-identifiers


# ---------- Attacks (Phase 5) ----------


class AttackResult(Strict):
    incident_id: str
    prefix_len: int = Field(ge=0)  # how many releases the attacker saw
    attacker: str  # e.g. "A3_cross_query"
    target: TargetType
    ranked_guesses: list[tuple[str, float]] = Field(default_factory=list)
    candidate_set_size: int | None = None
    success_at_1: bool | None = None  # filled in ONLY by the evaluator oracle
