"""Phase 1 checks on the real SMAH-CTI data. Skipped if the dataset is not downloaded.
Run from the project root with:  python -m pytest"""

from pathlib import Path

import pytest

from ctisafe import dataset

ROOT = Path(__file__).resolve().parents[1]
SMAH = ROOT / "data" / "raw" / "SMAH-CTI"
BUNDLES = [ROOT / "data" / "raw" / f"{m}-attack-20.0.json"
           for m in ("enterprise", "ics", "mobile")]

pytestmark = pytest.mark.skipif(not SMAH.exists(), reason="SMAH-CTI not downloaded")


@pytest.fixture(scope="module")
def reports():
    return dataset.load_smah(SMAH)  # also verifies the file hash and every entity offset


def test_published_counts(reports):
    assert len({r.report_id for r in reports}) == 100
    assert len(reports) == 12_304
    assert sum(r.relevant for r in reports) == 4_302
    assert sum(len(r.entities) for r in reports) == 15_487


def test_entity_distribution(reports):
    prof = dataset.profile(reports)
    assert prof["entity_types"] == {"Action": 6546, "Infrastructure_Indicator": 4404,
                                    "MalwareTool": 2695, "ThreatActor": 1842}


def test_report_level_splits(reports):
    docs = {s: {r.report_id for r in reports if r.split == s} for s in dataset.SPLITS}
    assert [len(docs[s]) for s in dataset.SPLITS] == [70, 10, 20]
    assert not (docs["train"] & docs["dev"] or docs["train"] & docs["test"]
                or docs["dev"] & docs["test"])
    assert [sum(r.split == s for r in reports) for s in dataset.SPLITS] == [8635, 1238, 2431]


def test_sentence_ids_unique(reports):
    assert len({r.sent_id for r in reports}) == len(reports)


def test_irrelevant_sentences_have_no_labels(reports):
    assert all(not (r.entities or r.tactics or r.techniques)
               for r in reports if not r.relevant)


def test_pilot_is_deterministic_and_never_uses_test(reports):
    a, b = dataset.select_pilot(reports), dataset.select_pilot(reports)
    assert a == b
    assert len(a["train"]) == 15 and len(a["dev"]) == 5
    test_docs = {r.report_id for r in reports if r.split == "test"}
    assert not (set(a["train"]) | set(a["dev"])) & test_docs


@pytest.mark.skipif(not all(b.exists() for b in BUNDLES), reason="ATT&CK bundles missing")
def test_attack_labels_match_known_state(reports):
    """All tactics exist; the only unknown techniques are the five documented ones.
    If this fails after an ATT&CK update, re-examine the label set before Phase 4."""
    check = dataset.check_attack_ids(reports, BUNDLES)
    assert check["tactics"]["unknown"] == []
    assert set(check["techniques"]["unknown"]) == dataset.KNOWN_INVALID_TECHNIQUES
