"""Phase 11.9: attacks on the gateway's own state (the protected ledger).

Each scenario attacks a ProtectedLedger filled with real CTI-SAFE releases and records
whether the attack is detected (the gateway then fails closed: it abstains until an operator
restores a verified ledger). The unprotected CompactLedger is the reference: it has no way to
detect any of these attacks.

Attacker capabilities: write access to the ledger store (insider, backup thief, malware on
the gateway host) WITHOUT the ledger key, unless the scenario says otherwise. A compromised
gateway process is out of scope: it sees the raw queries anyway.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from ctisafe.ledger import ProtectedLedger, StaleHistoryError


def _rechain(recs):
    """An attacker without the key can still recompute the (unkeyed) SHA-256 chain."""
    out, prev = [], "0" * 64
    for n, c, _ in recs:
        h = hashlib.sha256(prev.encode() + n + c).hexdigest()
        out.append((n, c, h))
        prev = h
    return out


def _readable(records, key: bytes) -> bool:
    """Can anything in a stolen store be decrypted with `key`?"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    aead = AESGCM(key)
    for tok, recs in records.items():
        for i, (n, c, _) in enumerate(recs):
            try:
                aead.decrypt(n, c, ProtectedLedger._aad(tok, i))
                return True
            except Exception:
                continue
    return False


def scenarios(entries_a, entries_b) -> list[dict]:
    """entries_a / entries_b: LedgerEntry lists of two incidents (at least 3 entries in a)."""
    key, anchor_key = os.urandom(32), os.urandom(32)

    def fresh():
        led = ProtectedLedger(key)
        for e in entries_a:
            led.append("INC-A", e, "")
        for e in entries_b:
            led.append("INC-B", e, "")
        return led

    rows = []

    def add(threat, scenario, detected, note=""):
        rows.append({"Threat": threat, "Scenario": scenario,
                     "Defended": "yes" if detected else "NO", "Note": note})

    base = fresh()
    ta, tb = base.token("INC-A"), base.token("INC-B")
    anchor = base.checkpoint("INC-A", anchor_key)

    led = fresh()
    led.tamper("INC-A", 1)
    add("Tampering", "flip one ciphertext byte", not led.verify("INC-A"))

    led = fresh()
    r = led.records[ta]
    del r[1]
    add("Deletion", "remove a middle record (chain left as is)", not led.verify("INC-A"))

    led = fresh()
    r = led.records[ta]
    led.records[ta] = _rechain(r[:1] + r[2:])
    add("Deletion", "remove a middle record and recompute the chain",
        not led.verify("INC-A"), "positional associated data")

    led = fresh()
    r = led.records[ta]
    led.records[ta] = _rechain([r[1], r[0]] + r[2:])
    add("Reordering", "swap two records and recompute the chain", not led.verify("INC-A"))

    led = fresh()
    r = led.records[ta]
    led.records[ta] = _rechain(r + [r[0]])
    add("Replay", "append a copy of an old record and recompute the chain",
        not led.verify("INC-A"))

    led = fresh()
    led.records[tb] = _rechain(led.records[tb] + [led.records[ta][-1]])
    add("Splicing", "move a record from incident A to incident B", not led.verify("INC-B"),
        "token in associated data")

    led = fresh()
    led.records[ta] = led.records[ta][:-1]
    add("Rollback", "truncate the newest record, no external anchor", not led.verify("INC-A"),
        "an internally consistent prefix: undetectable by the chain alone")
    add("Rollback", "truncate the newest record, external anchor checked",
        not led.verify("INC-A", anchor, anchor_key), "anchor kept by an audit service")

    led = fresh()
    led.records[ta] = led.records[ta][:-1]
    forged = led.checkpoint("INC-A")  # re-anchored with the stolen ledger key
    add("Key compromise (write)", "thief of the ledger key rolls back and forges an anchor",
        not led.verify("INC-A", forged, anchor_key), "anchor MAC uses a separate key")

    led = fresh()
    snap = led.snapshot("INC-A")
    led.append("INC-A", entries_a[0], "", expected=snap)
    try:
        led.append("INC-A", entries_a[1], "", expected=snap)
        ok = False
    except StaleHistoryError:
        ok = True
    add("Concurrency", "two queries decided on the same history both try to append", ok,
        "second decision must be recomputed")

    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "ledger.jsonl"
        base.save(p)
        re = ProtectedLedger.load(p, key)
        same = re.history("INC-A") == base.history("INC-A") and re.verify("INC-A", anchor,
                                                                          anchor_key)
        add("Restart", "save, restart, reload and verify", same, "history identical")
        text = p.read_text("utf-8")
        p.write_text(text.replace(text[40], "0" if text[40] != "0" else "1", 1), "utf-8")
        bad = ProtectedLedger.load(p, key)
        add("Corrupted state", "one character of the stored file changed",
            not (bad.verify("INC-A") and bad.verify("INC-B")), "gateway fails closed")

    led = fresh()
    new_key = os.urandom(32)
    rot = led.rotate(new_key, ["INC-A", "INC-B"])
    ok = rot.history("INC-A") == base.history("INC-A") and rot.verify("INC-A")
    add("Key rotation", "re-encrypt under a new key; old key can no longer read",
        ok and not _readable(rot.records, key))

    add("Theft without key", "copy of the ledger read with a guessed key",
        not _readable(fresh().records, os.urandom(32)), "ciphertext only; tokens hide incident names")
    return rows
