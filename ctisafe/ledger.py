"""Phase 7: the local disclosure ledger, the controller's memory of what was released.

  FullLedger       stores every released text; history is re-parsed from the texts
                   (upper reference for retained context, largest exposure)
  CompactLedger    stores one minimized LedgerEntry per release: entity/relation types,
                   abstraction levels, risk statistics and ONLY the quasi-identifier clues
                   that were released, never full prompts or raw identifiers
  ProtectedLedger  CompactLedger + AES-256-GCM encryption at rest, a keyed (HMAC) incident
                   token, and a SHA-256 hash chain that detects tampering or deletion

All three expose the same interface: append(), history(), size_bytes(), verify().
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os

from ctisafe.risk import Clue, clues_of
from ctisafe.schemas import LedgerEntry


class FullLedger:
    name = "full"

    def __init__(self) -> None:
        self.texts: dict[str, list[str]] = {}

    def append(self, incident_id: str, entry: LedgerEntry, text: str) -> None:
        self.texts.setdefault(incident_id, []).append(text)

    def history(self, incident_id: str) -> list[Clue]:
        return [c for t in self.texts.get(incident_id, []) for c in clues_of(t)]

    def size_bytes(self, incident_id: str) -> int:
        return sum(len(t.encode()) for t in self.texts.get(incident_id, []))

    def raw_contents(self, incident_id: str) -> str:
        return "\n".join(self.texts.get(incident_id, []))

    def verify(self, incident_id: str) -> bool:
        return True


class CompactLedger:
    name = "compact"

    def __init__(self, drop_fields: tuple[str, ...] = ()) -> None:
        self.entries: dict[str, list[LedgerEntry]] = {}
        self.drop = set(drop_fields)  # ablation: forget some kinds of clue

    def append(self, incident_id: str, entry: LedgerEntry, text: str) -> None:
        self.entries.setdefault(incident_id, []).append(entry)

    def history(self, incident_id: str) -> list[Clue]:
        return [
            tuple(c)
            for e in self.entries.get(incident_id, [])
            for c in e.clues
            if c[0] not in self.drop
        ]

    def size_bytes(self, incident_id: str) -> int:
        return sum(len(compact_bytes(e)) for e in self.entries.get(incident_id, []))

    def raw_contents(self, incident_id: str) -> str:
        return "\n".join(e.model_dump_json() for e in self.entries.get(incident_id, []))

    def verify(self, incident_id: str) -> bool:
        return True


class LedgerIntegrityError(RuntimeError):
    """The stored ledger failed verification; the gateway must fail closed (abstain)."""


class StaleHistoryError(RuntimeError):
    """Another decision was appended after this one read the history (concurrent queries);
    the decision must be recomputed on the new history."""


class ProtectedLedger:
    """Security properties (each is exercised by tests/test_security.py):

    confidentiality   AES-256-GCM per entry; the incident token is HMAC_K(incident)
    integrity         SHA-256 hash chain; a modified, inserted, removed or reordered record
                      breaks it, and the associated data binds each record to its token and
                      position, so a record replayed elsewhere does not decrypt
    rollback          `checkpoint()` returns a MAC over (token, count, head) to keep outside
                      the ledger store (write-once log or audit service); `verify(anchor=)`
                      detects truncation back to an older, internally consistent state
    concurrency       `snapshot()` + `append(expected=...)`: optimistic concurrency, so two
                      queries decided on the same history cannot both spend the budget
    persistence       `save()` / `load()`; a reloaded ledger is used only if it verifies
    key rotation      `rotate(new_key)` re-encrypts every entry under a new key and token
    """

    name = "protected"

    def __init__(self, key: bytes | None = None) -> None:
        import threading

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.key = key or os.urandom(32)
        self.aead = AESGCM(self.key)
        self.records: dict[str, list[tuple[bytes, bytes, str]]] = {}  # nonce, ct, chain
        self._lock = threading.Lock()

    def token(self, incident_id: str) -> str:
        return hmac.new(self.key, incident_id.encode(), hashlib.sha256).hexdigest()[:16]

    @staticmethod
    def _aad(tok: str, index: int) -> bytes:
        return f"{tok}|{index}".encode()

    def snapshot(self, incident_id: str) -> int:
        """Version of the history a decision is based on (number of records)."""
        return len(self.records.get(self.token(incident_id), []))

    def append(self, incident_id: str, entry: LedgerEntry, text: str,
               expected: int | None = None) -> None:
        tok = self.token(incident_id)
        entry = entry.model_copy(update={"incident_token": tok})
        with self._lock:
            recs = self.records.setdefault(tok, [])
            if expected is not None and expected != len(recs):
                raise StaleHistoryError(f"history changed ({expected} -> {len(recs)} records)")
            nonce = os.urandom(12)
            ct = self.aead.encrypt(nonce, compact_bytes(entry), self._aad(tok, len(recs)))
            prev = recs[-1][2] if recs else "0" * 64
            chain = hashlib.sha256(prev.encode() + nonce + ct).hexdigest()
            recs.append((nonce, ct, chain))

    def _entries(self, incident_id: str) -> list[LedgerEntry]:
        tok = self.token(incident_id)
        return [
            from_compact(self.aead.decrypt(n, c, self._aad(tok, i)))
            for i, (n, c, _) in enumerate(self.records.get(tok, []))
        ]

    def checkpoint(self, incident_id: str, anchor_key: bytes | None = None) -> str:
        """Anchor to store OUTSIDE the ledger: MAC over (token, record count, chain head).
        Use a separate `anchor_key` held by the audit service, so that a thief of the ledger
        key cannot forge anchors."""
        tok = self.token(incident_id)
        recs = self.records.get(tok, [])
        head = recs[-1][2] if recs else "0" * 64
        msg = f"{tok}|{len(recs)}|{head}".encode()
        mac = hmac.new(anchor_key or self.key, msg, hashlib.sha256).hexdigest()
        return f"{len(recs)}:{mac}"

    def save(self, path) -> None:
        import pathlib

        rows = [{"t": t, "n": n.hex(), "c": c.hex(), "h": h}
                for t, recs in self.records.items() for n, c, h in recs]
        pathlib.Path(path).write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

    @classmethod
    def load(cls, path, key: bytes) -> ProtectedLedger:
        import pathlib

        led = cls(key)
        for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                led.records.setdefault(r["t"], []).append(
                    (bytes.fromhex(r["n"]), bytes.fromhex(r["c"]), r["h"]))
        return led

    def rotate(self, new_key: bytes, incident_ids: list[str]) -> ProtectedLedger:
        """Re-encrypt the given incidents under a new key (new tokens, new chains)."""
        new = ProtectedLedger(new_key)
        for inc in incident_ids:
            if not self.verify(inc):
                raise LedgerIntegrityError(f"cannot rotate a corrupted ledger ({inc})")
            for e in self._entries(inc):
                new.append(inc, e, "")
        return new

    def history(self, incident_id: str) -> list[Clue]:
        return [tuple(c) for e in self._entries(incident_id) for c in e.clues]

    def size_bytes(self, incident_id: str) -> int:
        return sum(
            len(n) + len(c) + len(h) for n, c, h in self.records.get(self.token(incident_id), [])
        )

    def raw_contents(self, incident_id: str) -> str:
        """What a thief who copies the ledger file WITHOUT the key sees: ciphertext."""
        return "\n".join(c.hex() for _, c, _ in self.records.get(self.token(incident_id), []))

    def verify(self, incident_id: str, anchor: str | None = None,
               anchor_key: bytes | None = None) -> bool:
        """Chain intact, every record decrypts at its position, and (if an external anchor
        is given) the ledger is exactly as long and ends where the anchor says."""
        tok = self.token(incident_id)
        prev = "0" * 64
        for i, (n, c, h) in enumerate(self.records.get(tok, [])):
            if hashlib.sha256(prev.encode() + n + c).hexdigest() != h:
                return False
            try:
                self.aead.decrypt(n, c, self._aad(tok, i))
            except Exception:  # wrong key, wrong position, or modified ciphertext
                return False
            prev = h
        if anchor is not None:
            return hmac.compare_digest(anchor, self.checkpoint(incident_id, anchor_key))
        return True

    def tamper(self, incident_id: str, index: int = 0) -> None:
        """Test helper: flip one byte of a stored record."""
        recs = self.records[self.token(incident_id)]
        n, c, h = recs[index]
        recs[index] = (n, bytes([c[0] ^ 1]) + c[1:], h)


def make(name: str, **kw):
    return {"full": FullLedger, "compact": CompactLedger, "protected": ProtectedLedger}[name](**kw)


def compact_bytes(e: LedgerEntry) -> bytes:
    """Minimal encoding of an entry: short keys, no whitespace, entity types implied by the
    abstraction-level keys, levels as digits."""
    return json.dumps(
        {
            "t": e.incident_token,
            "n": e.release_number,
            "k": e.task_type.value,
            "l": "".join(f"{f[:2]}{v}" for f, v in sorted(e.abstraction_levels.items())),
            "r": round(e.risk_estimate, 3),
            "R": round(e.cumulative_risk_estimate, 3),
            "p": e.policy_version,
            "d": e.decision.value[0],
            "c": [list(c) for c in e.clues],
        },
        separators=(",", ":"),
    ).encode()


def from_compact(b: bytes) -> LedgerEntry:
    d = json.loads(b)
    return LedgerEntry(
        incident_token=d["t"],
        release_number=d["n"],
        task_type=d["k"],
        risk_estimate=d["r"],
        cumulative_risk_estimate=d["R"],
        policy_version=d["p"],
        decision="approve" if d["d"] == "a" else "abstain",
        clues=[tuple(c) for c in d["c"]],
    )
