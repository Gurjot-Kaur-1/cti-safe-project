"""Phase 6: disclosure-risk estimators (run inside the trusted local gateway).

Notation: H_t = clues already released for an incident (from the ledger), c = candidate
release, S(X) = public organisations consistent with clue set X, S_0 = whole universe.

  Anonymity risk     R(X) = 1 - log|S(X)| / log|S_0|      in [0, 1]
                     (0 = nothing learned, 1 = the victim is singled out, |S| = 1)
  Cumulative risk    R(H_t, c) = R(H_t U clues(c))
  Marginal leakage   dL(c | H_t) = R(H_t, c) - R(H_t)

  E1  independent     R(clues(c))                ignores history (history-free baseline)
  E2  history-feature logistic regression on features of H_t U clues(c), trained on
                      train-split labels (was the victim uniquely identified?)
  E3  attack-based    simulates the linkage attacker on H_t U clues(c)  (CTI-SAFE)

All estimators only use public knowledge plus what the gateway itself released.
"""

from __future__ import annotations

import math
from typing import Any

import numpy as np

from ctisafe.attackers import extract_clues, public_vocabulary
from ctisafe.benchmark import BUSINESS_UNITS, Org

Clue = tuple[str, str]  # (field, visible value)


def anonymity_risk(n: int, n0: int) -> float:
    return 1.0 - math.log(max(n, 1)) / math.log(n0)


def clues_of(text: str) -> list[Clue]:
    return extract_clues(text)


class _Base:
    name = "base"

    def __init__(self, orgs: list[Org]) -> None:
        self.orgs = orgs
        self.vocab = public_vocabulary(orgs)
        self.n0 = len(orgs)
        self._cache: dict[tuple, list[Org]] = {}

    def candidates(self, clues: list[Clue]) -> list[Org]:
        """S(clues), computed incrementally from the cached set of the clue prefix."""
        key = tuple(sorted(set(clues)))
        if key in self._cache:
            return self._cache[key]
        from ctisafe.attackers import consistent_orgs

        base = self.orgs
        for i in range(len(key) - 1, 0, -1):  # reuse the largest cached subset prefix
            if key[:i] in self._cache:
                base = self._cache[key[:i]]
                break
        out = consistent_orgs(list(key), base, self.vocab)
        if len(self._cache) > 50_000:
            self._cache.clear()
        self._cache[key] = out
        return out

    def risk(self, history: list[Clue], cand: list[Clue]) -> float:
        raise NotImplementedError


class E1Independent(_Base):
    name = "E1"

    def risk(self, history: list[Clue], cand: list[Clue]) -> float:
        return anonymity_risk(len(self.candidates(cand)), self.n0)


class E3AttackBased(_Base):
    name = "E3"

    def risk(self, history: list[Clue], cand: list[Clue]) -> float:
        return anonymity_risk(len(self.candidates(history + cand)), self.n0)


_FUNCS = set(BUSINESS_UNITS.values())


class E2HistoryFeatures(_Base):
    """Logistic regression over interpretable features of the accumulated clues."""

    name = "E2"
    FEATURES = [
        "industry_exact",
        "industry_sector",
        "region_country",
        "region_continent",
        "size",
        "bu_name",
        "bu_function",
        "time_month",
        "n_informative",
    ]

    def features(self, clues: list[Clue]) -> list[float]:
        inds = {o.industry for o in self.orgs}
        secs = {o.sector for o in self.orgs}
        ctry = {o.country for o in self.orgs}
        cont = {o.continent for o in self.orgs}
        vals = {
            f: {v for g, v in clues if g == f}
            for f in ("industry", "region", "size", "business_unit", "incident_time")
        }
        x = [
            bool(vals["industry"] & inds),
            bool(vals["industry"] & secs),
            bool(vals["region"] & ctry),
            bool(vals["region"] & cont),
            bool(vals["size"] & self.vocab["size"]),
            bool(vals["business_unit"] & set(BUSINESS_UNITS)),
            bool(vals["business_unit"] & _FUNCS),
            any(
                any(ch.isdigit() for ch in v)
                or any(
                    m in v
                    for m in (
                        "January",
                        "February",
                        "March",
                        "April",
                        "May",
                        "June",
                        "July",
                        "August",
                        "September",
                        "October",
                        "November",
                        "December",
                    )
                )
                for v in vals["incident_time"]
            ),
        ]
        return [float(v) for v in x] + [float(sum(x))]

    def fit(self, clue_sets: list[list[Clue]], labels: list[int]) -> E2HistoryFeatures:
        from sklearn.linear_model import LogisticRegression

        x = np.array([self.features(c) for c in clue_sets])
        y = np.array(labels)
        self.model = LogisticRegression(max_iter=1000, C=1.0)
        if len(set(y)) < 2:  # degenerate training data: fall back to a constant
            self.const = float(y.mean()) if len(y) else 0.0
            self.model = None
        else:
            self.model.fit(x, y)
        return self

    def risk(self, history: list[Clue], cand: list[Clue]) -> float:
        if self.model is None:
            return self.const
        return float(self.model.predict_proba([self.features(history + cand)])[0, 1])

    def coefficients(self) -> dict[str, Any]:
        if self.model is None:
            return {}
        return dict(zip(self.FEATURES, np.round(self.model.coef_[0], 3).tolist(), strict=True))


def make(name: str, orgs: list[Org]) -> _Base:
    return {"E1": E1Independent, "E2": E2HistoryFeatures, "E3": E3AttackBased}[name](orgs)
