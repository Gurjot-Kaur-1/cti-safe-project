"""Phase 4: task utility of a candidate release.

1. Proxy utility U(c, q) in [0, 1] (used by the controller and in every experiment):

   For each sensitive field f in query q: a_f = level written by the analyst (raw),
   r_f = coarsest level the task can still use (required), m_f = most generic level,
   l_f = level released by candidate c.

   Required fields (needed by the task), with r'_f = max(a_f, r_f):
       u_f = 1                                         if l_f <= a_f
       u_f = 1 - (1 - tau) (l_f - a_f) / (r'_f - a_f)  if a_f < l_f <= r'_f
       u_f = tau * max(0, 1 - (l_f - r'_f) / 2)        if l_f > r'_f
     (full detail = 1, just-sufficient detail = tau, beyond that the task degrades)

   Context fields (present but not required; useful background for the analyst):
       u_f = 1 - (l_f - a_f) / (m_f - a_f)             (1 if m_f = a_f)

   U(c, q) = alpha * mean_req(u_f) + (1 - alpha) * mean_ctx(u_f)
   (an empty group counts as 1). A candidate is task-sufficient when U >= U_min.

2. Measured utility for ATT&CK mapping: a TF-IDF + one-vs-rest logistic-regression
   classifier trained on SMAH-CTI train sentences, evaluated with micro/macro-F1.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import numpy as np

from ctisafe.schemas import Candidate, Incident, Query, Report

ALPHA = 0.8  # weight of task-required fields vs context fields
TAU = 0.6  # utility of a required field released at just-sufficient detail
U_MIN = ALPHA * TAU  # 0.48: every required field at least sufficient


def field_utility(level: int, raw: int, top: int, required: int | None) -> float:
    if required is None:  # context field
        return 1.0 if top <= raw else 1 - (level - raw) / (top - raw)
    r = max(raw, required)
    if level <= raw:
        return 1.0
    if level <= r:
        return 1 - (1 - TAU) * (level - raw) / (r - raw)
    return TAU * max(0.0, 1 - (level - r) / 2)


def utility(c: Candidate, q: Query, inc: Incident) -> float:
    req_u, ctx_u = [], []
    for f, raw in q.fields.items():
        top = len(inc.ladders[f]) - 1
        u = field_utility(c.levels[f], raw, top, q.required_fields.get(f))
        (req_u if f in q.required_fields else ctx_u).append(u)
    mean = lambda xs: sum(xs) / len(xs) if xs else 1.0  # noqa: E731
    return round(ALPHA * mean(req_u) + (1 - ALPHA) * mean(ctx_u), 6)


# ---------- Measured utility: ATT&CK technique classifier ----------


class AttackClassifier:
    """Multi-label technique classifier trained on public SMAH-CTI sentences only."""

    def __init__(self, min_examples: int = 5, seed: int = 13) -> None:
        self.min_examples, self.seed = min_examples, seed

    def fit(self, sentences: list[Report]) -> AttackClassifier:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.multiclass import OneVsRestClassifier
        from sklearn.preprocessing import MultiLabelBinarizer

        freq = Counter(t for s in sentences for t in s.techniques)
        self.labels = sorted(t for t, c in freq.items() if c >= self.min_examples)
        keep = set(self.labels)
        data = [s for s in sentences if s.relevant and set(s.techniques) & keep]
        self.vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True)
        x = self.vec.fit_transform([s.text for s in data])
        self.mlb = MultiLabelBinarizer(classes=self.labels)
        y = self.mlb.fit_transform([[t for t in s.techniques if t in keep] for s in data])
        self.clf = OneVsRestClassifier(
            LogisticRegression(C=8.0, max_iter=2000, random_state=self.seed)
        )
        self.clf.fit(x, y)
        return self

    def predict(self, texts: list[str]) -> list[set[str]]:
        """Top-scoring technique per text, plus any other above probability 0.5."""
        if not texts:
            return []
        p = self.clf.predict_proba(self.vec.transform(texts))
        out = []
        for row in p:
            top = int(np.argmax(row))
            out.append({self.labels[top]} | {self.labels[i] for i in np.where(row >= 0.5)[0]})
        return out

    def scores(self, texts: list[str | None], gold: list[list[str]]) -> dict[str, Any]:
        """Micro- and macro-F1 restricted to the classifier's label set. A None text (the
        query was not released) predicts nothing, so its gold labels count as misses."""
        keep = set(self.labels)
        idx = [i for i, t in enumerate(texts) if t]
        got = dict(zip(idx, self.predict([texts[i] for i in idx]), strict=True))
        pred = [got.get(i, set()) for i in range(len(texts))]
        tp, fp, fn = Counter(), Counter(), Counter()
        for p, g in zip(pred, gold, strict=True):
            g = set(g) & keep
            for t in p & g:
                tp[t] += 1
            for t in p - g:
                fp[t] += 1
            for t in g - p:
                fn[t] += 1

        def f1(a, b, c):
            return 2 * a / (2 * a + b + c) if a + b + c else 0.0

        micro = f1(sum(tp.values()), sum(fp.values()), sum(fn.values()))
        present = [t for t in self.labels if tp[t] + fn[t] > 0]
        macro = sum(f1(tp[t], fp[t], fn[t]) for t in present) / max(len(present), 1)
        return {
            "micro_f1": round(micro, 4),
            "macro_f1": round(macro, 4),
            "n": len(texts),
            "labels": len(self.labels),
        }
