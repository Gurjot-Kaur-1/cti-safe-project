**Phase 11.10: ablation of abstention at the same budget, candidates, utility and estimator (test split). Task-sufficient answers = releases with U >= U_min, over all queries.**

| Variant | Utility | Task-sufficient answers | Abstain | Forced releases | P@1 | P@1 95% CI | Identified (A4) | Below floor |
|---|---|---|---|---|---|---|---|---|
| CTI-SAFE (abstains) | 0.86 | 0.97 | 0.03 | 0.00 | 0.08 | [0.070, 0.082] | 0.00 | 0.00 |
| - abstention: send the most private candidate | 0.86 | 0.97 | 0.00 | 0.03 | 0.08 | [0.070, 0.082] | 0.00 | 0.00 |
| - abstention: send the most useful candidate | 0.91 | 1.00 | 0.00 | 0.20 | 0.37 | [0.361, 0.371] | 0.33 | 0.33 |
