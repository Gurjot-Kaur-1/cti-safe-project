**Phase 11.7: 5-fold cross-validation over all 98 incidents (budgets tuned on the training folds with the dev rule, each incident evaluated once when held out); paired differences and effect sizes over incidents.**

| Method | Incidents | Budgets chosen | Utility | Utility 95% CI | P@1 | P@1 95% CI | Identified (A4) | dU (B8-X) [CI] | Cohen dz (U) | dP@1 (B8-X) [CI] |
|---|---|---|---|---|---|---|---|---|---|---|
| B3 Pseudonymization | 98 | -/-/-/-/- | 0.92 | [0.917, 0.917] | 0.39 | [0.383, 0.391] | 0.33 | -0.051 [-0.053, -0.050] | -7.29 | -0.311 [-0.316, -0.306] |
| B5 History, fixed ladder | 98 | 0.7/0.7/0.7/0.7/0.7 | 0.82 | [0.817, 0.825] | 0.07 | [0.070, 0.076] | 0.00 | +0.045 [+0.042, +0.047] | 3.26 | +0.003 [+0.002, +0.005] |
| B6 Task-conditioned, no history | 98 | 0.2/0.2/0.2/0.2/0.2 | 0.76 | [0.763, 0.764] | 0.03 | [0.025, 0.030] | 0.00 | +0.102 [+0.101, +0.104] | 13.84 | +0.049 [+0.045, +0.053] |
| B8 CTI-SAFE | 98 | 0.7/0.7/0.7/0.7/0.7 | 0.87 | [0.864, 0.867] | 0.08 | [0.074, 0.079] | 0.00 | - | - | - |
