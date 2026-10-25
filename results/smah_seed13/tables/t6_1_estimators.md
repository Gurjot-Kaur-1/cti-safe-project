**Risk-estimator quality on eval-split sequence prefixes (label: victim uniquely identified by the linkage attacker A3). E3 simulates A3, so its ranking is exact by construction (AUROC 1); it is an anonymity score, not a calibrated probability, hence its higher Brier score. Robustness to attackers it does not simulate is evaluated in Experiment 5.**

| Estimator | AUROC | Brier | MAE |
|---|---|---|---|
| E1 independent | 0.97 | 0.06 | 0.18 |
| Additive (naive) | 0.98 | 0.15 | 0.24 |
| E2 history features | 1.00 | 0.01 | 0.02 |
| E3 attack-based | 1.00 | 0.11 | 0.21 |
