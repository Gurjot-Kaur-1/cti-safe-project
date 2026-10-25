**Experiment 6: ablation, removing one component at a time.**

| Variant | Utility | P@1 | Victim identified (A4) | Targets recovered (of 8) | Abstain |
|---|---|---|---|---|---|
| CTI-SAFE (B8) | 0.86 | 0.08 | 0.00 | 0.02 | 0.03 |
| - history (E1, same budget) | 0.91 | 0.39 | 0.33 | 1.00 | 0.00 |
| - task conditioning | 0.81 | 0.07 | 0.00 | 0.05 | 0.09 |
| - cumulative budget (marginal cap only) | 0.85 | 0.16 | 0.02 | 0.35 | 0.06 |
| - attack-based estimator (E2) | 0.88 | 0.17 | 0.00 | 0.33 | 0.03 |
| - hard identifier rule | 0.94 | 0.54 | 0.97 | 5.67 | 0.03 |
