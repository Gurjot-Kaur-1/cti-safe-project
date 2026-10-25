**Experiment 1: all methods on the test split (95% bootstrap CIs over incidents). P@1 = probability the linkage attacker names the victim with one guess.**

| Method | Utility | Utility 95% CI | ATT&CK micro-F1 | Victim P@1 | P@1 95% CI | Victim identified (A3) | Victim identified (A4) | Targets recovered (of 8) | Abstain | False approval | False rejection |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 Original | 1.00 | [1.000, 1.000] | 0.22 | 1.00 | [1.000, 1.000] | 1.00 | 1.00 | 6.67 | 0.00 | 0.83 | 0.00 |
| B2 Redaction | 0.61 | [0.606, 0.606] | 0.22 | 0.00 | [0.003, 0.003] | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.87 |
| B3 Pseudonymization | 0.92 | [0.917, 0.917] | 0.22 | 0.39 | [0.385, 0.399] | 0.33 | 0.33 | 1.00 | 0.00 | 0.19 | 0.00 |
| B4 Uniform generalization | 0.70 | [0.696, 0.696] | 0.22 | 0.03 | [0.024, 0.029] | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.86 |
| B5 History, fixed ladder | 0.81 | [0.807, 0.824] | 0.22 | 0.07 | [0.065, 0.077] | 0.00 | 0.00 | 0.05 | 0.09 | 0.00 | 0.14 |
| B6 Task-conditioned, no history | 0.76 | [0.762, 0.765] | 0.22 | 0.03 | [0.022, 0.032] | 0.00 | 0.00 | 0.30 | 0.13 | 0.00 | 0.38 |
| B7 Full-history controller | 0.86 | [0.861, 0.867] | 0.22 | 0.08 | [0.070, 0.082] | 0.00 | 0.00 | 0.02 | 0.03 | 0.00 | 0.14 |
| B8 CTI-SAFE | 0.86 | [0.861, 0.867] | 0.22 | 0.08 | [0.070, 0.082] | 0.00 | 0.00 | 0.02 | 0.03 | 0.00 | 0.14 |
