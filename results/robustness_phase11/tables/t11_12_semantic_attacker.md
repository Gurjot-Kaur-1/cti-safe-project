**Phase 11.12: semantic retrieval attacker A10 (character n-gram TF-IDF profiles, no exact string matching; claim threshold tuned on dev releases of B1 and B3), test split. Rates are per sequence.**

| Method | theta (dev) | P@1 | P@1 95% CI | P@5 | Identification claims | Correct (re-identified) | False matches | Claim precision |
|---|---|---|---|---|---|---|---|---|
| B3 Pseudonymization | 0.15 | 0.42 | [0.333, 0.517] | 0.57 | 0.42 | 0.32 | 0.10 | 0.76 |
| B6 Task-conditioned, no history | 0.15 | 0.02 | [0.000, 0.050] | 0.08 | 0.27 | 0.00 | 0.27 | 0.00 |
| B8 CTI-SAFE | 0.15 | 0.13 | [0.033, 0.250] | 0.28 | 0.12 | 0.02 | 0.10 | 0.14 |
