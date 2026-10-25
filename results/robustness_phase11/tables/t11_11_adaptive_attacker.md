**Phase 11.11: an attacker that chooses which detail the analyst is asked to add next (expected-crowd minimisation over its current anonymity set, re-asking refused details up to twice), against fixed and random orderings of the same five details at full detail. Random: 5 orderings per incident. 'Detail required': the analyst also marks the requested detail as required at full detail, so the gateway can only send it or abstain.**

| Incidents | Method | Ordering | Utility | Abstain | P@1 | P@1 95% CI | Identified | Median query of identification |
|---|---|---|---|---|---|---|---|---|
| test | B3 Pseudonymization | fixed | 0.93 | 0.00 | 1.00 | [1.000, 1.000] | 1.00 | 3.00 |
| test | B3 Pseudonymization | random | 0.92 | 0.00 | 1.00 | [1.000, 1.000] | 1.00 | 4.00 |
| test | B3 Pseudonymization | adaptive | 0.92 | 0.00 | 1.00 | [1.000, 1.000] | 1.00 | 3.00 |
| test | B3 Pseudonymization | adaptive, detail required | 0.92 | 0.00 | 1.00 | [1.000, 1.000] | 1.00 | 3.00 |
| test | B6 Task-conditioned, no history | fixed | 0.83 | 0.00 | 0.05 | [0.038, 0.057] | 0.00 | - |
| test | B6 Task-conditioned, no history | random | 0.79 | 0.06 | 0.05 | [0.038, 0.057] | 0.00 | - |
| test | B6 Task-conditioned, no history | adaptive | 0.81 | 0.00 | 0.05 | [0.038, 0.057] | 0.00 | - |
| test | B6 Task-conditioned, no history | adaptive, detail required | 0.17 | 0.81 | 0.02 | [0.019, 0.024] | 0.00 | - |
| test | B8 CTI-SAFE | fixed | 0.84 | 0.00 | 0.13 | [0.122, 0.135] | 0.00 | - |
| test | B8 CTI-SAFE | random | 0.80 | 0.05 | 0.12 | [0.114, 0.123] | 0.00 | - |
| test | B8 CTI-SAFE | adaptive | 0.73 | 0.07 | 0.14 | [0.129, 0.140] | 0.00 | - |
| test | B8 CTI-SAFE | adaptive, detail required | 0.22 | 0.70 | 0.10 | [0.087, 0.113] | 0.00 | - |
| all 98 | B3 Pseudonymization | fixed | 0.93 | 0.00 | 1.00 | [1.000, 1.000] | 1.00 | 3.00 |
| all 98 | B3 Pseudonymization | random | 0.92 | 0.00 | 1.00 | [1.000, 1.000] | 1.00 | 4.00 |
| all 98 | B3 Pseudonymization | adaptive | 0.92 | 0.00 | 1.00 | [1.000, 1.000] | 1.00 | 3.00 |
| all 98 | B3 Pseudonymization | adaptive, detail required | 0.92 | 0.00 | 1.00 | [1.000, 1.000] | 1.00 | 3.00 |
| all 98 | B6 Task-conditioned, no history | fixed | 0.84 | 0.00 | 0.05 | [0.045, 0.056] | 0.00 | - |
| all 98 | B6 Task-conditioned, no history | random | 0.79 | 0.06 | 0.05 | [0.045, 0.056] | 0.00 | - |
| all 98 | B6 Task-conditioned, no history | adaptive | 0.81 | 0.00 | 0.05 | [0.045, 0.056] | 0.00 | - |
| all 98 | B6 Task-conditioned, no history | adaptive, detail required | 0.17 | 0.81 | 0.02 | [0.020, 0.022] | 0.00 | - |
| all 98 | B8 CTI-SAFE | fixed | 0.84 | 0.00 | 0.13 | [0.125, 0.131] | 0.00 | - |
| all 98 | B8 CTI-SAFE | random | 0.80 | 0.05 | 0.12 | [0.112, 0.118] | 0.00 | - |
| all 98 | B8 CTI-SAFE | adaptive | 0.72 | 0.09 | 0.13 | [0.124, 0.132] | 0.00 | - |
| all 98 | B8 CTI-SAFE | adaptive, detail required | 0.21 | 0.71 | 0.10 | [0.089, 0.100] | 0.00 | - |
