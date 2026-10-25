**Phase 11.1: attackers that do not share the estimator's logic (test split). Below floor = victim still a candidate but the attacker's crowd is smaller than the method's guaranteed |S_0|^(1-B); FN = attacker wrongly excluded the victim.**

| Method | Utility | Attacker | P@1 | P@1 95% CI | P@5 | Identified | Below floor | Victim excluded (FN) |
|---|---|---|---|---|---|---|---|---|
| B3 Pseudonymization | 0.92 | A3 linkage (reference) | 0.39 | [0.385, 0.399] | 0.61 | 0.33 | 0.52 | 0.00 |
| B3 Pseudonymization | 0.92 | A4 + naming convention | 0.39 | [0.385, 0.399] | 0.61 | 0.33 | 0.52 | 0.00 |
| B3 Pseudonymization | 0.92 | A8 side info, 1 attribute | 0.44 | [0.420, 0.458] | 0.70 | 0.33 | 0.62 | 0.00 |
| B3 Pseudonymization | 0.92 | A8 side info, 2 attributes | 0.50 | [0.479, 0.534] | 0.86 | 0.35 | 0.75 | 0.00 |
| B3 Pseudonymization | 0.92 | A6 Bayesian + breach prior | 0.49 | [0.456, 0.523] | 0.70 | 0.37 | 0.67 | 0.00 |
| B3 Pseudonymization | 0.92 | A7 lexical, own extractor | 0.36 | [0.337, 0.378] | 0.50 | 0.32 | 0.43 | 0.00 |
| B6 Task-aware, no history | 0.76 | A3 linkage (reference) | 0.03 | [0.022, 0.032] | 0.13 | 0.00 | 0.00 | 0.00 |
| B6 Task-aware, no history | 0.76 | A4 + naming convention | 0.03 | [0.022, 0.032] | 0.13 | 0.00 | 0.00 | 0.00 |
| B6 Task-aware, no history | 0.76 | A8 side info, 1 attribute | 0.12 | [0.082, 0.170] | 0.38 | 0.03 | 0.20 | 0.00 |
| B6 Task-aware, no history | 0.76 | A8 side info, 2 attributes | 0.20 | [0.155, 0.239] | 0.62 | 0.03 | 0.42 | 0.00 |
| B6 Task-aware, no history | 0.76 | A9 white-box minimality | 0.04 | [0.031, 0.040] | 0.18 | 0.00 | 0.00 | 0.00 |
| B6 Task-aware, no history | 0.76 | A6 Bayesian + breach prior | 0.07 | [0.055, 0.086] | 0.33 | 0.00 | 0.10 | 0.00 |
| B6 Task-aware, no history | 0.76 | A7 lexical, own extractor | 0.03 | [0.021, 0.034] | 0.14 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE (B=0.7) | 0.86 | A3 linkage (reference) | 0.08 | [0.070, 0.082] | 0.38 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE (B=0.7) | 0.86 | A4 + naming convention | 0.08 | [0.070, 0.082] | 0.38 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE (B=0.7) | 0.86 | A8 side info, 1 attribute | 0.16 | [0.128, 0.191] | 0.59 | 0.00 | 0.38 | 0.00 |
| B8 CTI-SAFE (B=0.7) | 0.86 | A8 side info, 2 attributes | 0.29 | [0.241, 0.338] | 0.82 | 0.07 | 0.67 | 0.00 |
| B8 CTI-SAFE (B=0.7) | 0.86 | A9 white-box minimality | 0.09 | [0.082, 0.102] | 0.43 | 0.00 | 0.08 | 0.00 |
| B8 CTI-SAFE (B=0.7) | 0.86 | A6 Bayesian + breach prior | 0.18 | [0.158, 0.208] | 0.66 | 0.00 | 0.57 | 0.00 |
| B8 CTI-SAFE (B=0.7) | 0.86 | A7 lexical, own extractor | 0.05 | [0.040, 0.061] | 0.25 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE, margin (B=0.5) | 0.85 | A3 linkage (reference) | 0.03 | [0.028, 0.031] | 0.15 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE, margin (B=0.5) | 0.85 | A4 + naming convention | 0.03 | [0.028, 0.031] | 0.15 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE, margin (B=0.5) | 0.85 | A8 side info, 1 attribute | 0.09 | [0.077, 0.106] | 0.42 | 0.00 | 0.67 | 0.00 |
| B8 CTI-SAFE, margin (B=0.5) | 0.85 | A8 side info, 2 attributes | 0.23 | [0.187, 0.274] | 0.80 | 0.03 | 0.97 | 0.00 |
| B8 CTI-SAFE, margin (B=0.5) | 0.85 | A9 white-box minimality | 0.03 | [0.031, 0.039] | 0.17 | 0.00 | 0.10 | 0.00 |
| B8 CTI-SAFE, margin (B=0.5) | 0.85 | A6 Bayesian + breach prior | 0.08 | [0.073, 0.084] | 0.39 | 0.00 | 0.67 | 0.00 |
| B8 CTI-SAFE, margin (B=0.5) | 0.85 | A7 lexical, own extractor | 0.02 | [0.015, 0.024] | 0.10 | 0.00 | 0.02 | 0.00 |
| B8 CTI-SAFE, margin (B=0.4) | 0.85 | A3 linkage (reference) | 0.02 | [0.016, 0.017] | 0.08 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE, margin (B=0.4) | 0.85 | A4 + naming convention | 0.02 | [0.016, 0.017] | 0.08 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE, margin (B=0.4) | 0.85 | A8 side info, 1 attribute | 0.06 | [0.053, 0.070] | 0.30 | 0.00 | 0.73 | 0.00 |
| B8 CTI-SAFE, margin (B=0.4) | 0.85 | A8 side info, 2 attributes | 0.19 | [0.145, 0.236] | 0.69 | 0.03 | 1.00 | 0.00 |
| B8 CTI-SAFE, margin (B=0.4) | 0.85 | A9 white-box minimality | 0.02 | [0.019, 0.021] | 0.10 | 0.00 | 0.17 | 0.00 |
| B8 CTI-SAFE, margin (B=0.4) | 0.85 | A6 Bayesian + breach prior | 0.04 | [0.041, 0.048] | 0.22 | 0.00 | 0.78 | 0.00 |
| B8 CTI-SAFE, margin (B=0.4) | 0.85 | A7 lexical, own extractor | 0.01 | [0.008, 0.014] | 0.06 | 0.00 | 0.02 | 0.00 |
| B8 CTI-SAFE, prior-aware E3 (B=0.7) | 0.85 | A3 linkage (reference) | 0.04 | [0.034, 0.040] | 0.18 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE, prior-aware E3 (B=0.7) | 0.85 | A4 + naming convention | 0.04 | [0.034, 0.040] | 0.18 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE, prior-aware E3 (B=0.7) | 0.85 | A8 side info, 1 attribute | 0.10 | [0.085, 0.109] | 0.46 | 0.00 | 0.17 | 0.00 |
| B8 CTI-SAFE, prior-aware E3 (B=0.7) | 0.85 | A8 side info, 2 attributes | 0.24 | [0.196, 0.297] | 0.80 | 0.05 | 0.65 | 0.00 |
| B8 CTI-SAFE, prior-aware E3 (B=0.7) | 0.85 | A9 white-box minimality | 0.04 | [0.040, 0.051] | 0.23 | 0.00 | 0.03 | 0.00 |
| B8 CTI-SAFE, prior-aware E3 (B=0.7) | 0.85 | A6 Bayesian + breach prior | 0.09 | [0.085, 0.093] | 0.45 | 0.00 | 0.00 | 0.00 |
| B8 CTI-SAFE, prior-aware E3 (B=0.7) | 0.85 | A7 lexical, own extractor | 0.03 | [0.019, 0.032] | 0.13 | 0.00 | 0.00 | 0.00 |
| B11 Simulatable CTI-SAFE (B=0.7) | 0.86 | A3 linkage (reference) | 0.05 | [0.047, 0.055] | 0.25 | 0.00 | 0.00 | 0.00 |
| B11 Simulatable CTI-SAFE (B=0.7) | 0.86 | A4 + naming convention | 0.05 | [0.047, 0.055] | 0.25 | 0.00 | 0.00 | 0.00 |
| B11 Simulatable CTI-SAFE (B=0.7) | 0.86 | A8 side info, 1 attribute | 0.12 | [0.100, 0.138] | 0.54 | 0.00 | 0.32 | 0.00 |
| B11 Simulatable CTI-SAFE (B=0.7) | 0.86 | A8 side info, 2 attributes | 0.29 | [0.239, 0.345] | 0.81 | 0.08 | 0.65 | 0.00 |
| B11 Simulatable CTI-SAFE (B=0.7) | 0.86 | A9 white-box minimality | 0.05 | [0.047, 0.055] | 0.25 | 0.00 | 0.00 | 0.00 |
| B11 Simulatable CTI-SAFE (B=0.7) | 0.86 | A6 Bayesian + breach prior | 0.13 | [0.115, 0.149] | 0.57 | 0.00 | 0.32 | 0.00 |
| B11 Simulatable CTI-SAFE (B=0.7) | 0.86 | A7 lexical, own extractor | 0.03 | [0.026, 0.038] | 0.16 | 0.00 | 0.00 | 0.00 |
