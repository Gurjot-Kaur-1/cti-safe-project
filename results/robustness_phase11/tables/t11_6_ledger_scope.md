**Phase 11.6: longer investigations (30 queries per incident) and cross-incident linkage (3 incidents per victim, 90 queries) with sequence-, incident- and organisation-scoped ledgers (test victims).**

| Method | Ledger scope | Utility | Abstain | P@1, one 30-query investigation | Identified, one investigation | P@1, 3 linked incidents | Identified, 3 linked incidents |
|---|---|---|---|---|---|---|---|
| B3 Pseudonymization | none | 0.92 | 0.00 | 0.98 | 0.97 | 1.00 | 1.00 |
| B6 Task-conditioned, no history | none | 0.76 | 0.13 | 0.05 | 0.00 | 0.25 | 0.00 |
| B8 CTI-SAFE | sequence (paper) | 0.86 | 0.03 | 0.29 | 0.03 | 0.57 | 0.35 |
| B8 CTI-SAFE | incident | 0.85 | 0.03 | 0.13 | 0.00 | 0.20 | 0.05 |
| B8 CTI-SAFE | organisation | 0.85 | 0.03 | 0.12 | 0.00 | 0.13 | 0.00 |
