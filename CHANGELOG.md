# Changelog

## v6 (2026-10-25) — strong attackers, oracle bound, failure analysis

New experiments (all in `run_phase11.py`, tables in `results/robustness_phase11/tables/`).
None of the earlier results changed: every v5 table is reproduced unchanged (only timing columns differ).

| Table | New experiment | Main result (SMAH-CTI test, seed 13, B = 0.7) |
|---|---|---|
| `t11_10_no_abstention` | Ablation of abstention: same budget, candidates, utility and estimator; when nothing is feasible, (a) abstain, (b) send the most private candidate, (c) send the most useful candidate (may exceed the budget) | (b) is identical to abstaining (U 0.864, P@1 0.076); (c) raises U to 0.910 but P@1 to 0.366 and identifies 33% of victims |
| `t11_11_adaptive_attacker` | Attacker that chooses the analyst's next requested detail from the gateway's previous outputs and refusals, vs fixed and random orders; detail optional or required | CTI-SAFE: adaptive P@1 0.135 vs fixed 0.129, no victim identified; when the detail is required the gateway abstains on 70% of steered questions (P@1 0.100, U 0.217). Pseudonymization: all victims identified (median: 3rd question) |
| `t11_12_semantic_attacker` | Similarity-based attacker (character n-gram TF-IDF, no exact string matching), claim threshold tuned on dev only; correct and false claims | CTI-SAFE: P@1 0.133, 7 claims on 60 investigations, 1 correct (false matches 10%) |
| `t11_13_oracle`, `t11_13b_...` | Hindsight-optimal oracle with the same candidates, estimator, budget, hard rule and U_min (upper bound, not deployable) | Oracle U 0.870 vs CTI-SAFE 0.864 (gap 0.006 [0.005, 0.008]) |
| `t11_14_failure_cases` | Every test investigation where an outside-the-model attacker beats the floor or identifies the victim | 45 of 60 investigations below the floor for at least one such attacker; 5 identifications (4 by two outside attributes, 1 semantic) |
| `f11_2_adaptive_attacker` | Attacker success after each question per ordering | |

Code
- `ctisafe/robustness.py`: experiments 11.10–11.14; `run_stream(fallback=...)`; adaptive attacker
  (`make_query`, `expected_crowd`, `adaptive_choice`, `attack_sequence`); `SemanticAttacker`;
  `oracle_sequence`; failure analysis.
- `ctisafe/controller.py`: the controller fails closed (abstains) when the ledger does not verify.
- `tests/test_security.py`: 5 new tests (fail-closed controller, oracle respects the budget and bounds the
  online controller, most-private fallback keeps the budget, adaptive attacker cannot push CTI-SAFE below
  the floor, semantic matching of inflected wording). 61 tests in total.
- `run_phase11.py`: new parts `noabstain adaptive semantic oracle failures`.

Documentation
- `METHOD.md` §14.1 (new experiments) and §14.2 (ledger scope, sessions/users/incidents, persistence,
  reset policy, failure behaviour, and what the ledger does not guarantee).
- The ± in the 5-seed table is the standard deviation of the five per-seed values, not a confidence interval.

Not yet done (outstanding, not reported as results)
- Real cloud-LLM answer quality (`configs/phase10_llm_groq.yaml`) and practitioner ratings.
- Presidio baseline (needs `presidio-analyzer`, `presidio-anonymizer`, spaCy `en_core_web_lg`).
  The offline stand-in run only checks the code path; its numbers are not results.

## v5

Robustness experiments 11.1–11.9 (attackers outside the model, directory errors, CAMP- and PlanTwin-style
baselines, simulatable mode, utility sensitivity, task completion, ledger scope, cross-validation, other
universes, gateway security), hardened ledger, human-evaluation kit.
