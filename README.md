# CTI-SAFE: History-Aware Cumulative Disclosure Control for Cloud-Assisted CTI Analysis

Code, benchmark generator and every result of the paper
**"CTI-SAFE: History-Aware Cumulative Disclosure Control for Cloud-Assisted Cyber Threat Intelligence Analysis"**
(under review).

Security analysts paste incident details into cloud LLMs. Removing names and IP addresses is not enough:
across the questions of one investigation, harmless context (sector, country, size, business unit, date)
combines and identifies the victim organisation. CTI-SAFE is a local gateway that remembers which clues it
has already released, prices each candidate version of a new question by the anonymity loss it adds against
public knowledge, and sends the most useful version that keeps the victim among at least
|S₀|^(1−B) organisations (of the modelled anonymity set), or abstains.

![Main result](results/paper_figures/fig5_tradeoff.png)

## Main results (SMAH-CTI test split, seed 13)

| Method | Utility | Attacker P@1 | Victims identified |
|---|---|---|---|
| B3 Pseudonymization (common practice) | 0.917 | 0.392 | 33% |
| B6 Task-aware, no history | 0.764 | 0.027 | 0% |
| B12 CAMP-style cumulative trigger (U at P@1 ≤ 0.02) | 0.803 | ≤ 0.02 | 0% |
| B13 PlanTwin-style additive budget (U at P@1 ≤ 0.02) | 0.827 | ≤ 0.02 | 0% |
| **B8 CTI-SAFE** | **0.864** | 0.076 | **0%** |
| **B8 CTI-SAFE (U at P@1 ≤ 0.02)** | **0.848** | ≤ 0.02 | **0%** |

The ordering holds under 5-fold cross-validation over all 98 incidents, leave-one-sector-out tuning,
12 utility settings, 5 seeds, four other universes and a second corpus (AnnoCTR). Attackers outside the
model (white-box, adaptive, semantic, auxiliary-information), directory errors, cross-incident linkage and
attacks on the ledger are measured in RQ7–RQ9, with every failure case listed; CTI-SAFE is within 0.006 utility
of a hindsight-optimal oracle with the same constraints. See [CHANGELOG.md](CHANGELOG.md) for what changed
in each version.
Every number is in [`results/`](results/).

## Repository layout

```
ctisafe/        the method (19 modules; see METHOD.md for the formulas)
configs/        one YAML file per experiment
tests/          61 tests
run.py          runs one experiment configuration
run_phase11.py  robustness, adaptive/semantic attackers, oracle, failure cases (RQ7-RQ9)
inspect_run.py  query-by-query traces (history impact, Fig. 6)
score_human_eval.py  scores blinded practitioner ratings (Phase 10)
data/           frozen pilot lists; datasets are downloaded into data/raw/ (not included)
traces/         history-impact trace used by Fig. 6
results/        the runs reported in the paper: tables (CSV + Markdown), figures (PNG + plotted values), logs
results/paper_figures/  the paper's figures (PDF, PNG and the values they plot)
scripts/        regenerate the paper figures and the 5-seed table from run folders
```

## 1. Setup

Python 3.12 or 3.13. Windows PowerShell (Linux/macOS: use `source .venv/bin/activate`):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 2. Download the datasets (not redistributed)

```powershell
git clone https://github.com/davidmohaisen/SMAH-CTI.git data/raw/SMAH-CTI
git clone https://github.com/boschresearch/anno-ctr-lrec-coling-2024.git data/raw/AnnoCTR
foreach ($m in "enterprise","ics","mobile") { curl.exe -L -o "data/raw/$m-attack-20.0.json" "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/$m-attack/$m-attack-20.0.json" }
```

SMAH-CTI is CC BY-NC 4.0, AnnoCTR CC BY-SA 4.0. Both are verified by SHA-256 when loaded.

## 3. Reproduce the paper

| Command | Paper | Time |
|---|---|---|
| `python run.py configs/phase9_full.yaml` | Figs. 1, 3–7, Tables 2–4, RQ1–RQ6 | ~6 min |
| `python run.py configs/annoctr_full.yaml` | Table 5 (AnnoCTR) | ~8 min |
| `foreach ($s in 14..17) { python run.py configs/seeds/seed$s.yaml }` | Table 5 (5 seeds) | ~6 min each |
| `python run_phase11.py --run <phase9 run folder>` | Fig. 8, Tables 6–7, RQ7–RQ9, Supplement S8 | ~6 min |
| `python inspect_run.py history-impact` | Fig. 6 trace | ~3 min |
| `python -m pytest` | 61 tests | ~3 min |

Each run writes `experiments/runs/<time>_<name>/` with the configuration, a step-by-step log, every table
and figure, and `decisions.jsonl`. To get the folder names in PowerShell:

```powershell
$p9  = (Get-ChildItem experiments\runs -Directory -Filter "*_phase9_full_*" | Where-Object Name -notlike "*phase11*" | Sort-Object Name | Select-Object -Last 1).FullName
$ann = (Get-ChildItem experiments\runs -Directory -Filter "*_annoctr_full_*" | Sort-Object Name | Select-Object -Last 1).FullName
python run_phase11.py --run $p9
$p11 = (Get-ChildItem experiments\runs -Directory -Filter "*_phase11_*" | Sort-Object Name | Select-Object -Last 1).FullName
```

Same seed, same numbers: compare your tables with `results/`, for example
`Import-Csv "$p9\tables\t9_1_main_comparison.csv" | Format-Table` against
`results/smah_seed13/tables/t9_1_main_comparison.csv` (only the latency columns change).

### Regenerate the paper figures and the 5-seed table

```powershell
python scripts/fig_case_marlowe.py . $p9 results/paper_figures
python scripts/fig_history_impact.py . results/paper_figures
python scripts/make_paper_figures.py . $p9 results/paper_figures $p11
python scripts/aggregate_seeds.py experiments/runs results/seeds
```

`make_paper_figures.py` also works directly on the shipped results, without running anything:
`python scripts/make_paper_figures.py . results/smah_seed13 results/paper_figures results/robustness_phase11`.

## 4. Real-LLM experiments (optional, free models)

The answerer, judge, LLM attacker and LLM redactor run on any OpenAI-compatible API. Free option (Groq):

```powershell
setx GROQ_API_KEY "gsk_..."          # then open a new PowerShell window
python run.py configs/phase10_offline_check.yaml   # checks the code path, no model needed
python run.py configs/phase10_llm_groq.yaml        # real answers, judge, LLM attacker, baselines
```

`configs/phase10_llm_ollama.yaml` (local, free) and `configs/phase10_llm_openai.yaml` are alternatives.
Every request is cached in `experiments/llm_cache/`, so an interrupted run continues where it stopped.
The run writes `human_eval_sheet.csv` (blinded), `human_eval_key.csv` and `human_eval_instructions.txt`;
after two or more CTI practitioners fill the `rating` column:

```powershell
python score_human_eval.py <phase10 run folder> rater1.csv rater2.csv
```

## Results folder

| Folder | Run |
|---|---|
| `results/smah_seed13/` | main evaluation (`configs/phase9_full.yaml`), incl. `decisions.jsonl` |
| `results/annoctr_seed13/` | second corpus (`configs/annoctr_full.yaml`) |
| `results/seeds/` | replications seeds 14–17 and the aggregated 5-seed table (`multiseed.csv`) |
| `results/paper_figures/` | the paper's figures and the exact values they plot |
| `results/robustness_phase11/` | RQ7–RQ9 (`run_phase11.py`): t11_1–t11_9 (v5), t11_10 no-abstention ablation, t11_11 adaptive attacker, t11_12 semantic attacker, t11_13 hindsight oracle, t11_14 failure cases (v6) |

Table and figure names follow the phases in [METHOD.md](METHOD.md): `t9_1_main_comparison`,
`t9_7_matched_privacy`, `t11_1_independent_attackers`, `t11_9_gateway_security`, and so on. Every figure has a
CSV of the exact values it plots.

## Ethics

No real organisation, person or incident is identified: every victim and secret is synthetic and generated
from a seed. The benchmark answer key (`data/private_manifest/`) is created locally by `run.py` and is never
committed. The attackers are evaluation instruments that read only releases and a fictional directory.

## Licence and citation

Code: MIT ([LICENSE](LICENSE)). Datasets keep their own licences. If you use this work, please cite the
paper ([CITATION.cff](CITATION.cff)).
