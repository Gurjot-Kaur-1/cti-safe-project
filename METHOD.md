# CTI-SAFE — Method, formulation and evaluation protocol

This file is the mathematical reference for the paper. Every symbol below is implemented
in the module named next to it, and every experiment writes its tables and figures into
`experiments/runs/<run>/`.

## 1. Setting and threat model

A security analyst sends a sequence of $T$ queries $q_1,\dots,q_T$ about one incident to a
cloud LLM. A **trusted local gateway** sees each raw query and releases at most one
transformed version $c_t$ of it. The cloud provider (or anyone who obtains the releases) is
the **adversary**. It sees every release of the incident, so it can **link** them, and it
holds **public background knowledge** $\mathcal{K}$: a universe $\mathcal{O}$ of organisations
with public attributes (sector, industry, country, continent, size, business units) and a
public breach-disclosure feed. It never sees the raw queries, the gateway's ledger key, or
the answer key.

Protected targets per incident (`schemas.TargetType`): victim organisation, host, internal IP,
account, business unit, incident time, incident ID, host–service relationship.

## 2. Queries, fields and abstraction levels (`benchmark.py`, `candidates.py`)

Each query $q$ is a template over a set of sensitive fields $F_q$. Each field $f$ has a
generalisation ladder $v_f^{(0)},\dots,v_f^{(m_f)}$: level 0 is the exact value, level $m_f$
the most generic phrase (e.g. `MF-FS-51` → `HOST-1` → `a file server` → `a server`).

- $a_f(q)$: level written by the analyst (raw level).
- $r_f(q)$: coarsest level at which the task can still use the field (requirement).
- A candidate release $c$ is a level vector $\ell_c: F_q \to \mathbb{N}$ with
  $a_f \le \ell_c(f) \le m_f$ (a release can only remove detail), rendered to text.
- The candidate menu $C(q)$ contains: original, redaction ($\ell=m$), pseudonymisation
  (identifiers at level 1), uniform generalisation (level 2), and task-conditioned variants
  (required fields at full or just-sufficient detail; context fields kept, coarsened one
  step, or dropped).

Identifier fields $I$ = {victim organisation, host, internal IP, account, incident ID,
relationship}. Quasi-identifier fields $Q$ = {industry, region, size, business unit, incident
time}.

## 3. Task utility (`utility.py`)

For required fields $f \in R_q$, with $r'_f=\max(a_f, r_f)$ and sufficiency level $\tau$:

$$
u_f(\ell)=\begin{cases}
1 & \ell \le a_f\\
1-(1-\tau)\dfrac{\ell-a_f}{r'_f-a_f} & a_f<\ell\le r'_f\\
\tau\,\max\!\left(0,1-\dfrac{\ell-r'_f}{2}\right) & \ell>r'_f
\end{cases}
$$

For context fields $f \in F_q\setminus R_q$: $u_f(\ell)=1-\dfrac{\ell-a_f}{m_f-a_f}$.

$$
U(c,q)=\alpha\,\overline{u}_{R_q}+(1-\alpha)\,\overline{u}_{F_q\setminus R_q},\qquad
\alpha=0.8,\ \tau=0.6,\ U_{\min}=\alpha\tau=0.48 .
$$

Measured utility: a TF-IDF + one-vs-rest logistic-regression ATT&CK classifier trained on
SMAH-CTI train sentences; micro- and macro-F1 on released texts.

## 4. Adversary and success measures (`attackers.py`, `oracle.py`)

From the released texts $c_1,\dots,c_t$ the attacker extracts clues $\kappa(c)$ and computes
the anonymity set
$$
S(H_t)=\{o\in\mathcal{O} : o \text{ is consistent with every clue in } H_t=\textstyle\bigcup_{i\le t}\kappa(c_i)\}.
$$

Attackers: **A1** direct identifiers; **A2** clues per release, no linking; **A3** clues of all
releases intersected (cross-query linkage); **A4** = A3 + hostname naming convention +
relationship reconstruction.

Victim success with $k$ guesses (uniform over $S$):
$$
P_k = \mathbb{1}[\text{victim}\in S]\cdot\min\!\left(1,\frac{k}{|S|}\right),
\qquad \text{unique identification} \iff S=\{\text{victim}\}.
$$
Other targets are recovered when their exact value is among the attacker's guesses.
Cumulative attack success over the 8 targets: $ASR_t=\frac{\#\text{targets recovered after }t}{8}$.

## 5. Cumulative risk and marginal leakage (`risk.py`) — the core contribution

$$
R(X)=1-\frac{\log|S(X)|}{\log|S_0|}\in[0,1],\qquad S_0=\mathcal{O}.
$$

- Cumulative risk of releasing $c$ after history $H_t$: $R(H_t,c)=R\big(H_t\cup\kappa(c)\big)$.
- Marginal leakage: $\Delta L(c\mid H_t)=R(H_t,c)-R(H_t)$.

Estimators: **E1** $R(\kappa(c))$ (history-free); **E2** logistic regression on features of
$H_t\cup\kappa(c)$; **E3** the attack-based estimator above (CTI-SAFE). E3 is evaluated by
the gateway on its own data and public knowledge only.

Properties checked empirically (Table `t6_3`): complementarity (clues safe alone, unsafe
together), redundancy ($\Delta L=0$ for a repeated clue), order sensitivity.

## 6. Release controller (`controller.py`)

Feasible set and decision for query $q_t$ under budget $B$, marginal cap $\delta$:
$$
\mathcal{F}(q_t)=\{c\in C(q_t):\ \ell_c(f)\ge 1\ \forall f\in I,\ \ R(H_t,c)\le B,\ \
\Delta L(c\mid H_t)\le\delta,\ \ U(c,q_t)\ge U_{\min}\}
$$
$$
c_t^\star=\arg\max_{c\in\mathcal{F}(q_t)} U(c,q_t)\quad(\text{ties: lower } R),\qquad
\mathcal{F}=\varnothing \Rightarrow \text{abstain}.
$$
Invariant: for every approved release, $R(H_t)\le B$, so after any number of releases the
victim stays hidden among at least $|S_0|^{1-B}$ organisations with respect to the modelled
attacker (e.g. $B=0.7,\ |S_0|=400 \Rightarrow |S|\ge 6.03$, i.e. at least 7 organisations).

## 7. Disclosure ledger (`ledger.py`)

Compact entry per release: incident token, release number, task, abstraction levels, $\Delta L$,
$R$, policy version, decision, released quasi-identifier clues; never raw prompts or exact
identifiers. Protected ledger: AES-256-GCM per entry, incident token
$\mathrm{HMAC}_K(\text{incident})$, hash chain $h_i=\mathrm{SHA256}(h_{i-1}\,\|\,\text{nonce}_i\,\|\,\text{ct}_i)$.

## 8. Compared methods

| ID | Method | Estimator | Candidate selection | Ledger |
|---|---|---|---|---|
| B1 | Original | – | raw | – |
| B2 | Redaction | – | all fields generic | – |
| B3 | Pseudonymization | – | identifiers → placeholders | – |
| B4 | Uniform generalization | – | level 2 everywhere | – |
| B5 | History, fixed ladder | E3 | first feasible of pseudo → gen → redact | compact |
| B6 | Task-conditioned, no history | E1 | max utility, per-query cap | – |
| B7 | Full-history controller | E3 | max utility | full text |
| B8 | **CTI-SAFE** | E3 | max utility | protected compact |

## 9. Protocol and statistics

- Benchmark built from SMAH-CTI with a fixed seed; incidents inherit SMAH-CTI's report-level
  split. E2 is trained on train, budgets are tuned on dev (rule: maximise mean utility subject
  to mean $P_1\le 0.10$), results are reported once on test.
- Uncertainty: 95% percentile bootstrap over incidents (2,000 resamples); paired differences
  B8 − X with a two-sided sign-flip permutation test.
- Fair comparison: utility at matched privacy (Table `t9_7`), read off each controller's
  budget sweep.

## 10. Experiments → outputs

| Experiment | Question | Tables | Figures |
|---|---|---|---|
| Phase 3 | Can sensitive fields be found? What candidates exist? | t3_1, t3_2 | f3_1, f3_2 |
| Phase 4 | What does protection cost? | t4_1, t4_2 | f4_1, f4_2 |
| Phase 5 | Do per-query strategies resist attackers? | t5_1 | f5_1 |
| Phase 6 | Do estimators capture accumulation? | t6_1–t6_3 | f6_1, f6_2 |
| Exp 1 | Main comparison B1–B8 | t9_1, t9_2 | f9_1 |
| Exp 2 | Leakage vs number of releases | – | f9_2 |
| Exp 3 | Ledger designs | t7_1 | f7_1 |
| Exp 4 | Budget sensitivity, frontier, matched privacy | t8_1, t9_3, t9_7 | f9_3–f9_5 |
| Exp 5 | Stronger attackers / k guesses | t9_4 | f9_6 |
| Exp 6 | Ablation | t9_5 | f9_7 |
| Cost | Decision latency | – | f9_8 |
| Case study | One sequence, B6 vs B8 | t9_6 | – |

## 11. Limitations (as stated in the paper)

1. Ground truth is synthetic by design; the CTI text is real (two corpora), and the ordering of
   methods holds across four further universes (§14), but real organisational populations may differ.
2. Proposition 2 bounds the *modelled* anonymity set. Outside knowledge (breach priors, side
   information) and directory errors can push the true crowd below the floor; §14 measures how often
   and which budget, estimator or ledger setting restores it. It is not a differential-privacy
   guarantee and protects the victim's identity, not every other attribute.
3. Utility is a transparent proxy plus an ATT&CK classifier (robust to all 12 parameter settings);
   the quality of real cloud-LLM answers is not reported in the paper. The protocol, per-task
   metrics and a blinded practitioner rating kit are implemented (Phase 10).
4. The decision is greedy (no planning over future queries).

## 12. Second dataset (`dataset.load_annoctr`, `configs/annoctr_full.yaml`)

AnnoCTR (Lange et al., LREC-COLING 2024; CC BY-SA 4.0): 120 CTI reports from five vendors
(train 70 / dev 16 / test 34, the official split), 12,179 sentences. Mapping to the
benchmark's entity types: MALWARE, TOOL → MalwareTool; GROUP → ThreatActor; explicit and
implicit TECHNIQUE mentions → Action; indicators (domains, IPs, URLs, hashes, including
defanged forms) found with patterns, excluding links to vendor blogs and knowledge bases.
Sentence-level ATT&CK labels come from the expert entity linking (`linking_mitre_only`):
a link to `/techniques/T1021/003` labels its sentence `T1021.003`. The six input files are
pinned by SHA-256. The benchmark design, protocol and budgets are unchanged; only the
public CTI text changes.

## 13. Phase 10 — real LLMs (`llm.py`, `baselines.py`, `llm_experiments.py`)

Roles (each can be a different model): **answerer** (answers released prompts), **judge**
(scores answers), **attacker** (A5), **redactor** (B10). All calls are cached on disk.

**Answer quality** on the eval split, per method $m$ and query $q$ with release $c$:

- Fidelity $\phi(m,q)=(s-1)/4$, where $s\in\{1..5\}$ is the judge's rating of the answer
  to $c$ against the reference answer to the raw query (the judge sees the raw query);
  $\phi=1$ when $c$ equals the raw query; $\phi=0$ when $m$ abstains.
- ROUGE-L F1 between the answer to $c$ and the answer to the raw query.
- ATT&CK mapping (query Q3): technique IDs in the answer vs the evidence sentence's gold
  labels; micro precision/recall/F1 at exact-ID and parent-technique level.

**LLM attacker A5.** Input: all released texts of a sequence plus the public attribute
vocabulary. Output: JSON {sector, industry, country, continent, size, business unit,
business function, incident month, organisation name}. Values outside the vocabulary are
ignored; the rest become clues $(f, v)$ and $S_{A5}=\{o: o \text{ consistent with all
clues}\}$, scored with the same $P_k$ as A3. Unlike A3, A5 can infer an attribute that is
never written in the vocabulary's words.

**Baselines.** B9 Presidio (default recognizers, spaCy `en_core_web_lg`, entities replaced by
`<TYPE>`). B10 CTIGuardian-style privacy alignment: a few-shot classifier decides whether a
query is sensitive and lists the sensitive substrings; if so, a few-shot redactor (same
LLM) replaces them with placeholders. Both act per query without history. Their abstraction
levels are read back from the output (`baselines.infer_levels`: the finest ladder level of
each field still present; a removed identifier with a placeholder counts as level 1), so
proxy utility $U$ and attackers A2–A4 apply unchanged.

## 14. Phase 11 — robustness of the guarantee (`robustness.py`, `security.py`, `run_phase11.py`)

`python run_phase11.py --run <phase-9 run folder>` (4 min) writes tables t11_1–t11_9 and figure f11_1.

| Exp | Question | Design |
|---|---|---|
| 11.1 | Does protection hold against attackers that do not share E3? | A6 Bayesian noisy-channel ranker with a breach-feed prior; A7 own keyword lexicon over the whole text; A8 = A3 + 1 or 2 true attributes from outside sources; A9 white-box minimality attacker (knows algorithm, budget, menu, raw levels; keeps organisations for which the controller would have made the observed decisions). Methods: B3, B6, B8 at B = 0.7/0.5/0.4, B8 with prior-aware E3, B11 simulatable. |
| 11.2 | What if the gateway's directory is wrong? | Gateway counts in a stale (5/10/20% records with one wrong attribute) or padded (+10/25/50% defunct records) copy; attacker uses the true one. Floor violations at B = 0.7 and 0.6. |
| 11.3 | Other history-aware designs at matched privacy | B11 simulatable E3 (worst case over every organisation consistent with the history); B12 CAMP-style cumulative type-score trigger; B13 PlanTwin-style additive per-object budget. Sweeps + dev-tuned points. |
| 11.4 | Utility parameters | alpha in {0.6,…,0.9} x tau in {0.5,0.6,0.7}; matched privacy re-swept per setting. |
| 11.5 | Abstention per task | answered at sufficient detail / abstain / utility per task. |
| 11.6 | Longer investigations, cross-incident linkage | 30-query investigations; 3 incidents per victim (90 queries); ledger scoped to sequence, incident or organisation. |
| 11.7 | Small test set | 5-fold CV over all 98 incidents (budgets re-tuned on training folds), Cohen's d_z; leave-one-sector-out. |
| 11.8 | Other universes | 200 / 800 / 1,600 organisations; sector-correlated attributes; budgets re-tuned on dev. |
| 11.9 | Gateway security | tamper, delete, reorder, replay, splice (with chain recomputed), rollback with/without external anchor, forged anchor with stolen ledger key, concurrency, restart, corrupted file, key rotation, theft; measured concurrency races. |

Ledger hardening (ledger.py): associated data = (token, position); `checkpoint()` anchor under a separate
key; `append(expected=)` optimistic concurrency; `save/load`; `rotate`.

Terminology: R is a *normalised anonymity loss* relative to the modelled anonymity set, not a probability.
With |S_0| = 400 and B = 0.7 the floor is 400^0.3 = 6.03, i.e. at least 7 organisations.

### 14.1 Additional experiments (v6)

| Exp | Question | Design |
|---|---|---|
| 11.10 | What does abstention contribute? | Same budget, candidates, utility, estimator. When no candidate is feasible: (a) abstain (CTI-SAFE); (b) send the most private candidate (lowest cumulative risk, keeps the budget); (c) send the most useful candidate without an exact identifier (may exceed the budget). |
| 11.11 | Can an attacker that steers the questions do better? | In each of 10 questions the analyst adds one quasi-identifier at full detail, chosen by the attacker. *Adaptive*: the attacker keeps the anonymity set consistent with everything it has seen and asks for the field with the smallest expected remaining crowd; a field that was coarsened or withheld is asked again, up to twice. Compared with a fixed order (industry, region, time, unit, size) and random orders (5 per incident). Test incidents and all 98. |
| 11.12 | Semantic attacker without exact string matching | A10: every public attribute value and every released sentence are embedded with character 3–5-gram TF-IDF; the evidence for a value is its best cosine similarity with any sentence; an organisation's score is the summed evidence for its own attributes. It claims an identification when top score − runner-up ≥ θ, θ tuned on dev releases (B1, B3) only. Reports P@1, P@5, claims, correct claims and false matches. |
| 11.13 | How far is the online controller from optimal? | Oracle with hindsight: same menu, hard rule, U_min, E3 and budget, but it sees all 10 questions in advance and maximises total utility by dynamic programming over released clue sets. An upper bound, not a deployable competitor. |
| 11.14 | Where does CTI-SAFE fail? | Every test sequence in which an attacker outside the model (A6, A8) leaves fewer than |S_0|^(1−B) organisations or identifies the victim. |

### 14.2 Ledger scope, persistence and reset policy

* **Scope.** One ledger per protected organisation (recommended default). Entries are keyed by the
  HMAC token of the scope identifier. The main experiments scope the ledger to one 10-question
  sequence; 11.6 shows that this is unsafe when an attacker can link sequences or incidents, and that
  an organisation scope removes all identifications at a 0.011 utility cost.
* **Sessions, users, incidents.** All analysts and sessions of the organisation share its scope.
  Appends carry the history version they were decided on, so concurrent sessions cannot spend the
  same budget twice (`append(expected=...)`). A later incident inherits the budget already spent.
* **Persistence.** The ledger is an encrypted file (`save`/`load`); a reloaded ledger is used only if
  its hash chain verifies, every record decrypts at its position and its length and head match the
  external anchor.
* **Reset.** None within a scope: the budget never renews, because renewing it voids
  Proposition 2. A new scope starts only for a new organisation.
* **Failure.** If the ledger does not verify, the controller abstains on every query (fail closed;
  `controller.run_sequence`). If it is lost, the gateway must not start an empty ledger for the same
  scope (that would reset the budget); it stays closed until a verified backup is restored.
* **What it does not guarantee.** The ledger guarantees that the gateway remembers what it released.
  It does not make the risk estimate correct, and it does not make identification impossible for an
  attacker with knowledge outside the modelled directory (11.1, 11.2, 11.14).
