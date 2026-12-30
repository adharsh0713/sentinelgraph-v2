# Phase 4 completion report — baseline experiments

Overall verdict: **PARTIAL**. Historical telemetry contains ranking
signal for APT future presence beyond a traffic heuristic on the
primary validation population, but campaign-specific identifiability
fails, calibration collapses under prevalence shift, half the
validation period is trivially all-positive, and packet value is
untestable. A world-model experiment is **not yet justified**; the
target/input formulation must be resolved first (separate review).

Machine-readable results: `reports/v2/phase4_results.json`
(reproduce: `python scripts/run_phase4.py --data-dir <unraveled>`,
~14 min; preregistration `docs/v2/phase4_experiment_preregistration.md`
frozen before training). Sealed partition untouched throughout;
it remains audit-exposed, not unseen. No onset/early-warning claim.

## Populations (recomputed, match Phase 3 exactly)

| Population | Origins | Prevalence |
|---|---:|---:|
| Development APT (train) | 34,873 | 0.248 |
| Validation APT (primary) | 11,552 | 0.739 |
| Validation AA (diagnostic) | 253 | 0.091 |

The prevalence shift (0.248 → 0.739) is temporal distribution shift,
not a sampling artefact: validation blocks 2–3 (of 4 chronological
quarters) are **100% positive** — APT presence in every origin's next
hour for ~4 days. AP values must be read against prevalence 0.739,
and half the validation AP mass is trivially saturated.

## Primary results — validation APT (AP; prevalence reference 0.739)

| Model | AP | ROC-AUC | P/R/F1 @0.5 | Brier |
|---|---:|---:|---|---:|
| Oracle persistence (current) | 0.987 | 0.978 | 0.999/0.957/0.978 | 0.032 |
| Oracle persistence (recent15) | 0.956 | 0.967 | 0.991/0.958/0.974 | 0.038 |
| Traffic heuristic (non-oracle) | 0.824 | 0.680 | — (uncalibrated score) | — |
| LogReg current-window | 0.804 | 0.649 | 0.761/0.070/0.129 | 0.448 |
| LogReg history-summary | 0.660 | 0.250 | 0.778/0.102/0.181 | 0.648 |
| HistGB history-summary | **0.873** | 0.735 | 0.889/0.115/0.203 | 0.580 |

- Preregistered margin: HistGB beats heuristic by **+0.048 AP**,
  exceeding the +0.02 screening margin. On AP alone the margin is met.
- But threshold behaviour is poor: recall 0.115 at 0.5 and Brier
  0.580 — scores trained at 0.248 prevalence are badly miscalibrated
  at 0.739. Ranking signal ≠ usable alarm probabilities.
- History-summary logistic regression **inverts** on validation
  (ROC-AUC 0.250 vs 0.894 development): a clear negative result
  showing history summaries learned development-period activity
  patterns that reverse under shift. Current-window logistic is
  more stable but below the heuristic.
- Oracle persistence (0.987) dwarfs every telemetry model: most of
  the apparent predictability is ground-truth campaign-state
  continuation, which is not an operational input. This is the
  central caution against reading AP 0.873 as forecasting ability.
- Development (in-sample) HistGB AP 0.996 vs validation 0.873
  confirms substantial temporal overfit/shift.

## Temporal blocks (validation APT quarters)

| Block | Prevalence | Heuristic AP | HistGB AP | LogReg-current AP |
|---|---:|---:|---:|---:|
| 1 | 0.170 | 0.430 | 0.573 | 0.407 |
| 2 | 1.000 | 1.000 | 1.000 | 1.000 |
| 3 | 1.000 | 1.000 | 1.000 | 1.000 |
| 4 | 0.785 | 0.984 | 0.919 | 0.990 |

The only block resembling development prevalence (block 1, 0.170)
is where HistGB's advantage is real (+0.143 over heuristic). In
block 4 HistGB underperforms the heuristic. Robustness is mixed,
not uniform.

## AA diagnostic (253 origins, prevalence 0.091; never pooled)

AP: oracle current 0.998, oracle recent15 1.000, LogReg-current
0.765, HistGB 0.292, LogReg-history 0.188, heuristic 0.168.
Identical inputs carry conflicting APT/AA labels at 230/253 shared
origins (see identifiability audit), so these numbers diagnose
formulation failure, not generalisation. Not used for selection.

## A3 sensitivity (same models, A3 subset, no refitting)

Validation APT A3 AP: HistGB 0.697, LogReg-history 0.559,
LogReg-current 0.506, heuristic 0.492, oracle persistence 0.058
(by construction A3 origins have no recent presence; prevalence
0.058). Return-after-gap ranking signal exists for HistGB but this
is sensitivity evidence only, never onset/early-warning. AA A3 has
170 origins and zero positives — unevaluable, reported as such.

## Modality

Sampled PCAP (net1013x, 2021-06-24/25) lies entirely in validation:
development packet coverage is **zero**, so no packet model can be
trained. Common-support validation APT origins: 1,398, all in the
all-positive period, so AP comparison there is trivial/undefined.
Packet modality verdict: **PARTIAL/untestable** for learned value.
No packet claim is generalised beyond the sampled capture.

## Coverage

Empty current window at origin: development 6.6%, validation APT
5.9%, validation AA 0%. Missing means are explicit with indicators;
imputation is development-fitted median only.

## Gate verdicts

| Gate | Verdict |
|---|---|
| Target-input identifiability | **FAIL** as deployable campaign-specific prediction (230/253 conflicts); coherent only as APT-conditional ranking |
| Feature causality | PASS (completion-window assignment; Phase 2 first-seen aggregation rejected for prediction) |
| Feature coverage | PASS |
| Persistence (oracle reference) | PASS, labelled oracle |
| Operational heuristic | PASS (implemented/evaluated; uncalibrated) |
| Logistic baselines | PARTIAL (current stable-ish; history inverts under shift) |
| Nonlinear baseline | PARTIAL (margin met on AP; calibration/recall poor; block-mixed) |
| Temporal robustness | PARTIAL |
| Modality | PARTIAL/untestable |
| Leakage | PASS (no label/identity/future/sealed leakage found) |
| Reproducibility | PASS (config/inventory hashes in results manifest) |
| CI | see PR checks |
| **Overall** | **PARTIAL** |

## Is a world-model experiment justified?

**Not yet.** The binding constraint is formulation, not model
capacity: (1) campaign-specific labels are not identifiable from
label-blind global input; (2) oracle persistence explains most
signal, so a world model could easily learn activity continuation
and look like forecasting; (3) calibration under prevalence shift
is unaddressed. Recommended next step is a review decision on
target/input formulation (e.g. global future presence as a new,
separately approved target, or a legitimately observable
conditioning signal), not Phase 5 architecture work. Negative
results above are preserved deliberately.
