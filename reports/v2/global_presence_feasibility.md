# Global future-presence (G1) feasibility (Phase 5)

Preregistration: `docs/v2/phase5_formulation_preregistration.md`
(frozen 2026-12-30 before any G1 statistic). Machine-readable summary:
`reports/v2/phase5_g1_summary.json` (reproduce:
`python scripts/run_phase5.py --data-dir <unraveled>`, ~13 min).
Development and validation only; sealed-period records discarded by
timestamp before any use; sealed partition untouched, audit-exposed,
not unseen. No learned model trained. G1 is a candidate, not an
approved replacement for A1, and makes no onset/early-warning claim:
the dataset begins with APT already active.

## Construction

One sample per unique eligible global origin, same Delta=60 s,
L=60, H=60, epoch-aligned half-open windows, Phase 3 boundaries,
causal completion-window features and collision exclusions (12
boundary-purge records excluded). Campaign identity is audit-sidecar
only; Signature never selects input records. Eligibility requires
first global presence already observed (83 pre-observation origins
excluded, no onset origins) and complete support inside one
partition (120 boundary-crossing origins purged).

The 7 known-malicious unknown-Signature flows have malicious status
established by the audited label tuple (Establish Foothold), so
primary G1 includes them; 6 fall pre-sealed (validation), 1 sealed
(discarded, not inspected). Sensitivity excluding them produces
**identical eligible samples** (same SHA-256 `8dc2f78e…`): their
presence windows never change any eligible origin's future label,
because APT presence already covers those horizons.

## Headline finding: G1 ≡ APT-A1 numerically on dev/validation

| Population | G1 origins | Positives | Prevalence | APT-A1 (Phase 3/4) |
|---|---:|---:|---:|---|
| Development | 34,873 | 8,648 | 0.248 | 34,873 / 0.248 |
| Validation | 11,552 | 8,532 | 0.739 | 11,552 / 0.739 |

Audit-only contribution to positive future windows: development
100% APT; validation APT-only 8,265, AA+APT 83,
APT+unknown-Signature 184, **AA-only 0, unknown-only 0**. AA and
unknown-Signature presence never creates a positive G1 origin that
APT presence does not already create, on eligible dev/validation
origins. G1 therefore resolves the identifiability contradiction
semantically — one global input, one global label, no conflicting
duplicate samples — while changing **no label** relative to the
APT-labelled experiment on the populations that can be inspected.
A separately authorised "global baseline phase" retraining the
Phase 4 suite on G1 would reproduce Phase 4 numbers exactly on
dev/validation; it would add framing, not evidence.

## Temporal structure and saturation

Presence windows: development 872 of ~35,015 windows (2.5%), 739
episodes, median episode 1 window, median gap 4 windows, max gap
10,392 windows (~7.2 days). Validation 8,230 of ~11,671 windows
(70.5%), only 10 episodes, median episode 816 windows (~13.6 h),
max 2,289 windows (~38 h). The two partitions are different regimes,
not samples of one process.

Validation blocks (quarters): prevalence 0.170 / **1.000** /
**1.000** / 0.785. Half of validation is all-positive and
AP-trivial. Longest consecutive positive-origin run: development
1,903 origins (~31.7 h), validation 7,135 (~4.96 days).
Current-presence share: development 2.5%, validation 70.7%.
Future prevalence given current presence: 0.958 (dev), 0.999
(validation); given no current presence: 0.230 (dev), 0.109
(validation). Empty current windows: 6.6% dev, 5.9% validation.

## Non-learned baselines (fixed definitions, preregistered)

Average precision; prevalence reference = prevalence itself.

| Baseline | Dev AP (prev 0.248) | Val AP (prev 0.739) | Val FPR @0.5 |
|---|---:|---:|---:|
| Global current persistence (oracle reference) | 0.315 | **0.987** | 0.002 |
| Global recent-15 persistence (oracle reference) | 0.683 | 0.956 | 0.025 |
| Traffic heuristic (label-blind, unchanged) | 0.484 | 0.824 | 0.808 (uncalibrated score) |
| Random-prevalence reference | 0.248 | 0.739 | — |

Block APs (validation): block 1 (prev 0.170) current-persistence
0.436, recent-15 0.292, heuristic 0.430; blocks 2–3 saturated at
1.000 for every score; block 4 (prev 0.785) 0.994 / 0.990 / 0.984.
Development blocks (prevalence 0.035/0.360/0.391/0.206) show the
only regime with sustained label variation, and there recent-15
persistence (0.683 overall) already dominates the heuristic (0.484).

Persistence assessment: in validation, knowing current ground-truth
presence essentially determines the next hour (future prevalence
0.999 given current presence; oracle AP 0.987). That state is not an
operational input. The dataset can distinguish ranking signal in
development-like, non-saturated regimes, but its validation regime
mostly cannot distinguish a useful forecast model from persistence
continuation — half of it has no label variation at all.

## Viability verdict: PARTIAL

Against the preregistered conditions: one global target per origin
✓; consistent semantics ✓; no campaign-label leakage ✓; no
duplicate-sample conflict ✓; causal inputs ✓; chronological
evaluation feasible ✓; no sealed reliance ✓. But sufficient
variation / meaningful non-saturated validation blocks ✗ (half of
validation saturated, prevalence shift 0.248→0.739, persistence
dominance). G1 is internally coherent as a network-wide
future-presence target, but that mathematical coherence is not
empirical deployment qualification: on Unraveled it is heavily
limited by persistence, prevalence shift and saturation, its
development and validation labels are numerically identical to the
APT-labelled experiment already run, there are zero AA-only positive
origins, and no independent evidence of broader network-wide
predictive capability was established. The recommendation remains
retrospective research only. Not FAIL: development and validation
block 1 do contain discriminative variation. Not PASS: validation cannot support a
strong predictive claim, and no new evidence would come from
retraining on identical labels.
