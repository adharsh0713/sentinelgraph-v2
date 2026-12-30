# Phase 5 formulation preregistration (frozen before G1 baselines)

Frozen 2026-12-30, before any G1 statistic or non-learned baseline in
this phase was computed. Phase 4 findings are treated as established
evidence and are preserved verbatim; nothing here rewrites them.
Amendments after results are reported as deviations, never silently
folded in.

## Question

Phase 4 established that campaign-specific A1 is not identifiable from
the global label-blind input representation (230/253 shared eligible
origins carry conflicting APT/AA labels on identical inputs). This
phase asks which prediction formulation, if any, is defensible on
Unraveled: (1) a global future-presence target G1, (2) a
campaign-conditioned target backed by a legitimate observable signal,
or (3) APT-only retrospective ranking. No learned model is trained,
retrained or tuned in this phase.

## Candidate G1 definition (frozen)

Y_G1(t,H) = 1 iff at least one valid malicious flow interval
intersects any window j+1..j+H, where j is the origin window
(origin = end of window j), Delta = 60 s epoch-aligned UTC half-open
windows, L = 60 history windows, H = 60 horizon windows — identical
temporal parameters, Phase 3 chronological boundaries, causal
completion-window features and collision exclusions as A1.

- One sample per unique eligible global origin; never duplicated per
  campaign.
- Malicious status from the authoritative audited label tuples
  (`Stage != Benign`); unknown/contradictory tuples excluded with a
  reason, never repaired.
- The 7 known-malicious, unknown-Signature (`nan`) flows: malicious
  status is established by the audited tuple (Establish Foothold), so
  they are included in primary G1, reported separately, with a
  sensitivity analysis excluding them. (Six fall in validation, one
  in the sealed partition per Phase 3 provenance; sealed records are
  discarded by timestamp and never inspected here.)
- Eligibility: origin window at/after the first observed global
  malicious-presence window (no initial-onset origins), and complete
  support [(j-L+1)*Delta, (j+H+1)*Delta) inside one partition.
- Campaign information lives only in an audit sidecar; Signature is
  never used to select input records and campaign IDs never reach a
  predictor.
- G1 predicts network-wide malicious presence in the next hour. It
  does not predict onset, first campaign appearance, which campaign
  acts, stage progression or compromise. No early-warning claim.

## Populations and sealed handling

Development and validation only. Records starting at/after the
validation end boundary are discarded by timestamp before any label
or feature use; no sealed label, prevalence, metric or outcome is
produced. The sealed partition remains audit-exposed, not unseen.
Boundaries are not moved.

## Non-learned baselines (only after this document)

Fixed definitions, no tuning, evaluated on development and
validation G1 origins:

1. Global current-presence persistence (current window carried
   forward). Ground-truth presence is not an operational input; this
   is an oracle-style reference, labelled as such.
2. Global recent-history persistence, frozen recent-15 rule.
3. Existing Phase 4 label-blind traffic heuristic, formula and
   weights unchanged, recalculated on G1 origins.
4. Random-prevalence reference (AP = prevalence).

Metrics: average precision (non-interpolated PR-AUC, Phase 4
implementation), prevalence, precision/recall/F1 and false-positive
rate at the fixed 0.5 threshold where the score is a probability-like
0/1 rule, false alarms per benign hour, and predeclared chronological
blocks (4 equal quarters of each partition's eligible origins, as in
Phase 4). 100%-positive blocks are reported as saturated, never as
predictive success.

## Viability conditions for G1 (predeclared)

PASS requires all of: one global target per unique origin; consistent
semantics; no campaign-label leakage; no duplicate-sample
identical-input/conflicting-label problem; sufficient label variation
in both development and validation (neither partition near-saturated
overall); meaningful non-saturated evaluation blocks in validation;
feasible chronological evaluation; causal inputs; no reliance on
sealed results.

PARTIAL: G1 mathematically coherent but heavily limited by
persistence dominance, prevalence shift or temporal saturation.

FAIL: G1 uninformative or untestable on this dataset; recommendation
then is to stop predictive development on Unraveled rather than
proceed to a world model.

Persistence is assessed explicitly: if global current-presence
persistence is overwhelmingly strong and validation contains long
all-positive stretches, the report must state whether this dataset
can distinguish a useful forecast model at all.

## Recommendation options (predeclared)

Exactly one of: proceed with a separately authorised global-presence
baseline phase; continue only as retrospective research; stop
predictive development on Unraveled. No target is selected because
its class balance looks convenient, and no model is trained to choose
the winner.
