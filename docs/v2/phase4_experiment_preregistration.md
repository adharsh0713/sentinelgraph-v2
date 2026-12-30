# Phase 4 experiment preregistration (frozen before training)

Frozen 2026-12-30, before any Phase 4 model was trained and before any
validation result was inspected. Amendments after results are reported
as deviations, never silently folded in.

## Question and populations

Does label-blind historical flow telemetry add predictive information
for frozen A1 (same-campaign future presence, Delta=60 s, L=60, H=60)
beyond persistence and a traffic-activity heuristic?

- Train: development APT eligible origins only (AA has none).
- Primary evaluation: validation APT eligible origins.
- AA validation: separate exploratory diagnostic, never pooled, never
  used for selection.
- Sealed confirmation: untouched. Records starting at/after the
  validation end boundary are discarded by timestamp before any
  label or feature use in Phase 4 code; no sealed label, prevalence,
  metric or debugging output is produced. The partition remains
  audit-exposed, not unseen.

## Hard gates before training

1. Target-input identifiability audit
   (`reports/v2/target_input_identifiability.md`).
2. Feature-causality audit (`reports/v2/feature_causality_audit.md`):
   completed-flow measurements are available only at `last_seen`;
   causal features assign a flow to its completion window. The
   Phase 2 first-seen-window state aggregation is not used for
   Phase 4 features because it would place final duration/packet/
   byte/flag totals in windows before the flow completed.

## Feature representation (label-blind, global)

One global network-state representation per origin, built from all
canonical flows regardless of label. Input flows are never selected
by `Signature` or any label. The six boundary-purge collision
families are excluded via the Phase 3 ExclusionManifest.

Per 60 s window (completion-window assignment), base series:
completed flow count; summed bidirectional bytes and packets;
summed src2dst and dst2src bytes; mean bidirectional duration;
mean bidirectional packet size; mean bidirectional inter-arrival;
distinct destination ports; distinct source ports; TCP flow share;
summed SYN, RST, FIN and PSH packet counts. Empty windows have true
zero counts/sums and missing (NaN) means/shares with missingness
indicators; missing measurements are never silently zero-filled
(imputation, where used, is median fitted on development only and
paired with indicators).

Forbidden inputs: Signature, Activity, Stage, DefenderResponse,
NIDS outputs, raw IP/MAC/OUI, VLAN/tunnel, capture point, campaign
identifier, current/recent ground-truth presence. Schema is checked
programmatically.

- Current-window set: base series at window j + missing indicators.
- History-summary set: per base series over j-59..j: mean, std, min,
  max, last value, recent-15 mean minus earlier-45 mean, non-empty
  window count; plus missing-indicator means for mean-type series.

## Baselines (fixed; no sweep, no tuning, no SMOTE)

0. Oracle persistence: current-window ground-truth presence carried
   forward (frozen Phase 3 rule). Oracle reference only; current
   presence is not claimed observable in deployment.
1. Recent-history persistence: frozen 15-window rule. Also oracle
   (label-derived), reported as reference.
2. Label-blind traffic heuristic (operational, non-oracle), frozen
   formula: score = 0.5*log1p(mean completed flows/min over the
   recent 15 windows) + 0.5*log1p(mean completed bytes/min over the
   recent 15 windows / 1000). No fitted parameters.
3. Current-window logistic regression: median imputation +
   standardisation (development-fitted) + LogisticRegression
   C=1.0, lbfgs, max_iter=1000.
4. History-summary logistic regression: same preprocessing/model.
5. History-summary HistGradientBoostingClassifier: max_iter=200,
   learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=50,
   l2_regularization=0.1, random_state=0. Native missing handling.

Packet modality: sampled PCAP covers part of validation only, so no
packet model can be trained on development. Packet comparison is
restricted to common-support validation origins with persistence and
heuristic scores on the identical subset; verdict expected PARTIAL/
untestable for learned packet value. No new PCAP is acquired.

A3 sensitivity: identical trained models/baselines evaluated on the
A3-eligible subset; no A3-specific fitting or tuning.

## Metrics and decision rule

Primary: Average Precision (non-interpolated PR-AUC, Phase 3
`pr_auc` implementation), always beside validation prevalence.
Secondary at fixed threshold 0.5: precision, recall, F1, FPR, false
alarms per benign hour; plus ROC-AUC, Brier, log loss for scored
models. No threshold optimisation. Temporal robustness: validation
APT split into 4 equal chronological blocks by origin time
(predeclared quartiles of the validation origin span); prevalence
and AP per block. No confidence intervals (2 campaigns, overlapping
origins); descriptive results only. Event-level evaluation: not
established (no defensible predeclared alarm-merging rule); marked
as such, not invented post hoc.

Practical margin: a learned model must beat the strongest non-oracle
baseline (heuristic; learned models are not compared against oracle
persistence for the go/no-go) by >= +0.02 absolute AP on validation
APT to count as practical improvement. Justification: with ~11.5k
overlapping origins but few independent episodes and a large
prevalence shift, smaller differences are within plausible temporal
variation and would not justify a world-model programme. This margin
is fixed now, before results.

Verdicts: PASS = margin met with no leakage and acceptable block
behaviour; PARTIAL = signal but margin/robustness/identifiability/
modality insufficient; FAIL = causality/identifiability failure or
no useful signal over non-oracle baselines.
