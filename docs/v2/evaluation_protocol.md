# Evaluation protocol (Phase 3, pre-registered before any model)

Target: A1 same-campaign future presence (configs/targets.yaml).
Evaluation unit: one eligible origin window per campaign. Overlapping
origins are **not** independent experiments: independent evidence is
bounded by 2 campaigns, their episodes (43 APT episodes with >1 h gaps
pre-sealed; AA essentially one dense episode) and temporal blocks.
Window counts are reported for accounting, never as sample-size proof.

## Metrics (definitions frozen in evaluation/protocol.py)

- Precision, recall, F1 at a threshold chosen on validation only.
- PR-AUC (average-precision form); prevalence reported beside it,
  since PR-AUC is prevalence-dependent (dev APT 0.248, validation
  APT 0.739, validation AA 0.091 — partition prevalences differ
  sharply and must not be pooled silently).
- False alarms per benign hour: FP origins per hour of negative-origin
  time.
- Event/interval level: per-episode detection (any positive prediction
  in the H windows before/during an episode, defined exactly in the
  Phase 4 report template before use) reported descriptively.
- Calibration (Brier, reliability bins) only for probabilistic models;
  persistence is hard 0/1 and uncalibrated by construction.
- Breakdowns: by campaign and by partition, always. AA development
  performance does not exist (zero eligible origins) and must be shown
  as absent, not zero.
- Uncertainty: with 2 campaigns and few episodes, clustered intervals
  would be fabricated precision. Report descriptive results and
  per-episode/per-block variation; no confidence intervals unless a
  defensible cluster count exists. Block bootstrap over days may be
  reported as sensitivity, labelled as such.

## Stage prediction (exploratory)

Multi-label native-stage sidecar; per-stage precision/recall/F1 with
support counts, macro averages only over stages with pre-sealed
support, unsupported stages (Cover up) listed explicitly as
unevaluable rather than omitted or scored zero. No MITRE progression
claim, no imposed stage order.

## Forbidden

Random splits; threshold/model selection on sealed confirmation;
onset/early-warning metrics; pooling campaigns without breakdown;
treating burst resumption as onset; reporting window counts as
independent trials.
