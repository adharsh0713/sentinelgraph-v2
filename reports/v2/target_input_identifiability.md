# Target-input identifiability audit (Phase 4, before training)

## Representation inspected

Phase 2 canonical features + Phase 3 targets + Phase 4 causal window
features (`src/sentinelgraph_v2/features/window_features.py`).

- Input representation is **global network state**: all canonical
  flows in the history windows, aggregated label-blind.
- Input flows are **never selected by `Signature`** or any label.
  Filtering flows by ground-truth Signature and then dropping the
  column would still be label leakage; Phase 4 does not do it.
- Campaign identity enters only label-side: sample eligibility and
  the A1 label. It is not a feature, and no campaign identifier,
  raw identity or capture-point field is in the schema (checked
  programmatically, `assert_phase4_schema_clean`).
- Therefore APT and AA samples at the same origin receive **exactly
  the same feature vector**.

## Measured conflict (development + validation only; sealed untouched)

- Eligible origins shared by both campaigns: **253** (all validation;
  AA has zero development origins).
- Identical input, **conflicting A1 labels: 230 (90.9%)**.
- Identical input, agreeing labels: 23.

This is expected structurally: in that validation interval APT future
presence is near-ubiquitous while AA future presence is rare
(prevalences 0.739 vs 0.091), so the same global telemetry maps to
opposite campaign-specific labels. No model given only this input
can distinguish which campaign is being asked about.

## Verdict: PARTIAL — campaign-specific identifiability not established

- Within the APT-only training/primary-evaluation population the
  input→label mapping is a well-defined function, so APT baseline
  experiments are internally coherent as a *conditional* question:
  "given this is the APT-eligible origin stream, does telemetry rank
  future APT presence?"
- As a deployable campaign-specific predictor the formulation is
  **not identifiable** from permitted inputs: the target campaign
  would have to be supplied through label-derived information.
- A1 was **not** silently changed to global attack presence. Any
  reformulation (global presence, or a legitimately observable
  campaign-conditioning signal) requires separate review.
- AA validation results are therefore a diagnostic of this
  non-identifiability, not evidence of cross-campaign generalisation.
