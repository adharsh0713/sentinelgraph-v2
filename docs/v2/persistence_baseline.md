# Persistence baseline specification (Phase 3, frozen)

Mandatory baseline for the primary target A1 (same-campaign future
presence in windows j+1..j+60, Delta = 60 s). Implemented in
`sentinelgraph_v2.targets.core.persistence_prediction`; no parameters
are learned and nothing is selected on sealed data.

- **Primary:** `y_hat = A_{c,j}` — current-window campaign presence
  carried forward over the whole 60-minute horizon.
- **Variant (reported alongside, not selected between on sealed
  data):** presence in any of the recent 15 windows (j-14..j) carried
  forward.
- **Inputs:** campaign presence in origin-available windows only.
  Presence itself derives from labels, so in Phase 4 the baseline must
  be computed from the same information a deployed detector would
  have at the origin; if that is unavailable, the baseline is an
  oracle-persistence reference and must be labelled as such.
- **Missing windows:** an empty/no-coverage window is absence of
  observed presence (0), with coverage reported separately; missing
  feature measurements are never zero-filled (Phase 2 rule).
- **Calibration:** outputs are hard 0/1; no probability is claimed.
  PR-AUC for the baseline uses the hard score and is a single-point
  reference, not a ranking curve.
- **Population:** exactly the eligible A1 origins of the partition
  being evaluated, per campaign. Persistence is not forecasting
  capability: on the rejected A2 population (current-active origins)
  dev prevalence was 0.958, which is why A2 is not a target.
- **Limitations:** ignores gap length, episode phase and horizon
  decay; a single 60-minute carry-forward cannot express return-after-
  gap risk (that is the A3 sensitivity population).
