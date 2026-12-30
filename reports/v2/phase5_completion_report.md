# Phase 5 completion report — formulation review and G1 qualification

Overall verdict: **PARTIAL**. G1 is internally coherent as a
network-wide future-presence target, but mathematical coherence is not
empirical deployment qualification: on Unraveled it is heavily limited
by persistence dominance, prevalence shift and validation saturation,
its development and validation labels are numerically identical to the
APT-labelled A1 experiment already run in Phase 4, there are zero
AA-only positive origins, and no independent evidence of broader
network-wide predictive capability was established. The recommendation
remains retrospective research only.
No learned model was trained, retrained or tuned; no world model;
sealed partition untouched (audit-exposed, not unseen); Phase 4
findings preserved verbatim. Preregistration:
`docs/v2/phase5_formulation_preregistration.md`, frozen before any
G1 statistic. Reproduce: `python scripts/run_phase5.py --data-dir
<unraveled>` (~13 min) → `reports/v2/phase5_g1_summary.json`.

## Answers to the stopping-point questions

1. **Is global future-presence viable?** PARTIAL. One global input,
   one global label, no duplicate-sample conflict, causal inputs,
   feasible chronological evaluation. But validation prevalence
   0.739 with blocks 2–3 100% positive, longest positive run 7,135
   origins (~5 days), and future prevalence 0.999 given current
   presence. Development (0.248) and validation block 1 (0.170)
   contain real variation; half of validation contains none.
2. **Legitimate observable campaign-conditioning signal?** No. Every
   candidate is the label, a deterministic function of labels, a
   prohibited identity/topology shortcut, or unverified
   provenance/coverage (`observable_conditioning_audit.md`).
3. **APT-only retrospective result retained?** Yes, as a
   retrospective research benchmark with its qualifier; rejected as
   a deployable formulation (`apt_retrospective_assessment.md`).
4. **Does persistence make forecasting scientifically uninteresting
   on this dataset?** In the validation regime, largely yes: oracle
   current-persistence AP 0.987, recent-15 0.956, heuristic 0.824
   against prevalence 0.739, with half the period saturated. A model
   can learn activity continuation and look like forecasting.
   Development-regime ranking questions remain retrospectively
   interesting; confirmatory forecasting claims do not.
5. **Recommendation: continue only as retrospective research.**
   A global-presence baseline phase would retrain on labels identical
   to Phase 4's (G1 ≡ APT-A1 on dev/validation: 34,873/8,648 and
   11,552/8,532; AA-only and unknown-only positive origins = 0;
   unknown-Signature sensitivity identical, same sample hash).
   No Phase 6, world model or further modelling phase is justified
   on Unraveled. Stop predictive development beyond retrospective
   analysis unless separately authorised new evidence arrives.

## Key evidence

- Mismatch formalised as mathematical non-identifiability, not
  underfitting (`formulation_review.md`): X_t identical for APT/AA,
  labels conflict at 230/253 shared origins; capacity cannot create
  campaign information absent from the input.
- G1 non-learned baselines: dev AP current-persistence 0.315,
  recent-15 0.683, heuristic 0.484 (prevalence 0.248); validation
  0.987 / 0.956 / 0.824 (prevalence 0.739). Full blocks, episodes,
  gaps and audit-only campaign contribution in
  `global_presence_feasibility.md`.
- Presence regimes differ by partition: dev 872 presence windows
  (2.5%, 739 episodes) vs validation 8,230 (70.5%, 10 episodes).
- 7 known-malicious unknown-Signature flows included in primary G1
  (6 pre-sealed), sensitivity identical.

## Limitations

One timeline, two campaigns, APT active at capture start; G1 is not
onset, early warning, attribution or stage prediction. Completion-
window causality costs p99 ~15 min delay; long flows invisible until
completion. Packet modality remains PARTIAL/untestable. Licence
unverified; no data or derived labels in git. Sealed confirmation
remains locked and audit-exposed; nothing here uses or describes its
outcomes.
