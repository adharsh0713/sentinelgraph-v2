# Formulation decision matrix (Phase 5)

No model was trained to choose a winner; no target was selected for
convenient class balance. Evidence: `formulation_review.md`,
`global_presence_feasibility.md`, `observable_conditioning_audit.md`,
`apt_retrospective_assessment.md`, Phase 4 report (preserved).

| Candidate | Input | Target | Campaign identity required? | Deployment interpretation |
|---|---|---|---|---|
| Original A1 | Global network state | APT/AA-specific future presence | Yes | Failed identifiability (230/253 conflicts) |
| G1 | Global network state | Any future malicious presence | No | Internally coherent network-wide target, not deployment-qualified; labels ≡ APT-A1, zero AA-only positives; PARTIAL viability |
| Conditioned target | Global state + legitimate observable context | Selected campaign future presence | Observable signal required | Rejected: no qualified signal exists in this data |
| APT-only retrospective | Global network state | APT-labelled future presence | Only in retrospective labels | Research benchmark only |

| Criterion | A1 | G1 | Conditioned | APT retrospective |
|---|---|---|---|---|
| Target–input consistency | ✗ non-identifiable | ✓ one input, one label | ✓ in principle | ✓ as ranking only |
| Label quality | Audited tuples | Same audited tuples; unknown-Signature included + sensitivity identical | No signal to audit | Same as A1 |
| Unique origins (dev/val) | Duplicated per campaign at shared origins | 34,873 / 11,552 unique | — | 34,873 / 11,552 APT |
| Prevalence (dev/val) | APT 0.248/0.739, AA —/0.091 | 0.248 / 0.739 (≡ APT-A1 labels) | — | 0.248 / 0.739 |
| Temporal saturation | Val blocks 2–3 all-positive | Identical saturation | — | Identical |
| Persistence difficulty | Oracle AP 0.987 val | Oracle AP 0.987 val; future\|current 0.999 | — | Same |
| Operational usefulness | None as stated | No independent broader capability established (≡ APT-A1 labels); not onset/attribution | Would be highest, unavailable | None deployable |
| Generalisation scope | Same-campaign only, and not even identifiable | Same timeline/regime only; no unseen-campaign claim | — | Retrospective only |
| Leakage risk | Campaign supplied via labels | Low if sidecar discipline holds | High for every candidate signal found | Low with qualifier retained |
| Evaluation feasibility | Confounded by conflicts | Feasible; validation half-saturated | Infeasible | Done (Phase 4) |
| One-timeline limitation | Binding | Binding | Binding | Binding |

## Recommendation

**Continue only as retrospective research.** G1 is internally
coherent as a network-wide future-presence target, but mathematical
coherence is not empirical deployment qualification: no independent
evidence of broader network-wide predictive capability was
established, and a separately authorised global-presence baseline
phase would retrain on labels identical to Phase 4's on every
inspectable population, and validation saturation plus oracle
persistence dominance mean Unraveled cannot distinguish a useful
forecast model from activity continuation in the regime that would
have to confirm it. That does not justify a world model or another
modelling phase on this dataset. Predictive development beyond
retrospective analysis should stop on Unraveled unless new,
separately authorised evidence (e.g. a dataset with observable
campaign context or non-saturated confirmation regime) becomes
available; acquiring another dataset was out of scope here and is
not authorised by this recommendation.
