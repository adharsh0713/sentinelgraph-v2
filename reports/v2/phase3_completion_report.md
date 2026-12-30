# Phase 3 completion report: targets, labels, evaluation protocol

No predictive model was trained. Onset/early-warning remains descoped;
burst resumption is future presence, never onset.

## Campaign identity and labels

Campaign identity is the dataset-native `Signature` field (APT/AA),
label-side only, never a feature. 7 `nan`-signature malicious flows
have no established campaign and are excluded with reason. Presence is
`Stage != Benign` on exact audited 13-tuples. See
`docs/v2/label_provenance.md`, `configs/label_registry.yaml`.

## Candidate targets (development partition only, Delta/L/H as frozen)

APT only — AA has zero eligible development origins (first observed
2021-06-27, inside validation).

| Candidate | Origins | Positive | Prevalence | Verdict |
|---|---:|---:|---:|---|
| A1 future presence after campaign observed | 34,873 | 8,648 | 0.248 | **Primary** |
| A2 conditioned on current-window activity | 872 | 835 | 0.958 | Rejected: persistence-trivial subset |
| A3 future presence after >=60 min gap | 26,165 | 1,379 | 0.053 | **Secondary sensitivity** |

No candidate includes initial-onset origins: eligibility requires the
campaign observed at/before the origin window (46,458 candidate
origins excluded as not-yet-observed across the timeline). Dev APT
presence runs: 739 positive runs (median 1 min, max 2) and 740
negative runs (median 4 min, max 10,392); 43 APT episodes (>1 h gaps)
pre-sealed. Selection was by operational meaning, not class balance
or model score: A1 asks "will this already-observed campaign be
present in the next hour", A3 isolates return-after-gap.

## Frozen temporal parameters

| Delta | Dev empty windows | Dev APT presence windows |
|---|---:|---:|
| 10 s | 13.2% (Phase 2 full-corpus 19.4%) | 1,537 |
| **60 s** | **6.6% (Phase 2: 3.7%)** | **872** |
| 300 s | 6.5% | 739 (short episodes merged) |

Frozen: **Delta = 60 s, L = 60 windows (1 h history), H = 60 windows
(1 h horizon)**, epoch-aligned UTC half-open windows, origin at end of
window j, future j+1..j+H. 10 s is too sparse; 300 s merges distinct
short episodes and coarsens the horizon. Packet coverage exists for
one sampled capture only, so no corpus-wide packet-coverage claim is
made. The horizon is an hourly presence question, not seconds-ahead
early warning.

## Splits, collisions, persistence, evaluation

Chronological 60/20/20 by capture duration (predeclared; no prior
concrete boundary existed): dev to 2021-06-20T01:38:35.346Z,
validation to 2021-06-28T04:10:28.210Z, sealed thereafter, immutable
and audit-exposed (exposure ledger). Boundary purge derived from
L+H: 120 origins/campaign/boundary, 482 purged total with reasons.
Validation prevalence (APT 0.739, AA 0.091 over 253 origins) differs
sharply from dev — reported, not pooled. Collisions: 9,972 families
audited, 6 boundary-crossing family-purged, canonical-equivalent
groups deduplicated pre-split. Persistence primary = current-window
carry-forward, variant = recent-15-windows. Metrics and uncertainty
rules pre-registered in `docs/v2/evaluation_protocol.md`; with 2
campaigns, descriptive reporting replaces fabricated intervals.

## Implementation and reproducibility

`src/sentinelgraph_v2/targets/`, `evaluation/protocol.py`,
`scripts/build_targets.py`, `audit_targets.py`, `build_splits.py`,
`audit_collisions.py`; configs `targets.yaml`, `splits.yaml`,
`label_registry.yaml`. Derived labels are written outside git only.
Deterministic rerun verified: identical targets SHA-256 across two
builds. Split manifest hash recorded in `split_manifest.json`.

## Gate verdicts

| Target | Verdict | Reason |
|---|---|---|
| Future-presence target | PARTIAL | Definition/leakage/eligibility sound; dev evidence APT-only, AA dev-absent |
| Persistence baseline | PASS | Exact, frozen, origin-only |
| Stage-label target | PARTIAL | Multi-label sidecar sound; Cover up unevaluable, episodes few |
| Collision handling | PASS | 9,972 families inventoried, split-safe treatment |
| Evaluation split | PARTIAL | Chronological + purge sound; sealed audit-exposed, AA validation thin |
| **Overall Phase 3** | **PARTIAL** | Protocol frozen and reproducible; dataset evidence limits claims |

A PARTIAL here is the honest result: the foundation is defensible,
the dataset supports same-campaign hourly-presence research only.
Phase 4 requires separate authorisation.
