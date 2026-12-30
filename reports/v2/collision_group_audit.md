# Collision group audit (Phase 3, corrected end-to-end)

Reproducible via `scripts/audit_collisions.py` (Phase 2 canonical
ingestion; canonical-equivalent duplicates deduplicated first);
hash-only inventory in `collision_group_inventory.jsonl` (SHA-256
`62b644e1…`), summary in `collision_group_summary.json`. Family =
Phase 2 flow key (identity + first_seen). Every inventory row lists
the sorted member canonical fingerprints (Phase 2 BLAKE2b-128) with
member first/last timestamps; family id = SHA-256 of the sorted
member fingerprints, first 24 hex chars. Raw identities never enter
git; matching is by fingerprint, never timestamp alone. Policy:
`docs/v2/collision_exclusion_policy.md`.

Full corpus (6,877,157 input rows; 6,873,166 accepted canonical
records; 0 quarantined; 3,991 canonical-equivalent duplicates
removed pre-split):

| Family kind | Families | Treatment |
|---|---:|---|
| Singleton keys | 6,853,222 | normal |
| Key collision, distinct measurements | 9,972 | preserved, flagged |
| — interval crosses a split boundary | 6 | **excluded in full (12 records)** |
| — within one partition | 9,966 | preserve in that partition |

Each collision family has exactly 2 records with distinct canonical
fingerprints, identical first_seen, overlapping intervals (span up
to ~30 min), and differing measurements. They are not legitimate
repeated five-tuples at distinct times — those have different
first_seen, different keys, and are untouched. No canonical-equivalent
duplicate hides inside a collision family (0 within-family duplicate
records), and the 154 malformed duplicate occurrences from Phase 2
belong to canonical-equivalent groups, not collisions.

## End-to-end exclusion (PR #4 review correction)

`scripts/build_targets.py` loads the inventory through
`targets/collisions.py: ExclusionManifest`, validates that every
excluded member fingerprint occurs exactly once in the canonical
input (missing/inconsistent inventory fails the build with no
output), and excludes both members of each boundary-purge family
from campaign presence, the stage sidecar, and — via the same
manifest consumed by `features/builder.py` — feature construction.

Measured impact, regenerated 2026-12-30: all 12 excluded records are
benign (0 malicious). Presence windows removed: APT 0, AA 0. Samples
changed: 0 of 116,722. Stage sidecar entries 16,343 before and
after. A1/A3 counts and prevalence identical before/after in every
partition (see completion report). Zero impact is therefore
demonstrated, not assumed; the exclusion still matters as a
guarantee for feature construction, where benign records do
contribute. Nothing was silently deleted: 9,972 families remain in
the inventory with member mappings and treatment flags.
