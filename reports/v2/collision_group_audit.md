# Collision group audit (Phase 3)

Reproducible via `scripts/audit_collisions.py`; hash-only inventory in
`collision_group_inventory.jsonl`, summary in
`collision_group_summary.json`. Family = Phase 2 flow key (identity +
first_seen). Raw identities never enter git; family ids hash member
fingerprints only.

Full corpus (6,877,157 rows, 6,863,194 key families):

| Family kind | Families | Treatment |
|---|---:|---|
| Singleton | 6,849,231 | normal |
| Canonical-equivalent duplicate group | 3,991 | deduplicated before splitting; can never straddle partitions |
| Key collision, distinct measurements | 9,972 | preserved, flagged |
| — of which interval crosses a split boundary | 6 | boundary-purge family |
| — within one partition | 9,966 | preserve in that partition |

Each collision family has exactly 2 records with distinct canonical
fingerprints, identical first_seen, overlapping intervals (span up to
~30 min), and differing measurements. They are not legitimate
repeated five-tuples at distinct times — those have different
first_seen, different keys, and are untouched. No canonical-equivalent
duplicate hides inside a collision family (0 within-family duplicate
records), and the 154 malformed duplicate occurrences from Phase 2
belong to canonical-equivalent groups, not collisions.

Split safety: deduplication precedes splitting, so no underlying
observation appears on both sides via duplicate rows. The 6
boundary-crossing collision families are purged from sample support
at the boundary (in addition to the L+H origin purge); the remaining
families lie wholly inside one partition. Nothing was silently
deleted: 9,972 families remain in the inventory with treatment flags.
