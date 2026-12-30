# Collision exclusion policy (Phase 3, PR #4 review correction)

Frozen before implementation of the correction; target definitions,
windows, history, horizon and split boundaries are unchanged.

## Record identity

A canonical record is identified by its Phase 2 canonical fingerprint
(BLAKE2b-128 over canonical identity, bidirectional timestamps,
allowlisted features and labels; `ingest/flow.py`). The collision
inventory (`reports/v2/collision_group_inventory.jsonl`) lists, for
every key-collision family, the sorted member fingerprints with each
member's first/last timestamps. No raw IP/MAC or other raw identity
enters git. Matching is by fingerprint only, never by timestamp alone.
Family id = first 24 hex chars of SHA-256 over the comma-joined sorted
member fingerprints, recomputed and verified on load.

## Exclusion rule

- Canonical-equivalent duplicate groups are deduplicated during
  Phase 2 ingestion, before splitting; they never straddle partitions.
- Key-collision families whose member interval crosses a partition
  boundary (`boundary_purge_family`, 6 families / 12 records) are
  excluded **in full**: both members are removed from campaign
  presence generation, from the exploratory stage sidecar, and from
  any feature construction, in every partition. Neither member may
  contribute to a target label on either side of the boundary, and an
  excluded record must not re-enter through the feature pipeline:
  feature builders consume the same exclusion manifest
  (`targets/collisions.py: ExclusionManifest`,
  `features/builder.py: filter_records_for_features`).
- The 9,966 non-crossing collision families are preserved in their
  single partition, flagged in the inventory, exactly as before.
- Exclusion is conservative: if a family's contribution cannot be
  assigned safely, the whole family is excluded. A family with one
  malicious and one benign member is excluded in full; the benign
  member's removal cannot create presence, and the malicious member
  cannot leak across the boundary.

## Fail-safe behaviour

Target generation fails (no output written) when the collision
inventory is missing, malformed, internally inconsistent (family id
mismatch, duplicate member across families, record count mismatch),
or when any excluded member fingerprint is not found exactly once in
the canonical input. Silence is never treated as "no exclusions".

## Accounting

Every build records: excluded family ids (hashes), excluded record
count, presence windows removed, samples whose label/eligibility
changed, per-partition eligible counts, purge counts by reason, and
hashes linking source files, configs, inventory, target output and
stage sidecar (see `scripts/build_targets.py` manifest and
`reports/v2/split_manifest.json`).
