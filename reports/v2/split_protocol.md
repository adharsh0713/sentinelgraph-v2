# Chronological split protocol (Phase 3)

Config: `configs/splits.yaml`; manifest: `split_manifest.json`
(173 source flow-file hashes, config hashes, collision inventory
hash, excluded family ids, actual generated counts and purge
counts by reason, target/stage-sidecar hashes, manifest hash
`cb177013…`). No concrete sealed boundary existed from Phase 1/2 —
only the commitment to reserve one — so the rule was predeclared from
capture timestamps: development first 60% of capture duration,
validation next 20%, sealed confirmation final 20%. No random
splitting; same-campaign claims only.

| Partition | UTC interval | Eligible origins (APT / AA) |
|---|---|---:|
| Development | 2021-05-26T18:02:56.753Z – 2021-06-20T01:38:35.346Z | 34,873 / 0 |
| Validation | – 2021-06-28T04:10:28.210Z | 11,552 / 253 |
| Sealed confirmation | – 2021-07-06T06:42:21.075Z | counted only (23,104 total) |

AA has zero development origins (first observed 2021-06-27, inside
validation) and only 253 validation origins; this is disclosed, not
rebalanced away. Sealed labels are not summarised here.

**Boundary purge:** a sample is valid only if its complete support
[(j-59)·60 s, (j+61)·60 s) lies within one partition. Purge width is
derived from frozen L=H=60 windows: 120 origins per campaign per
boundary are purged (482 purged origins total including capture-edge
effects), each with reason `support_crosses_partition_boundary_purged`.
Flow-duration overlap is inside the support definition because
presence uses interval intersection; packet support is bounded by the
same windows. Canonical-equivalent groups are deduplicated before
splitting; 6 boundary-crossing collision families (12 records, all
benign) are excluded in full by canonical fingerprint from presence,
stage sidecar and feature construction, with measured zero change to
target counts (see collision audit and
`docs/v2/collision_exclusion_policy.md`). Actual purge counts:
482 support-crossing origins, 46,458 not-yet-observed origins.

**Sealing:** boundary immutable from 2026-12-30; partition is
audit-exposed, not unseen (`docs/v2/exposure_ledger.md`); forbidden
for target tuning, fitting, selection and thresholds.
