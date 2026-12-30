# Sealed confirmation exposure ledger

The sealed partition (from 2021-06-28T04:10:28.210Z) is **audit-
exposed, not unseen**. This ledger records what was examined before
sealing; from 2026-12-30 it is sealed against target tuning, model
fitting, model selection and threshold selection, and its boundary is
immutable.

## Prior exposure

- **Phase 1 (2026-12-27):** full-corpus audit of all 173 flow files —
  label vocabularies and counts (Activity/Stage/DefenderResponse/
  Signature), stage and campaign timelines including first/last
  observed times, folder-day malicious volumes through 2021-07-06,
  duplicate-key counts, sampled PCAP alignment. Aggregate reports:
  `reports/v2/dataset_audit.json`, `docs/v2/dataset_audit.md`,
  `timeline_analysis.md`, `annotation_mapping.md`.
- **Phase 2 (2026-12-29):** full-corpus ingestion accounting,
  deduplication audit (all 3,991 canonical-equivalent duplicates),
  label-blind window-emptiness evidence, packet alignment on one
  sampled capture. No target labels were constructed.
- **Phase 3 (2026-12-30):** split boundary rule (chronological
  60/20/20 of capture duration) was declared from capture timestamps
  before candidate-target statistics were computed; candidate and
  window comparisons used the development partition only. During
  split feasibility checking, aggregate malicious-flow counts per
  partition were printed once (including the sealed aggregate); the
  boundary was not moved afterwards and no sealed target outcomes,
  prevalences or per-campaign label summaries are reported in Phase 3
  deliverables. Collision inventory includes hash-only family
  timestamps spanning the boundary (6 families) for split safety.
- **Known from Phase 1:** the sealed interval contains the bulk of
  the AA campaign and the Cover up window; this was known before the
  boundary rule was applied and is a limitation of any confirmation
  claim, disclosed rather than engineered away.

## Rules from sealing

No sealed labels in development summaries (`scripts/audit_targets.py`
counts sealed origins only); no boundary movement for convenience;
confirmation supports same-campaign claims only.
