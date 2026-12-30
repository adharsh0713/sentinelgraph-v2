# Label provenance (Phase 3)

Machine-readable registry: `configs/label_registry.yaml`. Semantic
background: `annotation_mapping.md`; counts: `dataset_audit.md`.

## Authoritative fields

Every processed flow carries four label fields as its final columns:
`Activity`, `Stage`, `DefenderResponse`, `Signature`. Phase 2 accepts a
row only if the 4-tuple exactly matches one of the 13 audited tuples;
unknown or contradictory combinations are quarantined/excluded with a
reason and never repaired by inference from neighbouring columns.

- **Malicious vs benign** is established by `Stage != Benign`, which on
  the audited tuples is exactly equivalent to `Activity != Normal`.
  `Stage` is the authoritative presence field; `Activity` corroborates.
- **Campaign identity** is the dataset-native `Signature` field:
  `APT` (63,125 flows) and `AA` (34,111 flows), `None` for benign.
  This is a distributed annotation, not a derived identifier: no IP,
  stage or activity combination is used to manufacture campaign IDs.
  Signature is label-side only and is never a predictive feature.
- **Ambiguous records:** 7 malicious flows (Hijack Execution Flow,
  Establish Foothold) carry `Signature = nan`. Their campaign cannot be
  established; they are excluded from campaign targets with reason
  `malicious_campaign_unknown_signature_nan`, never assigned to APT by
  plausibility. Six fall in validation, one in the sealed partition
  (aggregate audit exposure, see `exposure_ledger.md`).
- **DefenderResponse** is `Detected` exactly on the 34,796
  Reconnaissance flows and `Benign` otherwise; no `Mitigated` value
  exists. It is deterministic leakage, never a feature.
- Labels attach at **flow level** only. Activity and Stage are two
  views of the same flow annotation and are near-deterministically
  associated; they are not independent label levels.

## Campaign observability

- APT first observed 2021-05-26T19:25:02Z, ~82 minutes after capture
  start, already in Lateral Movement. No APT onset is observable.
- AA first observed 2021-06-27T22:57:33Z, reconnaissance only, last
  observed 2021-07-01T01:43:57Z. Its onset is the single observable
  genuine onset in the dataset and cannot support early-warning claims.
- Consequently development-partition target evidence covers APT only;
  AA has zero eligible development origins (first observed inside
  validation). This is a dataset limitation, recorded, not patched.

## Normalization and limitations

Original spelling is preserved (`Cover up`, not `Cover Up`); there is
no Maintain Access stage and no SH signature in flow labels. Dataset
licence remains unverified; no label rows are redistributed in git.
