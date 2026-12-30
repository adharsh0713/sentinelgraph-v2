# Phase 2 data-quality report — full flow corpus accounting

Full canonical ingestion of all 173 processed flow files, report-only mode
(no canonical records written), rerun after the PR #3 review corrections
(whole-prefix malformed-row recovery validation; deduplication semantics
audit). Machine-readable per-file accounting:
`reports/v2/phase2_flow_ingestion.json`; deduplication audit:
`reports/v2/phase2_deduplication_audit.json` (aggregates only, no rows or
addresses). Reproduce:

```bash
sentinelgraph-ingest-flows --data-dir <unraveled-dir> \
  --out-dir <outside-git-dir> --report-only
python scripts/audit_deduplication.py --data-dir <unraveled-dir> \
  --out reports/v2/phase2_deduplication_audit.json
```

## Reconciled accounting

| Class | Rows |
| --- | ---: |
| Input rows | 6,877,157 |
| Accepted | 6,873,166 |
| — of which recoverable malformed (flagged subset) | 13,015 |
| Quarantined | 0 |
| Canonical-equivalent duplicates removed | 3,991 |
| — duplicates appearing in a different source file | 3,991 |
| Key collisions preserved and flagged | 9,972 |
| Accepted malicious | 96,749 |

Invariant per file and in total:
`6,877,157 = 6,873,166 + 0 + 3,991`. All 173 files reconcile exactly;
every header matched the discovered 89-column schema.

Before/after the review corrections, these counts are unchanged: the
strengthened recovery validation (entire 77-field fixed prefix, audited
label tuples) accepts exactly the same 13,169 malformed rows as the
original positional check — 13,015 accepted recoverable plus 154
canonical-equivalent duplicates — and quarantines none of them. One
exporter semantic had to be encoded to establish that honestly: an empty
`dst2src` direction (no response packets, 1,156,834 rows corpus-wide) is
written with first/last/duration all zero rather than epoch timestamps;
2,000 malformed rows carry that sentinel and recover under it, while a
partial sentinel still quarantines. Counts under the intermediate
validator without the sentinel were accepted 6,871,294, quarantined
2,000, duplicates removed 3,863, key collisions 9,631; those numbers are
superseded by the table above.

## Reconciliation against the Phase 1 audit

- Malformed field-count rows: audit counted 13,169; 13,015 survive as
  accepted recoverable records and 154 were canonical-equivalent
  duplicates removed. No malformed row was quarantined: every one passes
  whole-prefix validation (schema type/format, ranges, identity formats,
  cross-field arithmetic invariants) and carries an audited label tuple.
- Duplicate flow keys: audit counted 13,963 rows sharing a flow key with
  an earlier row. Phase 2 splits these exactly: 3,991 are
  canonical-equivalent duplicates (identical fingerprint) and 9,972 are
  key collisions with different measurements, preserved and flagged.
  `3,991 + 9,972 = 13,963`.
- Malicious rows: audit 97,243; accepted 96,749 after removing 494
  canonical-equivalent duplicate malicious records.
- Missing/invalid allowlisted feature values in accepted records: none.
  (`nan` values in the corpus occur only in excluded free-text/identity
  fields and 7 Signature labels, consistent with the audit.)

## Deduplication semantics audit

The fingerprint covers canonical identity, bidirectional timestamps,
allowlisted features and labels. Twenty raw source fields are excluded
from it, enumerated with categories in `EXCLUDED_FROM_FINGERPRINT`
(`ingest/flow.py`): bookkeeping (`id`, `expiration_id`), identity/topology
(`src_mac`, `dst_mac`, `src_oui`, `dst_oui`, `vlan_id`, `tunnel_id`),
directional timestamps (`src2dst_first/last_seen_ms`,
`dst2src_first/last_seen_ms`), and DPI/free-text (`application_name`,
`application_category_name`, `application_is_guessed`,
`requested_server_name`, `client_fingerprint`, `server_fingerprint`,
`user_agent`, `content_type`).

Measured against the retained first occurrence for all 3,991 removed
duplicates (`scripts/audit_deduplication.py`):

- **Exact source-record duplicates (all raw fields identical): 0 of
  3,991.**
- **Canonical-equivalent duplicates: 3,991 of 3,991.** Earlier wording
  calling them exact duplicates was wrong and has been corrected
  throughout the Phase 2 documents.
- All 3,991 differ in the MAC fields (`src_mac` and `dst_mac`); 3,989
  differ in the exporter ID (`id`).
- Among the excluded fields that could be compared, no other differences
  were measured: directional timestamps, OUIs, VLAN/tunnel, expiration
  id and comparable DPI/free-text fields are identical. However, 154
  malformed duplicate occurrences have free-text fields that are not
  field-aligned and could not be compared (their prefix excluded fields
  were compared and follow the same pattern). The excluded-field
  differences are therefore **not** conclusively limited to MAC fields
  and exporter ID.

Interpretation: the MAC differences are consistent with multiple
observation points, but the available evidence does not independently
establish that explanation. What is established is narrower: identical
canonical identity, timestamps, measurements and labels, with measured
excluded-field differences in MAC fields (3,991) and exporter ID (3,989)
and the 154 free-text comparisons above left unresolved. MAC identity is
an excluded leakage/topology field, so the canonical records are
identical in the retained representation and removal follows the
documented canonical-equivalence definition; nothing in that retained
representation is lost. Key collisions are the larger class and are
information-bearing (same 5-tuple and start time, different
measurements), so they are preserved; Phase 3 split construction must
keep collision groups on one side of any split boundary or account for
them explicitly. Capture-point identity is provenance metadata only and
never a feature.
