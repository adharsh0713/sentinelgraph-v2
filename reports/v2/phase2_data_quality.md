# Phase 2 data-quality report — full flow corpus accounting

Full canonical ingestion of all 173 processed flow files, report-only mode
(no canonical records written), 584.2 s on the development VM.
Machine-readable per-file accounting: `reports/v2/phase2_flow_ingestion.json`
(aggregates only, no rows or addresses). Reproduce:

```bash
sentinelgraph-ingest-flows --data-dir <unraveled-dir> \
  --out-dir <outside-git-dir> --report-only
```

## Reconciled accounting

| Class | Rows |
| --- | ---: |
| Input rows | 6,877,157 |
| Accepted | 6,873,166 |
| — of which recoverable malformed (flagged subset) | 13,015 |
| Quarantined | 0 |
| Verified exact duplicates removed | 3,991 |
| — duplicates appearing in a different source file | 3,991 |
| Key collisions preserved and flagged | 9,972 |
| Accepted malicious | 96,749 |

Invariant per file and in total:
`6,877,157 = 6,873,166 + 0 + 3,991`. All 173 files reconcile exactly;
every header matched the discovered 89-column schema.

## Reconciliation against the Phase 1 audit

- Malformed field-count rows: audit counted 13,169; 13,015 survive as
  accepted recoverable records and 154 were exact duplicates removed.
  No malformed row was quarantined: every one had an intact
  pre-free-text block and a valid label tuple.
- Duplicate flow keys: audit counted 13,963 rows sharing a flow key with
  an earlier row. Phase 2 splits these exactly: 3,991 are verified exact
  duplicates (identical fingerprint) and 9,972 are key collisions with
  different measurements, preserved and flagged.
  `3,991 + 9,972 = 13,963`.
- Malicious rows: audit 97,243; accepted 96,749 after removing 494 exact
  duplicate malicious records.
- Missing/invalid allowlisted feature values in accepted records: none.
  (`nan` values in the corpus occur only in excluded free-text/identity
  fields and 7 Signature labels, consistent with the audit.)

## Interpretation

Exact duplicates always appear in a different source file than the first
occurrence — consistent with the same flow observed at multiple capture
points and/or overlapping folders — never as within-file repeats. Key
collisions are the larger class and are information-bearing (same
5-tuple and start time, different measurements), so they are preserved;
Phase 3 split construction must keep collision groups on one side of any
split boundary or account for them explicitly. Capture-point identity is
provenance metadata only and never a feature.
