# Phase 2 completion report — canonical flow and packet pipeline

Date: 2026-12-29. Gate: **PASS** (table below), submitted for review in a
pull request; not merged by this report. No model was trained. Scope
unchanged: same-campaign future-presence only, persistence mandatory,
onset/early-warning descoped, stage prediction exploratory, no second
dataset, dataset licence unverified with no redistribution, host logs
excluded.

## Delivered

- Canonical flow ingestion (`ingest/flow.py`): schema validation,
  malformed-row recovery only after whole 77-field fixed-prefix
  validation (type/format, ranges, identity formats, cross-field
  arithmetic invariants) plus an audited label-tuple check, quarantine
  with machine-readable reasons otherwise, exact per-file accounting,
  canonical-equivalent fingerprint deduplication with key-collision
  preservation, deterministic sort/tie-break, chunked streaming.
- Canonical packet ingestion (`ingest/packet.py`): stdlib libpcap header
  parser, no payload retention, malformed/unsupported counted.
- Feature allowlist + provenance (`features/schema.py`,
  `configs/features.yaml`, `docs/v2/feature_schema.md`): 61 flow + 15
  packet features; labels/identity/NIDS/capture-point excluded in code.
- Deterministic packet-to-flow alignment (`ingest/alignment.py`),
  ambiguous matches never forced.
- Temporal state construction (`state/builder.py`): UTC epoch-aligned
  configurable windows, separate flow/packet/label blocks, explicit
  missingness/coverage, empty windows emitted.
- Reproducibility (`repro.py`, CLI manifests): checksums, config
  fingerprint, resumable cache outside git; CLI refuses data outputs
  inside a git worktree by default.
- CLI entry points `sentinelgraph-ingest-flows` and
  `sentinelgraph-build-states`; architecture/execution docs in
  `docs/v2/data_pipeline.md`.
- 34 tests total (synthetic fixtures only), including Phase 1 audit
  regression, leakage allowlist, chunked equivalence, determinism,
  whole-prefix recovery acceptance/rejection, invalid label tuples,
  empty-direction sentinel, and canonical-equivalent deduplication.

## Evidence

- Full corpus accounting reconciles exactly on all 173 files:
  6,877,157 = 6,873,166 accepted + 0 quarantined + 3,991
  canonical-equivalent duplicates; 9,972 key collisions preserved.
  Counts are unchanged by the review corrections: strengthened recovery
  validation accepts the same 13,169 malformed rows (13,015 accepted
  recoverable + 154 duplicates), including 2,000 rows carrying the
  empty-`dst2src` zero sentinel (`phase2_data_quality.md`).
- Deduplication semantics audit (`scripts/audit_deduplication.py`,
  `phase2_deduplication_audit.json`): 0 of the 3,991 removed duplicates
  are exact source-record duplicates; all 3,991 are canonical-equivalent
  duplicates. All 3,991 differ from their retained twin in the MAC fields
  (`src_mac`/`dst_mac`) and 3,989 differ in the exporter ID (`id`).
  Among comparable fingerprint-excluded fields no other differences were
  measured (directional timestamps, OUIs, VLAN/tunnel, expiration id,
  comparable DPI/free-text), but 154 malformed duplicate occurrences have
  free-text fields that could not be compared, so the excluded-field
  differences are not conclusively limited to MAC fields and exporter ID.
  The MAC differences are consistent with multiple observation points,
  but the available evidence does not independently establish that
  explanation. Removal follows the documented canonical-equivalence
  definition.
- Sampled PCAP alignment: 234,222/234,334 parsed packets matched to
  exactly one flow (99.95%), 4 ambiguous, 108 unmatched; exact packet
  counts for 9,760/9,862 flows (`phase2_packet_alignment.md`).
- Benchmark: flow ingestion 10,535 rows/s sample, full corpus measured
  576.6 s; packet parsing 56,249 packets/s; peak RSS 380.0 MB
  (`phase2_benchmark.md`).
- Reproducibility: two documented state-build runs produced identical
  output SHA-256
  `46fb0ef7a5d464c0b1006d197ffa48d73b7171ecb3d9b48c7fc9b6650d33c691`
  (1,457 states at 60 s from the sampled capture and its flow file).
- Repository About description set to: "Research pipeline for
  leakage-controlled network telemetry and same-campaign future
  attack-presence experiments. Onset and early-warning claims are
  descoped; stage prediction remains exploratory." Re-verified
  2026-12-30 on a fresh public, logged-out fetch of the repository
  page: the page title, meta/og description and About text all show
  this wording, matching the API. An independent check that still
  displayed the old onset-hazard description is therefore attributed
  to a stale/cached page render, not to the stored metadata, which was
  not changed again. ("Onset hazard" still appears in the README body
  only in the sentence descoping it.)

## Acceptance gate

| Gate | Verdict | Evidence |
| --- | --- | --- |
| Ingestion | PASS | Deterministic parsing; recovery only after whole-prefix validation + audited label tuple, ambiguous corruption quarantined with reasons; synthetic tests |
| Accounting | PASS | Exact reconciliation, all 173 files, full corpus |
| Deduplication | PASS | 3,991 canonical-equivalent duplicates removed (0/3,991 exact source-record duplicates; 3,991 differ in MAC fields, 3,989 in exporter ID, 154 malformed occurrences have free-text fields that could not be compared, so differences are not conclusively limited to MAC/ID); 9,972 key collisions preserved/flagged; sums to audit's 13,963 |
| Features | PASS | Allowlist + provenance config; leakage exclusion enforced and tested |
| Packet pipeline | PASS | Sampled PCAP reproducible; coverage/malformed/unsupported reported |
| Alignment | PASS | Tests pass; 99.95% packets matched, ambiguous never forced |
| State construction | PASS | Identical inputs → identical states (hash-verified twice) |
| Missingness | PASS | Explicit `None` + coverage; empty-window means are `None` |
| Scalability | PASS | Sample benchmark + measured full-corpus run; estimates labelled |
| Testing | PASS | 34 tests, synthetic only |
| CI | PASS | ruff + mypy strict + pytest on Python 3.11/3.12 (PR checks) |
| Documentation | PASS | Architecture, feature schema, execution, limitations, reports |

## Limitations

- Packet evidence is one sampled capture; the 476.6 GB corpus was not
  mirrored and other captures are unverified.
- IPv6 extension headers are counted unsupported, not walked; IPv6
  fragmentation is explicit missing.
- Possible-retransmission is an indicator (repeated sequence+length),
  not proof.
- Flow ingestion is single-process Python at ~10.5k rows/s; full-corpus
  canonical JSONL writing was not benchmarked.
- Key collisions (9,972) must be handled explicitly by Phase 3 splits.
- Dataset licence remains unverified; no data or derived fixtures in git.

## Next stage

Stop. Phase 3 requires separate review and authorisation: freeze target
definitions, label construction, leakage controls and the chronological
split protocol including the sealed confirmation partition and exposure
ledger, before any model is trained.
