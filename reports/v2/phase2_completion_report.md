# Phase 2 completion report — canonical flow and packet pipeline

Date: 2026-12-29. Gate: **PASS** (table below), submitted for review in a
pull request; not merged by this report. No model was trained. Scope
unchanged: same-campaign future-presence only, persistence mandatory,
onset/early-warning descoped, stage prediction exploratory, no second
dataset, dataset licence unverified with no redistribution, host logs
excluded.

## Delivered

- Canonical flow ingestion (`ingest/flow.py`): schema validation,
  recoverable/quarantine handling with machine-readable reasons, exact
  per-file accounting, fingerprint deduplication with key-collision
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
- 25 tests total (synthetic fixtures only), including Phase 1 audit
  regression, leakage allowlist, chunked equivalence, determinism.

## Evidence

- Full corpus accounting reconciles exactly on all 173 files:
  6,877,157 = 6,873,166 accepted + 0 quarantined + 3,991 verified
  duplicates; 9,972 key collisions preserved
  (`phase2_data_quality.md`).
- Sampled PCAP alignment: 234,222/234,334 parsed packets matched to
  exactly one flow (99.95%), 4 ambiguous, 108 unmatched; exact packet
  counts for 9,760/9,862 flows (`phase2_packet_alignment.md`).
- Benchmark: flow ingestion 10,516 rows/s sample, full corpus measured
  584.2 s; packet parsing 55,781 packets/s; peak RSS 379.9 MB
  (`phase2_benchmark.md`).
- Reproducibility: two documented state-build runs produced identical
  output SHA-256
  `46fb0ef7a5d464c0b1006d197ffa48d73b7171ecb3d9b48c7fc9b6650d33c691`
  (1,457 states at 60 s from the sampled capture and its flow file).
- Repository About description corrected to remove onset-hazard and
  progression forecasting claims.

## Acceptance gate

| Gate | Verdict | Evidence |
| --- | --- | --- |
| Ingestion | PASS | Deterministic parsing; malformed rows recovered-flagged or quarantined with reasons; synthetic tests |
| Accounting | PASS | Exact reconciliation, all 173 files, full corpus |
| Deduplication | PASS | 3,991 exact duplicates removed; 9,972 key collisions preserved/flagged; sums to audit's 13,963 |
| Features | PASS | Allowlist + provenance config; leakage exclusion enforced and tested |
| Packet pipeline | PASS | Sampled PCAP reproducible; coverage/malformed/unsupported reported |
| Alignment | PASS | Tests pass; 99.95% packets matched, ambiguous never forced |
| State construction | PASS | Identical inputs → identical states (hash-verified twice) |
| Missingness | PASS | Explicit `None` + coverage; empty-window means are `None` |
| Scalability | PASS | Sample benchmark + measured full-corpus run; estimates labelled |
| Testing | PASS | 25 tests, synthetic only |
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
