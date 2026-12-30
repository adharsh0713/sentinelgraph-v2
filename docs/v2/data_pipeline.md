# Data pipeline architecture (Phase 2)

Canonical, deterministic, leakage-free telemetry pipeline. No model is
trained in this phase; host logs are excluded from inputs and supervision
(labelled host logs were not distributed and clock offsets are unverified).

```
flow CSVs ──> ingest/flow.py ──> canonical FlowRecords ──┐
                                                          ├─> state/builder.py ─> window states
sampled PCAP ─> ingest/packet.py ─> PacketRecords ───────┘        (flow block,
        └─────> ingest/alignment.py (packet-to-flow evidence)      packet block,
                                                                   label block)
features/schema.py: allowlist + provenance (configs/features.yaml mirror)
repro.py: checksums, canonical JSON, run manifests
cli.py: sentinelgraph-ingest-flows, sentinelgraph-build-states
```

## Flow ingestion (`ingest/flow.py`)

- Source schema is validated against the discovered 89-column NFStream
  layout; a mismatched header quarantines the whole file with reason
  `header_mismatch` instead of guessing column meanings.
- Every row ends in exactly one class, and per file
  `input = accepted + quarantined + canonical-equivalent duplicates removed`
  reconciles exactly. Recoverable rows are a flagged subset of accepted.
- Malformed rows (13,169 in the corpus, unquoted commas in free-text
  fields) are recoverable only when the entire 77-field fixed-width prefix
  validates field by field — schema type/format, value ranges, IP/MAC/OUI
  identity formats with OUI matching the MAC prefix and `ip_version`
  matching both address families, and cross-field arithmetic invariants
  (directional packets/bytes/flag counts sum to bidirectional, durations
  equal last-minus-first, directional timestamps inside the bidirectional
  interval, min <= mean <= max statistics) — and the final four fields
  form an audited (Activity, Stage, DefenderResponse, Signature) tuple
  exactly. The free-text block is discarded as missing and the record
  flagged `recovered_malformed_free_text`. An extra delimiter inside the
  prefix shifts values into wrong-typed slots and fails these checks, so
  fields are never silently shifted; labels are taken positionally only
  after validation and never reconstructed or inferred from neighbouring
  columns. Ambiguous corruption is quarantined with a machine-readable
  reason (`recovery_prefix_*`).
- Core fields (ports, protocol, timestamps, packet count) missing or
  invalid quarantine the row. Non-core feature values that are missing
  (`nan`/empty) or invalid become explicit `None` plus a missing/invalid
  flag and per-file counts — never zero.
- Timestamps are epoch milliseconds UTC. Deterministic order is
  `(first_seen_ms, fingerprint)`; file order is sorted relative path.
- Deduplication fingerprint: BLAKE2b-128 over canonical identity,
  bidirectional timestamps, allowlisted feature values and labels. Twenty
  raw source fields are excluded from the fingerprint, enumerated with
  categories in `EXCLUDED_FROM_FINGERPRINT` (`ingest/flow.py`):
  bookkeeping (`id`, `expiration_id`), identity/topology (MACs, OUIs,
  `vlan_id`, `tunnel_id`), directional timestamps
  (`src2dst_*_seen_ms`, `dst2src_*_seen_ms`), and DPI/free-text strings
  (application name/category/guessed flag, requested server name,
  client/server fingerprints, `user_agent`, `content_type`). A fingerprint
  repeat is therefore a **canonical-equivalent duplicate** — identical
  canonical representation — not automatically an exact source-record
  duplicate; `scripts/audit_deduplication.py` measures how many removed
  duplicates differ from their retained twin in each excluded field (see
  the data-quality report). Duplicates are sub-classified as
  different-source-file when they appear in another file (for example in
  an overlapping folder; a different source file alone does not establish
  a different capture point). Same flow key (identity + first_seen)
  with a different fingerprint is a key collision: preserved and flagged.
  Legitimate repeats differ in first_seen and are untouched.
  Unclassifiable records are never removed.
- Ingestion streams in chunks (`chunk_rows`, buffering only; chunked vs
  unchunked equivalence is tested) and never loads the corpus into memory.
  Canonical JSONL output and its manifest (source checksums, config
  fingerprint, pipeline/package version, output checksum) are cached
  outside git and reused when the fingerprint matches. The CLI refuses to
  write data outputs inside a git worktree by default.

## Features (`features/schema.py`, `configs/features.yaml`)

Feature construction iterates the allowlist, never source columns, so
labels/identity cannot enter by accidental selection. Excluded with
reasons: `DefenderResponse`, `Signature`, `Activity`, `Stage`, NIDS
output, raw IPs/MACs/OUIs, VLAN/tunnel and capture-point identity,
timestamps (window index), DPI strings, hostnames, fingerprints,
user-agent and content-type. Retained flow behaviour: ports, protocol,
IP version, directional duration/packets/bytes, packet-size and
inter-arrival statistics, and directional TCP flag counts. Every retained
feature records source field, transformation, type, missing treatment,
origin, inference availability and identity/label status in
`configs/features.yaml` (kept in sync with code by a regression test).
Labels, identity (alignment/dedupe only) and provenance are separate
containers on every record.

## Packet ingestion (`ingest/packet.py`)

Stdlib-only classic-libpcap parser (Ethernet/raw-IP, µs/ns, either byte
order); no new dependency. Header features only — payload bytes are
counted, never retained: frame/IP length, TTL/hop-limit, IPv4
fragmentation, TCP window and flags, payload length, and a
possible-retransmission indicator (same flow+direction sequence and
payload length seen before; an indicator, not proof). IPv6 fragmentation
is explicit missing (extension headers are counted unsupported, not
walked). Malformed packets and unsupported ethertypes/protocols are
counted with reasons. Only the Phase 1 sampled capture is used; the
476.6 GB corpus is not mirrored.

## Alignment (`ingest/alignment.py`)

A packet matches a flow when the unordered 5-tuple agrees (either
direction) and its timestamp lies in
`[first_seen − tolerance, last_seen + tolerance]` (default 1000 ms).
Multiple candidate flows make the packet ambiguous — never force-matched.
Unmatched packets/flows and packet-count agreement with
`bidirectional_packets` are reported. See
`reports/v2/phase2_packet_alignment.md`.

## State construction (`state/builder.py`)

Windows align to the Unix epoch in UTC, `[kW, (k+1)W)`. Flow and packet
blocks stay separate (count, per-feature mean over present values,
coverage, missing counts); labels aggregate into a separate label block.
Empty windows emit zero counts, zero coverage and `None` means.
Window duration is configuration (`configs/pipeline.yaml`); history and
horizon remain unfrozen until Phase 3. Descriptive, label-blind window
evidence is reported in the benchmark; no window was chosen by prediction
metrics.

## Install and execution

```bash
pip install -e ".[dev]"
ruff check . && mypy src && pytest -q

# Full flow accounting (aggregates only in the report; data stays outside git)
sentinelgraph-ingest-flows --data-dir <unraveled-dir> \
  --out-dir <outside-git-dir> --report-only

# Canonical records with resumable cache
sentinelgraph-ingest-flows --data-dir <unraveled-dir> --out-dir <outside-git-dir>

# Deterministic states from the sampled capture + its flow file
sentinelgraph-build-states --data-dir <unraveled-dir> --out <outside-git>/states.jsonl \
  --window-seconds 60 \
  --pcap <unraveled-dir>/raw/network-captures/Week5_Day4_06242021/net1013x.pcap \
  --pcap-flow-file <unraveled-dir>/processed/network-flows/Week5_Day4_06242021/net1013x_Flow_labeled.csv

# Benchmark + alignment + window evidence (aggregate report)
python scripts/benchmark_pipeline.py --data-dir <unraveled-dir> \
  --pcap <capture.pcap> --pcap-flow-file <matching.csv> \
  --out reports/v2/phase2_benchmark.json
```

Identical input, configuration and software version produce identical
canonical records and states (canonical JSON serialisation, stable sort
and tie-breaks, checksums in manifests). Tests use synthetic fixtures
only; no dataset rows, PCAPs or derived fixtures are committed, and the
dataset licence remains unverified (no redistribution).
