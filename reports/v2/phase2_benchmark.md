# Phase 2 performance and memory benchmark

Machine: this development VM (4 cores, ~7.8 GiB RAM), Python 3.12,
single process. Machine-readable output: `reports/v2/phase2_benchmark.json`
(`scripts/benchmark_pipeline.py`). Estimates are labelled as estimates.

## Measured

| Stage | Sample | Time | Rate |
| --- | --- | ---: | ---: |
| Flow ingestion (parse, validate, dedupe, fingerprint) | 304,501 rows, 6 files | 28.9 s | 10,535 rows/s |
| Packet parsing (sampled PCAP) | 234,334 IP packets | 4.2 s | 56,249 packets/s |
| Packet-to-flow alignment | 9,862 flows × 234,334 packets | 1.0 s | — |
| State construction (60 s windows) | 9,862 flows + 234,334 packets → 1,457 states | 1.1 s | — |

Peak RSS during the benchmark: 380.0 MB. Flow ingestion streams in chunks
and retains only deduplication hashes, so memory does not grow with corpus
size beyond the fingerprint/key hash tables.

## Full-corpus accounting run (measured, not estimated)

The full flow corpus (173 files, 6,877,157 rows) was ingested in
report-only mode in 576.6 s (~11,900 rows/s) after the PR #3 review
corrections, reconciling exactly; see `phase2_data_quality.md`. The
sample-based linear estimate was 652.8 s, conservative against the
measured full-corpus run. The deduplication semantics audit
(`scripts/audit_deduplication.py`, two passes) took 347.6 s. Writing canonical JSONL for the full corpus was
not benchmarked; it is I/O-bound and cached/resumable outside git.

Packet parsing at the measured rate implies roughly 30 minutes per
100 million packets single-process (estimate). The full 476.6 GB capture
corpus was not downloaded and no full-corpus packet estimate is claimed
from one sampled capture.

## Descriptive window evidence (label-blind)

From 303,993 accepted sample flows over 2.55 days, timestamps only — no
label or prediction metric consulted. For Phase 3 to consider, not a
choice made here:

| Window | Occupied | Empty share | Mean flows/occupied window |
| ---: | ---: | ---: | ---: |
| 10 s | 17,755 | 19.4% | 17.1 |
| 30 s | 6,822 | 7.1% | 44.6 |
| 60 s | 3,538 | 3.7% | 85.9 |
| 300 s | 715 | 2.7% | 425.2 |
| 900 s | 239 | 2.4% | 1,271.9 |
