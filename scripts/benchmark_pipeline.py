"""Benchmark Phase 2 ingestion/state construction on a representative sample.

Usage:
    python scripts/benchmark_pipeline.py --data-dir <unraveled-dir> \
        --pcap <capture.pcap> --pcap-flow-file <matching Flow_labeled.csv> \
        --out reports/v2/phase2_benchmark.json

Aggregates only; no dataset rows are written to the report.
"""

from __future__ import annotations

import argparse
import json
import resource
import time
from pathlib import Path

from sentinelgraph_v2.ingest.alignment import align_packets_to_flows
from sentinelgraph_v2.ingest.flow import (
    Deduplicator,
    FileAccounting,
    discover_flow_files,
    ingest_flow_files,
    iter_flow_file,
)
from sentinelgraph_v2.ingest.packet import PacketAccounting, iter_pcap
from sentinelgraph_v2.state.builder import StateConfig, build_states, descriptive_window_evidence


def _rss_mb() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--pcap-flow-file", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sample-files", type=int, default=6)
    args = parser.parse_args()

    files = discover_flow_files(args.data_dir)[: args.sample_files]
    started = time.perf_counter()
    accountings, records = ingest_flow_files(files, base_dir=args.data_dir)
    sample_stamps = [r.first_seen_ms for r in records]
    flow_seconds = time.perf_counter() - started
    sample_rows = sum(a.input_rows for a in accountings)

    started = time.perf_counter()
    packet_accounting = PacketAccounting()
    packets = list(iter_pcap(args.pcap, packet_accounting))
    packet_seconds = time.perf_counter() - started

    accounting = FileAccounting(source_file=args.pcap_flow_file.name)
    align_flows = list(iter_flow_file(args.pcap_flow_file, accounting, Deduplicator()))
    started = time.perf_counter()
    alignment = align_packets_to_flows(align_flows, packets)
    alignment_seconds = time.perf_counter() - started

    started = time.perf_counter()
    states = build_states(align_flows, packets, StateConfig(window_seconds=60))
    state_seconds = time.perf_counter() - started

    total_rows = 6_877_157  # Phase 1 audited corpus size
    report = {
        "sample_flow_files": len(files),
        "sample_input_rows": sample_rows,
        "sample_accepted": len(sample_stamps),
        "flow_ingest_seconds": round(flow_seconds, 3),
        "flow_rows_per_second": round(sample_rows / flow_seconds) if flow_seconds else None,
        "estimated_full_corpus_seconds": round(flow_seconds * total_rows / sample_rows, 1)
        if sample_rows else None,
        "estimate_note": "linear extrapolation from sample; labelled estimate, "
        "full accounting run reported separately in phase2_data_quality.md",
        "pcap_packets_parsed": len(packets),
        "packet_parse_seconds": round(packet_seconds, 3),
        "packet_parse_per_second": round(len(packets) / packet_seconds)
        if packet_seconds else None,
        "alignment_flows": len(align_flows),
        "alignment_seconds": round(alignment_seconds, 3),
        "alignment": alignment.to_dict(),
        "packet_accounting": packet_accounting.to_dict(),
        "states_60s": len(states),
        "state_build_seconds": round(state_seconds, 3),
        "peak_rss_mb": round(_rss_mb(), 1),
        "window_evidence_label_blind": descriptive_window_evidence(
            sample_stamps, [10, 30, 60, 300, 900]
        ),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: report[k] for k in (
        "sample_input_rows", "flow_rows_per_second", "estimated_full_corpus_seconds",
        "pcap_packets_parsed", "packet_parse_per_second", "peak_rss_mb")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
