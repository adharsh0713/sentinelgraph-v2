"""Command-line entry points for Phase 2 ingestion and state generation.

Outputs (canonical records, states, caches) must live outside git; the CLI
refuses to write them inside a git worktree unless explicitly overridden
for synthetic test data.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from sentinelgraph_v2.ingest.alignment import align_packets_to_flows
from sentinelgraph_v2.ingest.flow import (
    Deduplicator,
    FileAccounting,
    discover_flow_files,
    ingest_flow_files,
    iter_flow_file,
    sort_records,
    write_canonical_jsonl,
)
from sentinelgraph_v2.ingest.packet import PacketAccounting, iter_pcap
from sentinelgraph_v2.repro import canonical_json, run_manifest, sha256_file
from sentinelgraph_v2.state.builder import StateConfig, build_states


def _guard_outside_git(out: Path, allow_in_repo: bool) -> None:
    if allow_in_repo:
        return
    for parent in [out.resolve(), *out.resolve().parents]:
        if (parent / ".git").exists():
            raise SystemExit(
                f"refusing to write data output inside git worktree: {out} "
                "(use --allow-in-repo only for synthetic test data)"
            )


def _write_json(obj: Any, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def ingest_flows_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Canonical Unraveled flow ingestion")
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--chunk-rows", type=int, default=50_000)
    parser.add_argument("--report-only", action="store_true",
                        help="accounting only; do not write canonical records")
    parser.add_argument("--limit-files", type=int, default=None)
    parser.add_argument("--allow-in-repo", action="store_true")
    args = parser.parse_args(argv)
    _guard_outside_git(args.out_dir, args.allow_in_repo)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    files = discover_flow_files(args.data_dir)
    if args.limit_files:
        files = files[: args.limit_files]
    if not files:
        raise SystemExit(f"no flow files under {args.data_dir}")
    config = {"chunk_rows": args.chunk_rows, "report_only": args.report_only,
              "files": [str(f.relative_to(args.data_dir)) for f in files]}
    started = time.perf_counter()
    accountings, records = ingest_flow_files(files, base_dir=args.data_dir,
                                             chunk_rows=args.chunk_rows)
    written = 0
    if args.report_only:
        for _ in records:
            written += 1
    else:
        # Resumable cache: skip rewriting when manifest fingerprint matches.
        manifest_path = args.out_dir / "ingest_manifest.json"
        out_path = args.out_dir / "canonical_flows.jsonl"
        manifest = run_manifest(config, files)
        if (manifest_path.exists() and out_path.exists()
                and json.loads(manifest_path.read_text()).get("config_fingerprint")
                == manifest["config_fingerprint"]):
            print("cache hit: canonical flows unchanged", file=sys.stderr)
            for _ in records:
                written += 1
        else:
            written = write_canonical_jsonl(records, out_path)
            manifest["output"] = {"file": out_path.name, "records": written,
                                  "sha256": sha256_file(out_path)}
            _write_json(manifest, manifest_path)
    elapsed = time.perf_counter() - started
    report = {
        "files": [a.to_dict() for a in accountings],
        "totals": {
            "input_rows": sum(a.input_rows for a in accountings),
            "accepted": sum(a.accepted for a in accountings),
            "recoverable_subset_of_accepted": sum(a.recoverable for a in accountings),
            "quarantined": sum(a.quarantined for a in accountings),
            "duplicates_removed": sum(a.duplicates_removed for a in accountings),
            "duplicates_different_source_file": sum(
                a.duplicates_different_source_file for a in accountings),
            "key_collisions_preserved": sum(
                a.key_collisions_preserved for a in accountings),
            "accepted_malicious": sum(a.accepted_malicious for a in accountings),
            "all_files_reconcile": all(a.reconciles() for a in accountings),
        },
        "records_written_or_counted": written,
        "elapsed_seconds": round(elapsed, 3),
    }
    _write_json(report, args.out_dir / "flow_ingestion_report.json")
    totals = report["totals"]
    assert isinstance(totals, dict)
    print(canonical_json(totals))
    return 0 if totals["all_files_reconcile"] else 1


def build_states_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build deterministic window states")
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--window-seconds", type=int, default=60)
    parser.add_argument("--pcap", type=Path, default=None)
    parser.add_argument("--pcap-flow-file", type=Path, default=None,
                        help="restrict flows to this file (packet alignment sample)")
    parser.add_argument("--limit-files", type=int, default=None)
    parser.add_argument("--allow-in-repo", action="store_true")
    args = parser.parse_args(argv)
    _guard_outside_git(args.out, args.allow_in_repo)
    if args.pcap_flow_file:
        accounting = FileAccounting(source_file=args.pcap_flow_file.name)
        flows = sort_records(list(iter_flow_file(args.pcap_flow_file, accounting,
                                                 Deduplicator())))
    else:
        files = discover_flow_files(args.data_dir)
        if args.limit_files:
            files = files[: args.limit_files]
        _accountings, records = ingest_flow_files(files, base_dir=args.data_dir)
        flows = sort_records(list(records))
    packets = []
    packet_accounting = PacketAccounting()
    if args.pcap:
        packets = list(iter_pcap(args.pcap, packet_accounting))
    states = build_states(flows, packets, StateConfig(window_seconds=args.window_seconds))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        for state in states:
            fh.write(canonical_json(state) + "\n")
    summary: dict[str, Any] = {
        "flows": len(flows), "packets": len(packets), "states": len(states),
        "window_seconds": args.window_seconds,
        "packet_accounting": packet_accounting.to_dict() if args.pcap else None,
        "output_sha256": sha256_file(args.out),
    }
    if args.pcap:
        summary["alignment"] = align_packets_to_flows(flows, packets).to_dict()
    print(canonical_json(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(ingest_flows_main())
