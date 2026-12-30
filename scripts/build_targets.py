"""Build Phase 3 target samples from canonical flow JSONL (Phase 2 output).

Derived labels are written outside git. Deterministic: identical input
and config produce identical output bytes and SHA-256.
Usage: python scripts/build_targets.py --canonical flows.jsonl --out-dir DIR
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from sentinelgraph_v2.ingest.flow import FlowLabels
from sentinelgraph_v2.repro import canonical_json
from sentinelgraph_v2.targets.core import (
    Partition,
    TargetConfig,
    build_presence,
    build_stage_sidecar,
    generate_samples,
)

ROOT = Path(__file__).resolve().parents[1]


def load_configs() -> tuple[TargetConfig, list[Partition], dict[str, Any], dict[str, Any]]:
    targets = yaml.safe_load((ROOT / "configs/targets.yaml").read_text())
    splits = yaml.safe_load((ROOT / "configs/splits.yaml").read_text())
    config = TargetConfig(
        window_seconds=targets["window"]["delta_seconds"],
        history_windows=targets["history_windows"],
        horizon_windows=targets["horizon_windows"],
        gap_windows=targets["secondary_sensitivity_target"]["gap_windows"],
        persistence_recent_windows=targets["persistence_baseline"]["recent_windows"],
    )
    partitions = [
        Partition(p["name"], p["start_ms"], p["end_ms"]) for p in splits["partitions"]
    ]
    return config, partitions, targets, splits


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--canonical", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    for parent in [args.out_dir.resolve(), *args.out_dir.resolve().parents]:
        if (parent / ".git").exists():
            raise SystemExit("refusing to write derived labels inside a git worktree")
    config, partitions, _, splits = load_configs()
    events: list[tuple[int, int, FlowLabels]] = []
    with args.canonical.open(encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            lab = rec["labels"]
            events.append((
                rec["first_seen_ms"], rec["last_seen_ms"],
                FlowLabels(lab["activity"], lab["stage"],
                           lab["defender_response"], lab["signature"]),
            ))
    presence, excluded = build_presence(events, config)
    first_window = splits["capture_start_ms"] // config.window_ms
    last_window = splits["capture_end_ms"] // config.window_ms
    samples = generate_samples(presence, config, partitions, first_window, last_window)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out = args.out_dir / "targets.jsonl"
    digest = hashlib.sha256()
    with out.open("w", encoding="utf-8") as fh:
        for sample in samples:
            line = canonical_json(sample.to_dict()) + "\n"
            fh.write(line)
            digest.update(line.encode())
    sidecar = build_stage_sidecar(events, config)
    stage_out = args.out_dir / "stage_sidecar.jsonl"
    with stage_out.open("w", encoding="utf-8") as fh:
        for (campaign, window), stages in sidecar.items():
            fh.write(canonical_json(
                {"campaign": campaign, "window": window, "stages": list(stages)}) + "\n")
    summary = {
        "samples": len(samples),
        "by_partition": dict(Counter(s.partition or "excluded" for s in samples)),
        "exclusion_reasons": dict(Counter(
            s.exclusion_reason for s in samples if s.exclusion_reason)),
        "label_exclusions": excluded,
        "targets_sha256": digest.hexdigest(),
        "config": config.to_dict(),
    }
    (args.out_dir / "targets_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
