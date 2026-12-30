"""Build Phase 3 target samples from canonical flow JSONL (Phase 2 output).

Boundary-purge collision families are excluded by canonical
fingerprint before presence/stage construction
(docs/v2/collision_exclusion_policy.md); a missing or inconsistent
collision inventory fails the build with no output. Derived labels
are written outside git. Deterministic: identical input and config
produce identical output bytes and SHA-256.
Usage: python scripts/build_targets.py --canonical flows.jsonl --out-dir DIR
       [--collision-inventory reports/v2/collision_group_inventory.jsonl]
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from sentinelgraph_v2 import __version__
from sentinelgraph_v2.ingest.flow import FlowLabels
from sentinelgraph_v2.repro import canonical_json
from sentinelgraph_v2.targets.collisions import ExclusionManifest
from sentinelgraph_v2.targets.core import (
    Partition,
    Sample,
    TargetConfig,
    TargetEvent,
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


def _eligible_stats(samples: list[Sample]) -> dict[str, Any]:
    """Actual eligible counts; sealed labels counted only, never summarised."""
    stats: dict[str, Any] = {}
    for part in ("development", "validation", "sealed_confirmation"):
        for campaign in ("APT", "AA"):
            sub = [s for s in samples
                   if s.partition == part and s.campaign == campaign]
            if part == "sealed_confirmation":
                stats[f"{part}/{campaign}"] = {"origins_counted_only": len(sub)}
            elif sub:
                pos = sum(s.future_presence for s in sub)
                gap = [s for s in sub if s.eligible_secondary_gap]
                stats[f"{part}/{campaign}"] = {
                    "a1_origins": len(sub),
                    "a1_positive": pos,
                    "a1_prevalence": round(pos / len(sub), 6),
                    "a3_origins": len(gap),
                    "a3_positive": sum(s.future_presence for s in gap),
                    "a3_prevalence": (round(
                        sum(s.future_presence for s in gap) / len(gap), 6)
                        if gap else None),
                }
    return stats


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--canonical", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--collision-inventory", type=Path,
                        default=ROOT / "reports/v2/collision_group_inventory.jsonl")
    args = parser.parse_args()
    for parent in [args.out_dir.resolve(), *args.out_dir.resolve().parents]:
        if (parent / ".git").exists():
            raise SystemExit("refusing to write derived labels inside a git worktree")
    # Fail safe before reading data or writing anything.
    manifest_excl = ExclusionManifest.from_inventory_path(args.collision_inventory)
    config, partitions, _, splits = load_configs()

    events: list[TargetEvent] = []
    fingerprint_counts: Counter[str] = Counter()
    canonical_digest = hashlib.sha256()
    with args.canonical.open("rb") as fh:
        for raw_line in fh:
            canonical_digest.update(raw_line)
            if not raw_line.strip():
                continue
            rec = json.loads(raw_line)
            lab = rec["labels"]
            fingerprint = str(rec["fingerprint"])
            fingerprint_counts[fingerprint] += 1
            events.append(TargetEvent(
                int(rec["first_seen_ms"]), int(rec["last_seen_ms"]),
                FlowLabels(lab["activity"], lab["stage"],
                           lab["defender_response"], lab["signature"]),
                fingerprint,
            ))
    # Every excluded member must be present exactly once, else no output.
    manifest_excl.validate_against_records(fingerprint_counts)
    excluded_fps = manifest_excl.member_fingerprints
    excluded_events = [e for e in events if e.fingerprint in excluded_fps]

    first_window = splits["capture_start_ms"] // config.window_ms
    last_window = splits["capture_end_ms"] // config.window_ms

    presence_before, _ = build_presence(events, config)
    samples_before = generate_samples(
        presence_before, config, partitions, first_window, last_window)
    presence, excluded = build_presence(events, config, excluded_fps)
    samples = generate_samples(presence, config, partitions, first_window, last_window)
    windows_removed = {
        c: len(presence_before[c] - presence[c]) for c in presence_before
    }
    changed = [
        (b, a) for b, a in zip(samples_before, samples, strict=True)
        if (b.current_presence, b.recent_presence, b.future_presence,
            b.eligible_secondary_gap, b.partition)
        != (a.current_presence, a.recent_presence, a.future_presence,
            a.eligible_secondary_gap, a.partition)
    ]

    args.out_dir.mkdir(parents=True, exist_ok=True)
    out = args.out_dir / "targets.jsonl"
    digest = hashlib.sha256()
    with out.open("w", encoding="utf-8") as fh:
        for sample in samples:
            line = canonical_json(sample.to_dict()) + "\n"
            fh.write(line)
            digest.update(line.encode())
    sidecar = build_stage_sidecar(events, config, excluded_fps)
    sidecar_before = build_stage_sidecar(events, config)
    stage_out = args.out_dir / "stage_sidecar.jsonl"
    stage_digest = hashlib.sha256()
    with stage_out.open("w", encoding="utf-8") as fh:
        for (campaign, window), stages in sidecar.items():
            line = canonical_json(
                {"campaign": campaign, "window": window,
                 "stages": list(stages)}) + "\n"
            fh.write(line)
            stage_digest.update(line.encode())

    dataset_manifest = json.loads(
        (ROOT / "data/manifests/dataset_manifest.json").read_text())
    flow_hashes = sorted(
        f["sha256"] for f in dataset_manifest["files"]
        if f["key"].endswith("_Flow_labeled.csv"))
    summary: dict[str, Any] = {
        "version": "phase3-v2-collision-exclusion",
        "package_version": __version__,
        "script": "scripts/build_targets.py",
        "canonical_input_sha256": canonical_digest.hexdigest(),
        "canonical_records": len(events),
        "source_flow_file_count": len(flow_hashes),
        "source_flow_sha256": flow_hashes,
        "config_hashes": {
            name: hashlib.sha256((ROOT / "configs" / name).read_bytes()).hexdigest()
            for name in ("targets.yaml", "splits.yaml", "label_registry.yaml")
        },
        "config": config.to_dict(),
        "collision_exclusion": {
            **manifest_excl.to_dict(),
            "excluded_records_found_in_input": len(excluded_events),
            "excluded_malicious_records": sum(
                1 for e in excluded_events if e.labels.malicious),
            "excluded_benign_records": sum(
                1 for e in excluded_events if not e.labels.malicious),
            "presence_windows_removed_by_campaign": windows_removed,
            "samples_changed_by_exclusion": len(changed),
            "stage_sidecar_entries_before": len(sidecar_before),
            "stage_sidecar_entries_after": len(sidecar),
        },
        "samples": len(samples),
        "by_partition": dict(sorted(Counter(
            s.partition or "excluded" for s in samples).items())),
        "by_campaign_partition": dict(sorted(Counter(
            f"{s.campaign}/{s.partition or 'excluded'}" for s in samples).items())),
        "purge_counts_by_reason": dict(sorted(Counter(
            s.exclusion_reason for s in samples if s.exclusion_reason).items())),
        "label_exclusions": dict(sorted(excluded.items())),
        "eligible_before_exclusion": _eligible_stats(samples_before),
        "eligible_after_exclusion": _eligible_stats(samples),
        "targets_sha256": digest.hexdigest(),
        "stage_sidecar_sha256": stage_digest.hexdigest(),
        "sealed_confirmation_audit_exposed_not_unseen": True,
    }
    summary["manifest_hash"] = hashlib.sha256(
        canonical_json(summary).encode()).hexdigest()
    (args.out_dir / "targets_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.out_dir / "targets_manifest.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in (
        "samples", "by_partition", "purge_counts_by_reason",
        "collision_exclusion", "eligible_before_exclusion",
        "eligible_after_exclusion", "targets_sha256", "stage_sidecar_sha256",
        "manifest_hash")}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
