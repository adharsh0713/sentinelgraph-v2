"""Emit the reproducible Phase 3 split manifest (hashes only, no data).

Links source-file checksums, config hashes, the collision inventory
and exclusion manifest, and actual generated target counts/hashes
from a targets_summary.json produced by scripts/build_targets.py.
Usage: python scripts/build_splits.py --targets-summary PATH
       [--out reports/v2/split_manifest.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import yaml

from sentinelgraph_v2 import __version__
from sentinelgraph_v2.repro import canonical_json
from sentinelgraph_v2.targets.collisions import ExclusionManifest
from sentinelgraph_v2.targets.core import TargetConfig

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path,
                        default=ROOT / "reports/v2/split_manifest.json")
    parser.add_argument("--targets-summary", type=Path, required=True,
                        help="targets_summary.json from scripts/build_targets.py")
    parser.add_argument("--collision-inventory", type=Path,
                        default=ROOT / "reports/v2/collision_group_inventory.jsonl")
    args = parser.parse_args()
    targets = yaml.safe_load((ROOT / "configs/targets.yaml").read_text())
    splits = yaml.safe_load((ROOT / "configs/splits.yaml").read_text())
    config = TargetConfig(
        window_seconds=targets["window"]["delta_seconds"],
        history_windows=targets["history_windows"],
        horizon_windows=targets["horizon_windows"],
        gap_windows=targets["secondary_sensitivity_target"]["gap_windows"],
        persistence_recent_windows=targets["persistence_baseline"]["recent_windows"],
    )
    dataset_manifest = json.loads(
        (ROOT / "data/manifests/dataset_manifest.json").read_text())
    flow_hashes = sorted(
        f["sha256"] for f in dataset_manifest["files"]
        if f["key"].endswith("_Flow_labeled.csv"))
    summary = json.loads(args.targets_summary.read_text())
    exclusion = ExclusionManifest.from_inventory_path(args.collision_inventory)
    if summary["collision_exclusion"]["collision_inventory_sha256"] != \
            exclusion.inventory_sha256:
        raise SystemExit("targets summary was built against a different "
                         "collision inventory; refusing inconsistent manifest")
    if summary["config"] != config.to_dict():
        raise SystemExit("targets summary config differs from configs/targets.yaml")
    boundaries = [p["end_ms"] for p in splits["partitions"][:-1]]
    manifest: dict[str, Any] = {
        "version": "phase3-v2-collision-exclusion",
        "package_version": __version__,
        "script": "scripts/build_splits.py",
        "partitions": splits["partitions"],
        "boundary_rule": "chronological 60/20/20 of capture duration, predeclared",
        "boundaries_ms": boundaries,
        "purge": {
            "rule": splits["boundary_purge"]["rule"],
            "derived_width_windows": config.history_windows + config.horizon_windows,
            "actual_purge_counts_by_reason": summary["purge_counts_by_reason"],
        },
        "collision_exclusion": summary["collision_exclusion"],
        "target_config": config.to_dict(),
        "config_hashes": {
            name: hashlib.sha256((ROOT / "configs" / name).read_bytes()).hexdigest()
            for name in ("targets.yaml", "splits.yaml", "label_registry.yaml")
        },
        "source_flow_file_count": len(flow_hashes),
        "source_flow_sha256": flow_hashes,
        "canonical_input_sha256": summary["canonical_input_sha256"],
        "canonical_records": summary["canonical_records"],
        "actual_generated_counts": {
            "samples": summary["samples"],
            "by_partition": summary["by_partition"],
            "by_campaign_partition": summary["by_campaign_partition"],
            "eligible_before_exclusion": summary["eligible_before_exclusion"],
            "eligible_after_exclusion": summary["eligible_after_exclusion"],
        },
        "targets_sha256": summary["targets_sha256"],
        "stage_sidecar_sha256": summary["stage_sidecar_sha256"],
        "targets_manifest_hash": summary["manifest_hash"],
        "sealed_confirmation_audit_exposed_not_unseen": True,
    }
    manifest["manifest_hash"] = hashlib.sha256(
        canonical_json(manifest).encode()).hexdigest()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in
                      ("version", "source_flow_file_count", "manifest_hash")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
