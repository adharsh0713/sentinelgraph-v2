"""Emit the reproducible Phase 3 split manifest (hashes only, no data).

Usage: python scripts/build_splits.py [--out reports/v2/split_manifest.json]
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
from sentinelgraph_v2.targets.core import TargetConfig

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path,
                        default=ROOT / "reports/v2/split_manifest.json")
    args = parser.parse_args()
    targets = yaml.safe_load((ROOT / "configs/targets.yaml").read_text())
    splits = yaml.safe_load((ROOT / "configs/splits.yaml").read_text())
    config = TargetConfig(
        window_seconds=targets["window"]["delta_seconds"],
        history_windows=targets["history_windows"],
        horizon_windows=targets["horizon_windows"],
    )
    dataset_manifest = json.loads(
        (ROOT / "data/manifests/dataset_manifest.json").read_text())
    flow_hashes = sorted(
        f["sha256"] for f in dataset_manifest["files"]
        if f["key"].endswith("_Flow_labeled.csv")
    )
    boundaries = [p["end_ms"] for p in splits["partitions"][:-1]]
    # Origins whose support crosses a boundary: exactly L+H per campaign.
    purge_per_boundary_per_campaign = config.history_windows + config.horizon_windows
    manifest: dict[str, Any] = {
        "version": "phase3-v1",
        "package_version": __version__,
        "script": "scripts/build_splits.py",
        "partitions": splits["partitions"],
        "boundary_rule": "chronological 60/20/20 of capture duration, predeclared",
        "purge": {
            "rule": splits["boundary_purge"]["rule"],
            "origins_purged_per_boundary_per_campaign": purge_per_boundary_per_campaign,
            "boundaries_ms": boundaries,
        },
        "target_config": config.to_dict(),
        "config_hashes": {
            name: hashlib.sha256((ROOT / "configs" / name).read_bytes()).hexdigest()
            for name in ("targets.yaml", "splits.yaml", "label_registry.yaml")
        },
        "source_flow_file_count": len(flow_hashes),
        "source_flow_sha256": flow_hashes,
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
