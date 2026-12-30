"""Audit flow-key collision families; emit hash-only inventory.

A family shares the Phase 2 flow key (identity + first_seen). Families
with one canonical fingerprint are canonical-equivalent duplicate
groups (deduplicated before splitting); families with distinct
fingerprints are key collisions (preserved). Raw identities never
leave this process: family ids hash member fingerprints only.
Usage: python scripts/audit_collisions.py --data-dir DIR
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

import yaml

from sentinelgraph_v2.features.schema import FLOW_FEATURE_NAMES
from sentinelgraph_v2.ingest.flow import EXPECTED_HEADER, discover_flow_files

ROOT = Path(__file__).resolve().parents[1]
KEEP = [EXPECTED_HEADER.index(n) for n in
        ("src_ip", "dst_ip", "bidirectional_first_seen_ms",
         "bidirectional_last_seen_ms") + FLOW_FEATURE_NAMES]


def _h(parts: list[bytes]) -> int:
    return int.from_bytes(hashlib.blake2b(b"|".join(parts), digest_size=8).digest(), "big")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path,
                        default=ROOT / "reports/v2/collision_group_inventory.jsonl")
    args = parser.parse_args()
    splits = yaml.safe_load((ROOT / "configs/splits.yaml").read_text())
    boundaries = [p["end_ms"] for p in splits["partitions"][:-1]]
    families: dict[int, list[tuple[int, int, int]]] = {}
    total = 0
    for path in discover_flow_files(args.data_dir):
        with path.open("rb") as fh:
            fh.readline()
            for line in fh:
                if not line.strip():
                    continue
                total += 1
                p = line.rstrip(b"\r\n").split(b",")
                first, last = int(p[14]), int(p[15])
                key = _h([p[2], p[6], p[5], p[9], p[10], p[14]])
                fp = _h([p[i] for i in KEEP] + p[-4:])
                families.setdefault(key, []).append((fp, first, last))
    inventory: list[dict[str, object]] = []
    kinds: Counter[str] = Counter()
    for members in families.values():
        if len(members) == 1:
            kinds["singleton"] += 1
            continue
        fps = sorted({m[0] for m in members})
        first = min(m[1] for m in members)
        last = max(m[2] for m in members)
        if len(fps) == 1:
            kinds["canonical_equivalent_duplicate_group"] += 1
            continue
        crosses = any(first < b <= last for b in boundaries)
        kinds["key_collision_crossing_boundary" if crosses else "key_collision"] += 1
        inventory.append({
            "family_id": hashlib.sha256(
                ",".join(str(f) for f in fps).encode()).hexdigest()[:24],
            "records": len(members),
            "distinct_fingerprints": len(fps),
            "first_seen_ms": first,
            "span_ms": last - first,
            "intervals_overlap": True,  # same first_seen by construction
            "measurements_differ": True,
            "canonical_equivalent_duplicates_within": len(members) - len(fps),
            "crosses_split_boundary": crosses,
            "split_treatment": ("boundary_purge_family" if crosses
                                else "preserve_same_partition"),
        })
    inventory.sort(key=lambda r: str(r["family_id"]))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        for row in inventory:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    summary = {
        "input_rows": total,
        "key_families": len(families),
        "family_kinds": dict(sorted(kinds.items())),
        "collision_families_in_inventory": len(inventory),
        "inventory_sha256": hashlib.sha256(args.out.read_bytes()).hexdigest(),
    }
    (ROOT / "reports/v2/collision_group_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
