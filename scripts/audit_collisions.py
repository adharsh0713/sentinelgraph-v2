"""Audit flow-key collision families; emit hash-only inventory.

Families are built from Phase 2 canonical records (accepted,
canonical-equivalent duplicates already deduplicated by ingestion):
records sharing the Phase 2 flow key (identity + first_seen) with
distinct canonical fingerprints are key collisions. Each inventory row
lists the sorted member canonical fingerprints so target generation
can exclude boundary-crossing families by fingerprint
(docs/v2/collision_exclusion_policy.md). Raw identities never leave
this process. Optionally also writes the canonical JSONL (outside
git) in the same pass for scripts/build_targets.py.
Usage: python scripts/audit_collisions.py --data-dir DIR
       [--canonical-out PATH]
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

import yaml

from sentinelgraph_v2.ingest.flow import discover_flow_files, ingest_flow_files
from sentinelgraph_v2.repro import canonical_json
from sentinelgraph_v2.targets.collisions import family_id_for

ROOT = Path(__file__).resolve().parents[1]


def _key_hash(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
              protocol: int, first_seen_ms: int) -> int:
    text = "|".join((src_ip, dst_ip, str(src_port), str(dst_port),
                     str(protocol), str(first_seen_ms)))
    return int.from_bytes(hashlib.blake2b(text.encode(), digest_size=16).digest(), "big")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path,
                        default=ROOT / "reports/v2/collision_group_inventory.jsonl")
    parser.add_argument("--canonical-out", type=Path, default=None,
                        help="also write canonical JSONL here (outside git)")
    parser.add_argument("--events-out", type=Path, default=None,
                        help="also write slim target events JSONL (outside git): "
                             "first/last, labels, fingerprint per canonical record")
    args = parser.parse_args()
    for out_path in (args.canonical_out, args.events_out):
        if out_path is None:
            continue
        for parent in [out_path.resolve(), *out_path.resolve().parents]:
            if (parent / ".git").exists():
                raise SystemExit("refusing to write canonical records inside git")
        out_path.parent.mkdir(parents=True, exist_ok=True)
    splits = yaml.safe_load((ROOT / "configs/splits.yaml").read_text())
    boundaries = [p["end_ms"] for p in splits["partitions"][:-1]]

    files = discover_flow_files(args.data_dir)
    accountings, records = ingest_flow_files(files, base_dir=args.data_dir)
    first_member: dict[int, tuple[str, int, int]] = {}
    families: dict[int, list[tuple[str, int, int]]] = {}
    accepted = 0
    canonical_fh = (args.canonical_out.open("w", encoding="utf-8")
                    if args.canonical_out is not None else None)
    events_fh = (args.events_out.open("w", encoding="utf-8")
                 if args.events_out is not None else None)
    try:
        for record in records:
            accepted += 1
            if canonical_fh is not None:
                canonical_fh.write(canonical_json(record.to_canonical()) + "\n")
            if events_fh is not None:
                events_fh.write(json.dumps({
                    "first_seen_ms": record.first_seen_ms,
                    "last_seen_ms": record.last_seen_ms,
                    "labels": {"activity": record.labels.activity,
                               "stage": record.labels.stage,
                               "defender_response": record.labels.defender_response,
                               "signature": record.labels.signature},
                    "fingerprint": record.fingerprint,
                }, sort_keys=True) + "\n")
            key = _key_hash(record.identity.src_ip, record.identity.dst_ip,
                            record.identity.src_port, record.identity.dst_port,
                            record.identity.protocol, record.first_seen_ms)
            member = (record.fingerprint, record.first_seen_ms, record.last_seen_ms)
            if key in families:
                families[key].append(member)
            elif key in first_member:
                families[key] = [first_member.pop(key), member]
            else:
                first_member[key] = member
    finally:
        if canonical_fh is not None:
            canonical_fh.close()
        if events_fh is not None:
            events_fh.close()

    inventory: list[dict[str, object]] = []
    kinds: Counter[str] = Counter()
    for members in families.values():
        fps = sorted({m[0] for m in members})
        first = min(m[1] for m in members)
        last = max(m[2] for m in members)
        crosses = any(first < b <= last for b in boundaries)
        kinds["key_collision_crossing_boundary" if crosses else "key_collision"] += 1
        inventory.append({
            "family_id": family_id_for(fps),
            "records": len(members),
            "distinct_fingerprints": len(fps),
            "member_fingerprints": fps,
            "members": [
                {"fingerprint": fp, "first_seen_ms": f, "last_seen_ms": last_ms}
                for fp, f, last_ms in sorted(members)
            ],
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
        "input_rows": sum(a.input_rows for a in accountings),
        "accepted_canonical_records": accepted,
        "quarantined": sum(a.quarantined for a in accountings),
        "canonical_equivalent_duplicates_removed": sum(
            a.duplicates_removed for a in accountings),
        "key_collisions_preserved": sum(
            a.key_collisions_preserved for a in accountings),
        "singleton_keys": len(first_member),
        "family_kinds": dict(sorted(kinds.items())),
        "collision_families_in_inventory": len(inventory),
        "boundary_purge_families": kinds["key_collision_crossing_boundary"],
        "boundary_purge_records": sum(
            int(str(r["records"])) for r in inventory
            if r["split_treatment"] == "boundary_purge_family"),
        "member_mapping": "Phase 2 canonical fingerprint per member; "
                          "family_id = sha256(sorted member fingerprints)[:24]",
        "inventory_sha256": hashlib.sha256(args.out.read_bytes()).hexdigest(),
    }
    (ROOT / "reports/v2/collision_group_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
