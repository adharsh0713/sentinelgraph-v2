"""Audit a built targets.jsonl without touching sealed outcomes.

Reports counts by campaign/partition/exclusion for development and
validation only; sealed rows are counted, never summarised by label.
Usage: python scripts/audit_targets.py --targets targets.jsonl
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", type=Path, required=True)
    args = parser.parse_args()
    rows = [json.loads(line) for line in args.targets.read_text().splitlines() if line]
    ids = [r["sample_id"] for r in rows]
    assert len(ids) == len(set(ids)), "duplicate sample ids"
    report: dict[str, object] = {
        "samples": len(rows),
        "by_campaign_partition": dict(Counter(
            f"{r['campaign']}/{r['partition'] or 'excluded'}" for r in rows)),
        "exclusion_reasons": dict(Counter(
            r["exclusion_reason"] for r in rows if r["exclusion_reason"])),
    }
    for part in ("development", "validation"):
        subset = [r for r in rows if r["partition"] == part]
        for campaign in ("APT", "AA"):
            sub = [r for r in subset if r["campaign"] == campaign]
            if sub:
                pos = sum(r["future_presence"] for r in sub)
                report[f"{part}/{campaign}"] = {
                    "origins": len(sub), "positive": pos,
                    "prevalence": round(pos / len(sub), 4),
                    "secondary_gap_origins": sum(
                        1 for r in sub if r["eligible_secondary_gap"]),
                }
    report["sealed_confirmation"] = {
        "origins_counted_only": sum(
            1 for r in rows if r["partition"] == "sealed_confirmation"),
        "labels_summarised": False,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
