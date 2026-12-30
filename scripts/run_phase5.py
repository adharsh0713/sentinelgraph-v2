"""Phase 5 G1 feasibility + non-learned baselines (preregistered).

No learned model is trained. Sealed-period records are discarded by
timestamp before any label/feature use. Only aggregate summary JSON
is written to reports/v2/; derived samples stay in memory.
Usage: python scripts/run_phase5.py --data-dir DIR
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from sentinelgraph_v2 import __version__
from sentinelgraph_v2.evaluation.metrics import evaluate_scores
from sentinelgraph_v2.features.window_features import (
    CausalWindowAggregator,
    traffic_heuristic_score,
)
from sentinelgraph_v2.ingest.flow import discover_flow_files, ingest_flow_files
from sentinelgraph_v2.repro import canonical_json
from sentinelgraph_v2.targets.collisions import ExclusionManifest
from sentinelgraph_v2.targets.core import Partition, TargetConfig, TargetEvent
from sentinelgraph_v2.targets.global_presence import (
    UNKNOWN_CAMPAIGN,
    GlobalPresence,
    GlobalSample,
    build_global_presence,
    generate_global_samples,
    presence_episodes,
)

ROOT = Path(__file__).resolve().parents[1]
DATA = Path.home() / "workspace/projects/sentinelgraph-v2-data/unraveled"


def load_configs() -> tuple[TargetConfig, list[Partition], dict[str, Any]]:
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
        Partition(p["name"], p["start_ms"], p["end_ms"])
        for p in splits["partitions"]
        if p["name"] in ("development", "validation")
    ]
    return config, partitions, splits


def eligible(samples: list[GlobalSample], partition: str) -> list[GlobalSample]:
    return [s for s in samples if s.partition == partition]


def baseline_scores(
    pop: list[GlobalSample], series: Any
) -> dict[str, list[float]]:
    return {
        "global_current_persistence_oracle_reference": [
            float(s.current_presence) for s in pop
        ],
        "global_recent15_persistence_oracle_reference": [
            float(s.recent_presence) for s in pop
        ],
        "traffic_heuristic_label_blind": [
            traffic_heuristic_score(series, s.origin_window) for s in pop
        ],
    }


def blocks(pop: list[GlobalSample], scores: dict[str, list[float]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    size = math.ceil(len(pop) / 4) if pop else 0
    for index in range(4):
        chunk = pop[index * size:(index + 1) * size]
        if not chunk:
            continue
        lo, hi = index * size, index * size + len(chunk)
        y = [s.future_presence for s in chunk]
        out.append({
            "block": index + 1,
            "origins": len(chunk),
            "first_origin_ms": chunk[0].origin_ms,
            "last_origin_ms": chunk[-1].origin_ms,
            "positives": sum(y),
            "prevalence": sum(y) / len(y),
            "saturated_all_positive": sum(y) == len(y),
            "average_precision": {
                name: evaluate_scores(y, vals[lo:hi])["average_precision"]
                for name, vals in scores.items()
            },
        })
    return out


def population_stats(
    pop: list[GlobalSample],
    presence: GlobalPresence,
    config: TargetConfig,
    series: Any,
) -> dict[str, Any]:
    y = [s.future_presence for s in pop]
    scores = baseline_scores(pop, series)
    # Audit-only campaign contribution to positive future windows.
    contribution: Counter[str] = Counter()
    for s in pop:
        if not s.future_presence:
            continue
        campaigns: set[str] = set()
        for k in range(1, config.horizon_windows + 1):
            campaigns.update(presence.audit_sidecar.get(s.origin_window + k, ()))
        contribution["+".join(sorted(campaigns)) or "none"] += 1
    current_pos = [s for s in pop if s.current_presence]
    current_neg = [s for s in pop if not s.current_presence]
    longest_positive_run = 0
    run = 0
    for value in y:
        run = run + 1 if value else 0
        longest_positive_run = max(longest_positive_run, run)
    return {
        "origins": len(pop),
        "positives": sum(y),
        "negatives": len(y) - sum(y),
        "prevalence": sum(y) / len(y) if y else None,
        "random_prevalence_reference_ap": sum(y) / len(y) if y else None,
        "current_presence_origins": len(current_pos),
        "current_presence_share": len(current_pos) / len(pop) if pop else None,
        "future_prevalence_given_current_presence": (
            sum(s.future_presence for s in current_pos) / len(current_pos)
            if current_pos else None
        ),
        "future_prevalence_given_no_current_presence": (
            sum(s.future_presence for s in current_neg) / len(current_neg)
            if current_neg else None
        ),
        "longest_consecutive_positive_origin_run": longest_positive_run,
        "empty_current_window_origins": sum(
            1 for s in pop
            if not series.value("completed_flow_count", s.origin_window)
        ),
        "audit_only_positive_future_campaign_contribution": dict(
            sorted(contribution.items())
        ),
        "baselines": {
            name: evaluate_scores(y, vals) for name, vals in scores.items()
        },
        "temporal_blocks": blocks(pop, scores),
    }


def presence_window_stats(
    presence: GlobalPresence, partitions: list[Partition], config: TargetConfig
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for part in partitions:
        windows = sorted(
            w for w in presence.windows
            if part.start_ms <= w * config.window_ms
            and (w + 1) * config.window_ms <= part.end_ms
        )
        total_windows = (part.end_ms - part.start_ms) // config.window_ms
        episodes = presence_episodes(windows)
        gaps = [
            episodes[i + 1][0] - episodes[i][1] - 1
            for i in range(len(episodes) - 1)
        ]
        campaign_windows: Counter[str] = Counter()
        for w in windows:
            for campaign in presence.audit_sidecar.get(w, ()):
                campaign_windows[campaign] += 1
        out[part.name] = {
            "partition_windows_approx": int(total_windows),
            "presence_windows": len(windows),
            "presence_window_share": len(windows) / total_windows,
            "presence_episodes": len(episodes),
            "episode_length_windows_median": (
                statistics.median([e - s + 1 for s, e in episodes])
                if episodes else None
            ),
            "episode_length_windows_max": (
                max(e - s + 1 for s, e in episodes) if episodes else None
            ),
            "gap_windows_median": statistics.median(gaps) if gaps else None,
            "gap_windows_max": max(gaps) if gaps else None,
            "audit_only_presence_windows_by_campaign": dict(
                sorted(campaign_windows.items())
            ),
        }
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA)
    parser.add_argument(
        "--out", type=Path, default=ROOT / "reports/v2/phase5_g1_summary.json"
    )
    args = parser.parse_args()
    config, partitions, splits = load_configs()
    validation_end = partitions[-1].end_ms
    manifest = ExclusionManifest.from_inventory_path(
        ROOT / "reports/v2/collision_group_inventory.jsonl"
    )
    aggregator = CausalWindowAggregator(
        window_ms=config.window_ms,
        excluded_fingerprints=manifest.member_fingerprints,
    )
    events: list[TargetEvent] = []
    records_pre_sealed = 0
    files = discover_flow_files(args.data_dir)
    _accountings, records = ingest_flow_files(files, base_dir=args.data_dir)
    for record in records:
        if record.first_seen_ms >= validation_end:
            continue  # sealed-period record: discarded before any use
        records_pre_sealed += 1
        aggregator.add(record)
        events.append(TargetEvent(
            record.first_seen_ms, record.last_seen_ms,
            record.labels, record.fingerprint,
        ))
    first_window = splits["capture_start_ms"] // config.window_ms
    last_window = validation_end // config.window_ms - config.horizon_windows - 1
    series = aggregator.build(first_window - config.history_windows, last_window)

    variants: dict[str, Any] = {}
    for name, include_unknown in (
        ("primary_include_unknown_signature", True),
        ("sensitivity_exclude_unknown_signature", False),
    ):
        presence = build_global_presence(
            events, config, manifest.member_fingerprints,
            include_unknown_campaign=include_unknown,
        )
        samples = generate_global_samples(
            presence, config, partitions, first_window, last_window
        )
        digest = hashlib.sha256()
        for sample in samples:
            if sample.partition in ("development", "validation"):
                digest.update((canonical_json(sample.to_dict()) + "\n").encode())
        variants[name] = {
            "counters": presence.counters,
            "first_observed_presence_window": (
                min(presence.windows) if presence.windows else None
            ),
            "presence_windows_pre_sealed": len(presence.windows),
            "unknown_campaign_presence_windows": sum(
                1 for c in presence.audit_sidecar.values()
                if UNKNOWN_CAMPAIGN in c
            ),
            "eligible_samples_sha256": digest.hexdigest(),
            "exclusion_counts": dict(sorted(Counter(
                s.exclusion_reason for s in samples if s.exclusion_reason
            ).items())),
            "presence_window_stats": presence_window_stats(
                presence, partitions, config
            ),
            "populations": {
                part: population_stats(
                    eligible(samples, part), presence, config, series
                )
                for part in ("development", "validation")
            },
        }

    summary: dict[str, Any] = {
        "version": "phase5-g1-candidate-v1",
        "package_version": __version__,
        "script": "scripts/run_phase5.py",
        "preregistration": "docs/v2/phase5_formulation_preregistration.md",
        "learned_models_trained": "none",
        "config_hashes": {
            name: hashlib.sha256((ROOT / "configs" / name).read_bytes()).hexdigest()
            for name in (
                "targets.yaml", "splits.yaml", "baselines.yaml",
                "global_target.yaml",
            )
        },
        "collision_inventory_sha256": hashlib.sha256(
            (ROOT / "reports/v2/collision_group_inventory.jsonl").read_bytes()
        ).hexdigest(),
        "sealed_confirmation": "untouched_records_discarded_by_timestamp",
        "records_pre_sealed_used": records_pre_sealed,
        "records_excluded_collision_manifest_features": aggregator.records_excluded,
        "variants": variants,
    }
    summary["manifest_hash"] = hashlib.sha256(
        canonical_json(summary).encode()).hexdigest()
    args.out.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    primary = variants["primary_include_unknown_signature"]
    print(json.dumps({
        "counters": primary["counters"],
        "populations": {
            part: {
                k: stats[k] for k in (
                    "origins", "positives", "prevalence",
                    "current_presence_share",
                    "future_prevalence_given_current_presence",
                    "future_prevalence_given_no_current_presence",
                    "longest_consecutive_positive_origin_run",
                    "audit_only_positive_future_campaign_contribution",
                )
            } | {
                "ap": {
                    name: m["average_precision"]
                    for name, m in stats["baselines"].items()
                },
                "blocks": [
                    (b["prevalence"], b["average_precision"])
                    for b in stats["temporal_blocks"]
                ],
            }
            for part, stats in primary["populations"].items()
        },
        "presence_window_stats": primary["presence_window_stats"],
        "sensitivity_populations": {
            part: (stats["origins"], stats["positives"], stats["prevalence"])
            for part, stats in variants[
                "sensitivity_exclude_unknown_signature"
            ]["populations"].items()
        },
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
