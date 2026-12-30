"""Phase 4 baseline experiments (preregistered; sealed untouched).

Single deterministic pass: ingest canonical flows, discard records
starting at/after the validation end boundary by timestamp before
any label/feature use (sealed partition is never loaded for
development), build causal completion-window features and Phase 3
A1 samples for development/validation only, train fixed baselines
on development APT, evaluate validation APT (primary) and AA
(separate diagnostic). Derived matrices stay in memory / outside
git; only aggregate results JSON is written to reports/v2/.
Usage: python scripts/run_phase4.py --data-dir DIR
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
    current_window_features,
    history_summary_features,
    traffic_heuristic_score,
)
from sentinelgraph_v2.ingest.flow import discover_flow_files, ingest_flow_files
from sentinelgraph_v2.ingest.packet import PacketAccounting, iter_pcap
from sentinelgraph_v2.models.baselines import (
    predict_scores,
    train_hist_gradient_boosting,
    train_logistic,
)
from sentinelgraph_v2.repro import canonical_json
from sentinelgraph_v2.targets.collisions import ExclusionManifest
from sentinelgraph_v2.targets.core import (
    Partition,
    Sample,
    TargetConfig,
    TargetEvent,
    build_presence,
    generate_samples,
    persistence_prediction,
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


def eligible(samples: list[Sample], partition: str, campaign: str) -> list[Sample]:
    return [
        s for s in samples if s.partition == partition and s.campaign == campaign
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA)
    parser.add_argument(
        "--out", type=Path, default=ROOT / "reports/v2/phase4_results.json"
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
    durations: list[int] = []
    crossing_window = 0
    records_pre_sealed = 0
    files = discover_flow_files(args.data_dir)
    _accountings, records = ingest_flow_files(files, base_dir=args.data_dir)
    for record in records:
        if record.first_seen_ms >= validation_end:
            continue  # sealed-period record: discarded before any use
        records_pre_sealed += 1
        durations.append(record.last_seen_ms - record.first_seen_ms)
        if record.first_seen_ms // config.window_ms != (
            record.last_seen_ms // config.window_ms
        ):
            crossing_window += 1
        aggregator.add(record)
        events.append(
            TargetEvent(
                record.first_seen_ms, record.last_seen_ms,
                record.labels, record.fingerprint,
            )
        )
    presence, label_exclusions = build_presence(
        events, config, manifest.member_fingerprints
    )
    first_window = splits["capture_start_ms"] // config.window_ms
    # Last origin whose complete support lies within validation.
    last_window = validation_end // config.window_ms - config.horizon_windows - 1
    samples = generate_samples(
        presence, config, partitions, first_window, last_window
    )
    series = aggregator.build(first_window - config.history_windows, last_window)

    populations = {
        "development_APT": eligible(samples, "development", "APT"),
        "validation_APT": eligible(samples, "validation", "APT"),
        "validation_AA": eligible(samples, "validation", "AA"),
    }

    # --- Identifiability: identical global input per origin ---
    by_origin: dict[int, dict[str, Sample]] = {}
    for sample in samples:
        if sample.partition in ("development", "validation"):
            by_origin.setdefault(sample.origin_window, {})[sample.campaign] = sample
    shared = [v for v in by_origin.values() if len(v) == 2]
    conflicts = [
        v for v in shared
        if v["APT"].future_presence != v["AA"].future_presence
    ]
    identifiability = {
        "representation": "global_label_blind_network_state",
        "input_flows_selected_by_signature": False,
        "shared_eligible_origins_both_campaigns": len(shared),
        "conflicting_label_shared_origins": len(conflicts),
        "agreeing_shared_origins": len(shared) - len(conflicts),
        "conflict_share_of_shared": (
            len(conflicts) / len(shared) if shared else None
        ),
        "shared_by_partition": dict(sorted(Counter(
            v["APT"].partition or "?" for v in shared).items())),
        "conflicts_by_partition": dict(sorted(Counter(
            v["APT"].partition or "?" for v in conflicts).items())),
    }

    durations_sorted = sorted(durations)
    causality = {
        "records_pre_sealed_used": records_pre_sealed,
        "records_excluded_collision_manifest": aggregator.records_excluded,
        "flows_crossing_window_boundary": crossing_window,
        "flows_crossing_window_boundary_share": crossing_window / records_pre_sealed,
        "flows_duration_over_60s": sum(1 for d in durations if d > 60_000),
        "flows_duration_over_60s_share": (
            sum(1 for d in durations if d > 60_000) / records_pre_sealed
        ),
        "duration_ms_median": statistics.median(durations_sorted),
        "duration_ms_p99": durations_sorted[int(0.99 * len(durations_sorted))],
        "duration_ms_max": durations_sorted[-1],
        "phase4_assignment": "completion_window_last_seen",
    }

    # --- Features ---
    def matrices(pop: list[Sample]) -> dict[str, Any]:
        current, current_names = [], []
        history, history_names = [], []
        for sample in pop:
            values, current_names = current_window_features(
                series, sample.origin_window)
            current.append(values)
            values, history_names = history_summary_features(
                series, sample.origin_window, config.history_windows)
            history.append(values)
        return {
            "current": current, "current_names": current_names,
            "history": history, "history_names": history_names,
            "y": [s.future_presence for s in pop],
            "heuristic": [
                traffic_heuristic_score(series, s.origin_window) for s in pop
            ],
            "oracle_current": [
                float(persistence_prediction(s, "current_window")) for s in pop
            ],
            "oracle_recent15": [
                float(persistence_prediction(s, "recent_history")) for s in pop
            ],
        }

    data = {name: matrices(pop) for name, pop in populations.items()}
    train = data["development_APT"]
    models = {
        "logreg_current_window": train_logistic(train["current"], train["y"]),
        "logreg_history_summary": train_logistic(train["history"], train["y"]),
        "histgb_history_summary": train_hist_gradient_boosting(
            train["history"], train["y"]),
    }
    feature_kind = {
        "logreg_current_window": "current",
        "logreg_history_summary": "history",
        "histgb_history_summary": "history",
    }

    def score_population(name: str) -> dict[str, Any]:
        pop_data = data[name]
        scores: dict[str, list[float]] = {
            "oracle_persistence_current": pop_data["oracle_current"],
            "oracle_persistence_recent15": pop_data["oracle_recent15"],
            "traffic_heuristic": pop_data["heuristic"],
        }
        for model_name, model in models.items():
            scores[model_name] = predict_scores(
                model, pop_data[feature_kind[model_name]])
        return {
            model_name: evaluate_scores(pop_data["y"], model_scores)
            for model_name, model_scores in scores.items()
        }, scores

    results: dict[str, Any] = {}
    all_scores: dict[str, dict[str, list[float]]] = {}
    for name in populations:
        results[name], all_scores[name] = score_population(name)

    # Temporal blocks: 4 equal chronological blocks of validation APT.
    val_pop = populations["validation_APT"]
    blocks: list[dict[str, Any]] = []
    block_size = math.ceil(len(val_pop) / 4)
    for index in range(4):
        chunk = val_pop[index * block_size:(index + 1) * block_size]
        if not chunk:
            continue
        lo = index * block_size
        hi = lo + len(chunk)
        blocks.append({
            "block": index + 1,
            "origins": len(chunk),
            "first_origin_ms": chunk[0].origin_ms,
            "last_origin_ms": chunk[-1].origin_ms,
            "prevalence": sum(s.future_presence for s in chunk) / len(chunk),
            "average_precision": {
                name: evaluate_scores(
                    data["validation_APT"]["y"][lo:hi], scores[lo:hi]
                )["average_precision"]
                for name, scores in all_scores["validation_APT"].items()
            },
        })

    # A3 sensitivity: same scores on A3-eligible subsets.
    a3: dict[str, Any] = {}
    for name, pop in populations.items():
        idx = [i for i, s in enumerate(pop) if s.eligible_secondary_gap]
        if not idx or sum(pop[i].future_presence for i in idx) == 0:
            a3[name] = {"origins": len(idx), "note": "no positives or empty"}
            continue
        a3[name] = {
            model_name: evaluate_scores(
                [pop[i].future_presence for i in idx],
                [scores[i] for i in idx],
            )
            for model_name, scores in all_scores[name].items()
        }

    # Packet modality: sampled PCAP is validation-period only.
    packet = packet_modality(args.data_dir, val_pop, all_scores["validation_APT"],
                             data["validation_APT"]["y"], config)

    # Coverage / missingness on history windows.
    coverage = coverage_report(series, populations, config)

    val = results["validation_APT"]
    heuristic_ap = val["traffic_heuristic"]["average_precision"]
    learned = {
        name: val[name]["average_precision"]
        for name in models
    }
    best_learned = max(learned, key=lambda k: learned[k])
    summary: dict[str, Any] = {
        "version": "phase4-v1",
        "package_version": __version__,
        "script": "scripts/run_phase4.py",
        "config_hashes": {
            name: hashlib.sha256((ROOT / "configs" / name).read_bytes()).hexdigest()
            for name in ("targets.yaml", "splits.yaml", "baselines.yaml")
        },
        "collision_inventory_sha256": hashlib.sha256(
            (ROOT / "reports/v2/collision_group_inventory.jsonl").read_bytes()
        ).hexdigest(),
        "sealed_confirmation": "untouched_records_discarded_by_timestamp",
        "label_exclusions_pre_sealed": dict(sorted(label_exclusions.items())),
        "identifiability": identifiability,
        "causality": causality,
        "coverage": coverage,
        "populations": {
            name: {
                "origins": len(pop),
                "positives": sum(s.future_presence for s in pop),
                "prevalence": (
                    sum(s.future_presence for s in pop) / len(pop) if pop else None
                ),
            }
            for name, pop in populations.items()
        },
        "results": results,
        "validation_apt_temporal_blocks": blocks,
        "a3_sensitivity": a3,
        "packet_modality": packet,
        "decision": {
            "strongest_non_oracle_baseline": "traffic_heuristic",
            "heuristic_ap_validation_apt": heuristic_ap,
            "best_learned_model": best_learned,
            "best_learned_ap_validation_apt": learned[best_learned],
            "ap_margin_over_heuristic": learned[best_learned] - heuristic_ap,
            "preregistered_margin": 0.02,
            "margin_met": learned[best_learned] - heuristic_ap >= 0.02,
        },
        "feature_names": {
            "current": data["development_APT"]["current_names"],
            "history": data["development_APT"]["history_names"],
        },
    }
    summary["manifest_hash"] = hashlib.sha256(
        canonical_json(summary).encode()).hexdigest()
    args.out.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "populations": summary["populations"],
        "identifiability": identifiability,
        "causality": causality,
        "validation_apt_ap": {
            name: metrics["average_precision"]
            for name, metrics in val.items()
        },
        "decision": summary["decision"],
        "packet_modality": packet,
    }, indent=2, sort_keys=True))
    return 0


def coverage_report(series: Any, populations: dict[str, list[Sample]],
                    config: TargetConfig) -> dict[str, Any]:
    report: dict[str, Any] = {}
    for name, pop in populations.items():
        empty_current = sum(
            1 for s in pop
            if not series.value("completed_flow_count", s.origin_window)
        )
        report[name] = {
            "origins": len(pop),
            "empty_current_window_origins": empty_current,
            "empty_current_window_share": empty_current / len(pop) if pop else None,
        }
    return report


def packet_modality(data_dir: Path, val_pop: list[Sample],
                    scores: dict[str, list[float]], y: list[int],
                    config: TargetConfig) -> dict[str, Any]:
    pcaps = sorted(data_dir.rglob("*.pcap"))
    if not pcaps:
        return {"verdict": "untestable_no_pcap"}
    accounting = PacketAccounting()
    packet_windows: Counter[int] = Counter()
    first_ms: int | None = None
    last_ms: int | None = None
    for packet in iter_pcap(pcaps[0], accounting):
        window = packet.timestamp_ms // config.window_ms
        packet_windows[window] += 1
        first_ms = packet.timestamp_ms if first_ms is None else min(
            first_ms, packet.timestamp_ms)
        last_ms = packet.timestamp_ms if last_ms is None else max(
            last_ms, packet.timestamp_ms)
    assert first_ms is not None and last_ms is not None
    first_window = first_ms // config.window_ms
    last_window = last_ms // config.window_ms
    # Common support: full 60-window packet history inside capture.
    idx = [
        i for i, s in enumerate(val_pop)
        if s.origin_window - config.history_windows + 1 >= first_window
        and s.origin_window <= last_window
    ]
    result: dict[str, Any] = {
        "capture": pcaps[0].name,
        "capture_first_ms": first_ms,
        "capture_last_ms": last_ms,
        "parsed_packets": accounting.parsed,
        "packet_windows_covered": len(packet_windows),
        "development_packet_coverage": 0,
        "common_support_validation_apt_origins": len(idx),
        "verdict": "PARTIAL_untestable_for_learned_packet_value_no_dev_coverage",
    }
    if idx and 0 < sum(y[i] for i in idx) < len(idx):
        packet_score = [
            float(sum(
                packet_windows.get(w, 0)
                for w in range(
                    val_pop[i].origin_window - 14, val_pop[i].origin_window + 1)
            ))
            for i in idx
        ]
        result["common_support_prevalence"] = sum(y[i] for i in idx) / len(idx)
        result["common_support_ap"] = {
            "packet_count_recent15_heuristic": evaluate_scores(
                [y[i] for i in idx], packet_score)["average_precision"],
            "oracle_persistence_current": evaluate_scores(
                [y[i] for i in idx],
                [scores["oracle_persistence_current"][i] for i in idx],
            )["average_precision"],
            "traffic_heuristic_flow": evaluate_scores(
                [y[i] for i in idx],
                [scores["traffic_heuristic"][i] for i in idx],
            )["average_precision"],
            "logreg_history_summary_flow": evaluate_scores(
                [y[i] for i in idx],
                [scores["logreg_history_summary"][i] for i in idx],
            )["average_precision"],
        }
    return result


if __name__ == "__main__":
    raise SystemExit(main())
