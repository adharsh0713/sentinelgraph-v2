"""Synthetic Phase 4 tests: causality, identifiability, baselines."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from sentinelgraph_v2.evaluation.metrics import evaluate_scores, roc_auc
from sentinelgraph_v2.features.window_features import (
    CausalWindowAggregator,
    assert_phase4_schema_clean,
    current_window_features,
    history_summary_features,
    traffic_heuristic_score,
)
from sentinelgraph_v2.models.baselines import (
    predict_scores,
    train_hist_gradient_boosting,
    train_logistic,
)


@dataclass
class _Identity:
    src_port: int = 1234
    dst_port: int = 443
    protocol: int = 6


@dataclass
class _Flow:
    first_seen_ms: int
    last_seen_ms: int
    fingerprint: str
    features: dict[str, float | None]
    identity: _Identity


def _flow(first: int, last: int, fp: str = "a", bytes_: float = 1000.0) -> _Flow:
    return _Flow(
        first_seen_ms=first,
        last_seen_ms=last,
        fingerprint=fp,
        features={
            "bidirectional_bytes": bytes_,
            "bidirectional_packets": 10.0,
            "src2dst_bytes": 600.0,
            "dst2src_bytes": 400.0,
            "bidirectional_duration_ms": float(last - first),
            "bidirectional_mean_ps": 100.0,
            "bidirectional_mean_piat_ms": 5.0,
            "bidirectional_syn_packets": 1.0,
            "bidirectional_rst_packets": 0.0,
            "bidirectional_fin_packets": 1.0,
            "bidirectional_psh_packets": 2.0,
        },
        identity=_Identity(),
    )


def test_flow_crossing_origin_not_in_history_until_completion() -> None:
    agg = CausalWindowAggregator(window_ms=60_000)
    # Starts window 0, completes window 5: final totals unavailable
    # at origins 0..4, available from origin 5.
    agg.add(_flow(1_000, 5 * 60_000 + 1_000))
    series = agg.build(0, 6)
    for origin in range(5):
        values, names = current_window_features(series, origin)
        assert values[names.index("completed_flow_count")] == 0.0
        assert values[names.index("bidirectional_bytes_sum")] == 0.0
    values, names = current_window_features(series, 5)
    assert values[names.index("completed_flow_count")] == 1.0
    assert values[names.index("bidirectional_bytes_sum")] == 1000.0


def test_exclusion_manifest_propagates_to_features() -> None:
    agg = CausalWindowAggregator(
        window_ms=60_000, excluded_fingerprints=frozenset({"bad"})
    )
    agg.add(_flow(0, 1_000, fp="bad"))
    agg.add(_flow(0, 1_000, fp="good"))
    series = agg.build(0, 0)
    assert series.value("completed_flow_count", 0) == 1.0
    assert agg.records_excluded == 1


def test_empty_window_missing_means_not_zero_filled() -> None:
    agg = CausalWindowAggregator(window_ms=60_000)
    series = agg.build(0, 2)
    values, names = current_window_features(series, 1)
    assert values[names.index("bidirectional_duration_ms_mean")] is None
    assert values[names.index("bidirectional_duration_ms_mean_missing")] == 1.0
    assert values[names.index("completed_flow_count")] == 0.0


def test_forbidden_features_rejected() -> None:
    for bad in ("Signature", "current_presence", "campaign", "src_ip"):
        with pytest.raises(ValueError):
            assert_phase4_schema_clean([bad])
    with pytest.raises(ValueError):
        assert_phase4_schema_clean(["not_a_real_feature"])


def test_history_features_use_only_origin_available_windows() -> None:
    agg = CausalWindowAggregator(window_ms=60_000)
    agg.add(_flow(0, 1_000, fp="early", bytes_=100.0))
    agg.add(_flow(0, 100 * 60_000, fp="future", bytes_=999_999.0))
    series = agg.build(0, 100)
    values, names = history_summary_features(series, 59, 60)
    assert values[names.index("bidirectional_bytes_sum__max")] == 100.0


def test_identical_global_input_conflicting_campaign_labels() -> None:
    # Same origin => same global feature vector for both campaigns;
    # labels may conflict. This is the identifiability limitation,
    # demonstrated rather than hidden by Signature filtering.
    agg = CausalWindowAggregator(window_ms=60_000)
    agg.add(_flow(0, 1_000))
    series = agg.build(0, 60)
    apt_input, _ = history_summary_features(series, 59, 60)
    aa_input, _ = history_summary_features(series, 59, 60)
    assert apt_input == aa_input
    labels = {"APT": 1, "AA": 0}
    assert labels["APT"] != labels["AA"]


def test_heuristic_label_blind_and_monotone_in_activity() -> None:
    quiet = CausalWindowAggregator(window_ms=60_000)
    busy = CausalWindowAggregator(window_ms=60_000)
    for i in range(30):
        busy.add(_flow(0, 59 * 60_000 + i, fp=f"f{i}", bytes_=5000.0))
    quiet_series = quiet.build(0, 59)
    busy_series = busy.build(0, 59)
    assert traffic_heuristic_score(busy_series, 59) > traffic_heuristic_score(
        quiet_series, 59
    )


def test_metrics_and_prevalence_reference() -> None:
    metrics = evaluate_scores([0, 0, 1, 1], [0.1, 0.4, 0.35, 0.8])
    assert metrics["prevalence"] == 0.5
    assert metrics["average_precision"] is not None
    assert roc_auc([0, 1], [0.2, 0.9]) == 1.0
    assert roc_auc([1, 1], [0.2, 0.9]) is None


def test_logistic_and_histgb_deterministic_synthetic() -> None:
    x = [[float(i), float(i % 3)] for i in range(600)]
    y = [1 if i > 300 else 0 for i in range(600)]
    x[0][0] = None  # missing handled by train-fitted imputation
    for train in (train_logistic, train_hist_gradient_boosting):
        first = predict_scores(train(x, y), x)
        second = predict_scores(train(x, y), x)
        assert first == second
        assert evaluate_scores(y, first)["average_precision"] > 0.9
