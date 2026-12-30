"""Phase 3 synthetic tests: labels, targets, splits, leakage. No real data."""

from __future__ import annotations

import pytest

from sentinelgraph_v2.evaluation.protocol import (
    classify_collision_family,
    confusion,
    false_alarms_per_benign_hour,
    pr_auc,
)
from sentinelgraph_v2.features.schema import FLOW_FEATURE_NAMES
from sentinelgraph_v2.ingest.flow import FlowLabels
from sentinelgraph_v2.targets.core import (
    Partition,
    TargetConfig,
    assert_feature_schema_clean,
    build_presence,
    build_stage_sidecar,
    classify_labels,
    generate_samples,
    persistence_prediction,
)

CFG = TargetConfig(window_seconds=60, history_windows=3, horizon_windows=2,
                   gap_windows=3, persistence_recent_windows=2)
PARTS = [Partition("development", 0, 20 * 60_000),
         Partition("validation", 20 * 60_000, 40 * 60_000),
         Partition("sealed_confirmation", 40 * 60_000, 60 * 60_000)]
APT = FlowLabels("Maintain Access", "Lateral Movement", "Benign", "APT")
AA = FlowLabels("Bruteforce: Password Guessing", "Reconnaissance", "Detected", "AA")
BENIGN = FlowLabels("Normal", "Benign", "Benign", "None")
NAN_SIG = FlowLabels(
    "Hijack Execution Flow: Path Interception by PATH Environment Variable",
    "Establish Foothold", "Benign", "nan")


def test_label_integrity() -> None:
    assert classify_labels(BENIGN).malicious is False
    v = classify_labels(APT)
    assert (v.malicious, v.campaign, v.stage) == (True, "APT", "Lateral Movement")
    v = classify_labels(NAN_SIG)
    assert v.malicious is True and v.campaign is None
    assert "unknown" in v.reason
    bad = FlowLabels("Normal", "Reconnaissance", "Detected", "APT")
    assert classify_labels(bad).malicious is None
    invented = FlowLabels("Normal", "Maintain Access", "Benign", "None")
    assert classify_labels(invented).malicious is None


def test_presence_interval_overlap_and_exclusions() -> None:
    events = [(59_000, 61_000, APT), (0, 1000, BENIGN), (0, 1000, NAN_SIG)]
    presence, excluded = build_presence(events, CFG)
    assert presence["APT"] == {0, 1}  # flow crossing window boundary
    assert presence["AA"] == set()
    assert excluded == {"malicious_campaign_unknown_signature_nan": 1}


def _samples() -> list:
    presence = {"APT": {5, 6, 12}, "AA": {25}}
    return generate_samples(presence, CFG, PARTS, 0, 59)


def test_no_pre_observation_onset_origins() -> None:
    for s in _samples():
        if s.campaign == "APT" and s.origin_window < 5:
            assert s.exclusion_reason == "campaign_not_yet_observed_no_onset_origin"
            assert s.partition is None
        if s.campaign == "AA" and s.origin_window < 25:
            assert s.partition is None


def test_future_presence_logic() -> None:
    by = {(s.campaign, s.origin_window): s for s in _samples()}
    assert by[("APT", 5)].future_presence == 1   # active at 6 within H=2
    assert by[("APT", 10)].future_presence == 1  # return at 12, after gap
    assert by[("APT", 10)].eligible_secondary_gap is True
    assert by[("APT", 7)].future_presence == 0   # nothing in 8..9
    assert by[("APT", 9)].future_presence == 0   # 12 is after horizon
    assert by[("AA", 23)].exclusion_reason is not None  # not yet observed


def test_boundary_purge_history_and_future() -> None:
    by = {(s.campaign, s.origin_window): s for s in _samples()}
    # Support [j-2, j+3) windows must lie in one 20-window partition.
    assert by[("APT", 17)].partition == "development"
    for j in (18, 19, 20, 21):
        assert by[("APT", j)].partition is None
        assert by[("APT", j)].exclusion_reason == \
            "support_crosses_partition_boundary_purged"
    assert by[("APT", 22)].partition == "validation"


def test_deterministic_sample_ids() -> None:
    a = [s.sample_id for s in _samples()]
    b = [s.sample_id for s in _samples()]
    assert a == b and len(set(a)) == len(a)


def test_persistence_variants_origin_only() -> None:
    by = {(s.campaign, s.origin_window): s for s in _samples()}
    assert persistence_prediction(by[("APT", 5)]) == 1
    assert persistence_prediction(by[("APT", 7)]) == 0
    assert persistence_prediction(by[("APT", 7)], "recent_history") == 1
    with pytest.raises(ValueError):
        persistence_prediction(by[("APT", 7)], "future_peeking")


def test_stage_sidecar_multilabel_no_order() -> None:
    ef = FlowLabels("Encrypted Channel: Symmetric Cryptography",
                    "Establish Foothold", "Benign", "APT")
    sidecar = build_stage_sidecar([(0, 1000, APT), (0, 1000, ef), (0, 1000, AA)], CFG)
    assert sidecar[("APT", 0)] == ("Establish Foothold", "Lateral Movement")
    assert sidecar[("AA", 0)] == ("Reconnaissance",)


def test_leakage_guard() -> None:
    assert_feature_schema_clean(FLOW_FEATURE_NAMES)
    for bad in ("Stage", "Activity", "DefenderResponse", "Signature",
                "src_ip", "src_mac", "capture_point"):
        with pytest.raises(ValueError):
            assert_feature_schema_clean([*FLOW_FEATURE_NAMES, bad])


def test_collision_family_treatments() -> None:
    dup = classify_collision_family(["a", "a"], 0, 1000, [500])
    assert dup["split_treatment"] == "dedupe_before_split"
    cross = classify_collision_family(["a", "b"], 0, 1000, [500])
    assert cross["split_treatment"] == "boundary_purge_family"
    same = classify_collision_family(["a", "b"], 0, 400, [500])
    assert same["split_treatment"] == "preserve_same_partition"


def test_metric_primitives() -> None:
    c = confusion([1, 1, 0, 0], [1, 0, 1, 0])
    assert (c.tp, c.fp, c.fn, c.tn) == (1, 1, 1, 1)
    assert c.precision == c.recall == c.f1 == 0.5
    assert pr_auc([1, 0], [0.9, 0.1]) == 1.0
    assert pr_auc([0, 0], [0.9, 0.1]) is None
    assert false_alarms_per_benign_hour([0, 0], [1, 0], 1800) == 1.0
