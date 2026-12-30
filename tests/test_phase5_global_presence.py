"""Synthetic Phase 5 tests: G1 global target formulation."""

from __future__ import annotations

import pytest

from sentinelgraph_v2.ingest.flow import FlowLabels
from sentinelgraph_v2.targets.core import (
    Partition,
    TargetConfig,
    TargetEvent,
    assert_feature_schema_clean,
)
from sentinelgraph_v2.targets.global_presence import (
    UNKNOWN_CAMPAIGN,
    build_global_presence,
    generate_global_samples,
    presence_episodes,
)

CONFIG = TargetConfig(
    window_seconds=60, history_windows=2, horizon_windows=2,
    gap_windows=2, persistence_recent_windows=2,
)
PARTS = [Partition("development", 0, 10 * 60_000),
         Partition("validation", 10 * 60_000, 20 * 60_000)]
APT = FlowLabels("Maintain Access", "Lateral Movement", "Benign", "APT")
AA = FlowLabels("Bruteforce: Password Guessing", "Reconnaissance",
                "Detected", "AA")
UNKNOWN_SIG = FlowLabels(
    "Hijack Execution Flow: Path Interception by PATH Environment Variable",
    "Establish Foothold", "Benign", "nan",
)
BENIGN = FlowLabels("Normal", "Benign", "Benign", "None")
CONTRADICTORY = FlowLabels("Normal", "Lateral Movement", "Benign", "APT")


def _ev(window: int, labels: FlowLabels, fp: str = "") -> TargetEvent:
    return TargetEvent(window * 60_000 + 1_000, window * 60_000 + 2_000,
                       labels, fp)


def test_one_global_origin_not_one_per_campaign() -> None:
    presence = build_global_presence(
        [_ev(2, APT), _ev(2, AA), _ev(5, APT)], CONFIG)
    samples = generate_global_samples(presence, CONFIG, PARTS, 0, 9)
    assert len(samples) == 10
    assert len({s.origin_window for s in samples}) == 10
    assert not hasattr(samples[0], "campaign")


def test_conflicting_campaign_labels_collapse_to_one_global_label() -> None:
    # APT present in future, AA absent: A1 labels conflict, G1 is 1.
    presence = build_global_presence([_ev(2, APT), _ev(5, APT)], CONFIG)
    samples = generate_global_samples(presence, CONFIG, PARTS, 0, 9)
    origin3 = next(s for s in samples if s.origin_window == 3)
    assert origin3.future_presence == 1  # window 5 within horizon
    assert presence.audit_sidecar[5] == ("APT",)


def test_known_malicious_unknown_signature_included_and_sensitivity() -> None:
    events = [_ev(2, APT), _ev(6, UNKNOWN_SIG)]
    primary = build_global_presence(events, CONFIG)
    assert 6 in primary.windows
    assert primary.audit_sidecar[6] == (UNKNOWN_CAMPAIGN,)
    assert primary.counters["known_malicious_unknown_signature_flows"] == 1
    sensitivity = build_global_presence(
        events, CONFIG, include_unknown_campaign=False)
    assert 6 not in sensitivity.windows


def test_unknown_malicious_status_excluded() -> None:
    presence = build_global_presence(
        [_ev(2, APT), _ev(6, CONTRADICTORY), _ev(7, BENIGN)], CONFIG)
    assert presence.windows == frozenset({2})
    assert presence.counters["unknown_or_contradictory_label_tuple"] == 1


def test_no_campaign_or_label_fields_in_feature_schema() -> None:
    with pytest.raises(ValueError):
        assert_feature_schema_clean(["completed_flow_count", "Signature"])
    with pytest.raises(ValueError):
        assert_feature_schema_clean(["campaign"])
    assert_feature_schema_clean(["completed_flow_count", "distinct_dst_ports"])


def test_collision_exclusions_applied() -> None:
    presence = build_global_presence(
        [_ev(2, APT, "keep"), _ev(6, APT, "bad")], CONFIG,
        excluded_fingerprints=frozenset({"bad"}),
    )
    assert presence.windows == frozenset({2})
    assert presence.counters["collision_boundary_purge_family"] == 1


def test_boundary_support_and_no_onset_origins() -> None:
    presence = build_global_presence([_ev(3, APT), _ev(12, AA)], CONFIG)
    samples = generate_global_samples(presence, CONFIG, PARTS, 0, 19)
    by_window = {s.origin_window: s for s in samples}
    assert by_window[2].exclusion_reason == (
        "global_presence_not_yet_observed_no_onset_origin")
    # Support [(j-1)*60s,(j+3)*60s): j=8 crosses dev/val boundary.
    assert by_window[8].partition is None
    assert by_window[8].exclusion_reason == (
        "support_crosses_partition_boundary_purged")
    assert by_window[7].partition == "development"
    # Sealed partition is never assigned: partitions passed exclude it
    # and origins whose support leaves validation are purged.
    assert all(s.partition in ("development", "validation", None)
               for s in samples)
    assert by_window[19].partition is None


def test_identical_input_identical_global_target_and_determinism() -> None:
    events = [_ev(2, APT), _ev(2, AA), _ev(8, AA)]
    first = generate_global_samples(
        build_global_presence(events, CONFIG), CONFIG, PARTS, 0, 9)
    second = generate_global_samples(
        build_global_presence(list(reversed(events)), CONFIG),
        CONFIG, PARTS, 0, 9)
    assert [s.to_dict() for s in first] == [s.to_dict() for s in second]
    assert len({s.sample_id for s in first}) == len(first)


def test_presence_episodes() -> None:
    assert presence_episodes([1, 2, 3, 7, 9, 10]) == [(1, 3), (7, 7), (9, 10)]
    assert presence_episodes([]) == []
