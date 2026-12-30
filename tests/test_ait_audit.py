"""Synthetic tests for the Phase 7 AIT audit helpers. No dataset rows."""

import zipfile
from pathlib import Path

import pytest

from sentinelgraph_v2.ait_audit import (
    FlowRecord,
    PacketGroup,
    feature_available_at,
    file_manifest,
    interval_association,
    label_provenance,
    manifest_hash,
    match_flows_to_packets,
    parse_timestamp,
    zip_integrity,
)


def _flow(**overrides: object) -> FlowRecord:
    base: dict[str, object] = {
        "src": "10.0.0.1",
        "dst": "10.0.0.2",
        "src_port": 1234,
        "dst_port": 443,
        "protocol": "tcp",
        "start": 100.0,
        "end": 110.0,
        "packets": 10,
        "bytes_total": 1000,
    }
    base.update(overrides)
    return FlowRecord(**base)  # type: ignore[arg-type]


def _group(**overrides: object) -> PacketGroup:
    base: dict[str, object] = {
        "src": "10.0.0.2",
        "dst": "10.0.0.1",
        "src_port": 443,
        "dst_port": 1234,
        "protocol": "TCP",
        "first": 100.5,
        "last": 109.5,
        "packets": 10,
        "bytes_total": 1000,
    }
    base.update(overrides)
    return PacketGroup(**base)  # type: ignore[arg-type]


def test_zip_integrity_and_manifest_determinism(tmp_path: Path) -> None:
    archive_path = tmp_path / "sample.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("a.txt", "synthetic")
    result = zip_integrity(archive_path)
    assert result["ok"] is True
    assert result["members"][0]["name"] == "a.txt"
    manifest = file_manifest([archive_path])
    assert manifest_hash(manifest) == manifest_hash(file_manifest([archive_path]))


def test_timestamp_timezone_policy() -> None:
    assert parse_timestamp("2022-01-24T03:01:21+01:00").hour == 2
    with pytest.raises(ValueError):
        parse_timestamp("2022-01-24 03:01:21")
    assert parse_timestamp("2022-01-24 03:01:21", assume_utc=True).hour == 3


def test_unique_match_despite_direction_reversal() -> None:
    result = match_flows_to_packets([_flow()], [_group()])
    assert result == {
        "unique": 1,
        "ambiguous": 0,
        "unmatched_flows": 0,
        "unmatched_packet_groups": 0,
    }


def test_ambiguous_and_duplicate_flows_never_forced() -> None:
    result = match_flows_to_packets([_flow(), _flow()], [_group(), _group()])
    assert result["unique"] == 0
    assert result["ambiguous"] == 2


def test_unmatched_when_counts_disagree() -> None:
    result = match_flows_to_packets([_flow()], [_group(packets=9)])
    assert result["unmatched_flows"] == 1
    assert result["unmatched_packet_groups"] == 1


def test_interval_association_is_temporal_only() -> None:
    assert interval_association(10, 20, 0, 30) == "inside"
    assert interval_association(10, 40, 0, 30) == "overlapping"
    assert interval_association(40, 50, 0, 30) == "outside"


def test_feature_availability_and_future_exclusion() -> None:
    assert feature_available_at("first_seen", flow_start=10, flow_end=20, origin=15)
    assert not feature_available_at("bytes_total", flow_start=10, flow_end=20, origin=15)
    assert feature_available_at("bytes_total", flow_start=10, flow_end=20, origin=20)
    assert not feature_available_at("first_seen", flow_start=30, flow_end=40, origin=15)
    assert not feature_available_at("label", flow_start=10, flow_end=20, origin=99)
    assert not feature_available_at("src_ip", flow_start=10, flow_end=20, origin=99)


def test_label_provenance_unknown_not_benign() -> None:
    assert label_provenance("mail", {"mail"}, {"service_scan"}) == "benign"
    assert label_provenance("service_scan", {"mail"}, {"service_scan"}) == "malicious"
    assert label_provenance("mystery", {"mail"}, {"service_scan"}) == "unknown"
