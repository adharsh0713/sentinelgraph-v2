"""End-to-end collision-exclusion tests (synthetic only).

Covers PR #4 review correction: boundary-crossing collision families
must be excluded from presence, stage sidecar and feature records by
canonical fingerprint, with fail-safe inventory handling.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinelgraph_v2.features.builder import filter_records_for_features
from sentinelgraph_v2.ingest.flow import Deduplicator, FlowIdentity, FlowLabels, FlowRecord
from sentinelgraph_v2.targets.collisions import (
    ExclusionManifest,
    family_id_for,
    load_collision_inventory,
)
from sentinelgraph_v2.targets.core import (
    Partition,
    TargetConfig,
    TargetEvent,
    build_presence,
    build_stage_sidecar,
    generate_samples,
)

CFG = TargetConfig(window_seconds=60, history_windows=3, horizon_windows=2,
                   gap_windows=3, persistence_recent_windows=2)
PARTS = [Partition("development", 0, 20 * 60_000),
         Partition("validation", 20 * 60_000, 40 * 60_000),
         Partition("sealed_confirmation", 40 * 60_000, 60 * 60_000)]
APT = FlowLabels("Maintain Access", "Lateral Movement", "Benign", "APT")
BENIGN = FlowLabels("Normal", "Benign", "Benign", "None")

# Crossing family: same first_seen in window 19, intervals cross the
# development/validation boundary at window 20. Member A malicious,
# member B benign. Non-crossing family entirely in development.
CROSS_A = TargetEvent(19 * 60_000, 21 * 60_000, APT, "fp-cross-a")
CROSS_B = TargetEvent(19 * 60_000, 20 * 60_000 + 30_000, BENIGN, "fp-cross-b")
KEEP_A = TargetEvent(5 * 60_000, 5 * 60_000 + 30_000, APT, "fp-keep-a")
KEEP_B = TargetEvent(5 * 60_000, 5 * 60_000 + 45_000, APT, "fp-keep-b")
EARLY = TargetEvent(2 * 60_000, 2 * 60_000 + 30_000, APT, "fp-early")


def _inventory(tmp_path: Path) -> Path:
    rows = [
        {"family_id": family_id_for(["fp-cross-a", "fp-cross-b"]),
         "records": 2, "distinct_fingerprints": 2,
         "member_fingerprints": ["fp-cross-a", "fp-cross-b"],
         "first_seen_ms": 19 * 60_000, "span_ms": 2 * 60_000,
         "split_treatment": "boundary_purge_family"},
        {"family_id": family_id_for(["fp-keep-a", "fp-keep-b"]),
         "records": 2, "distinct_fingerprints": 2,
         "member_fingerprints": ["fp-keep-a", "fp-keep-b"],
         "first_seen_ms": 5 * 60_000, "span_ms": 45_000,
         "split_treatment": "preserve_same_partition"},
    ]
    path = tmp_path / "inventory.jsonl"
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    return path


def _manifest(tmp_path: Path) -> ExclusionManifest:
    return ExclusionManifest.from_inventory_path(_inventory(tmp_path))


def test_crossing_family_both_members_excluded_from_presence(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    assert manifest.member_fingerprints == {"fp-cross-a", "fp-cross-b"}
    events = [EARLY, KEEP_A, KEEP_B, CROSS_A, CROSS_B]
    presence, excluded = build_presence(events, CFG, manifest.member_fingerprints)
    # Neither member contributes: no presence in windows 19-21.
    assert presence["APT"] == {2, 5}
    assert excluded["collision_boundary_purge_family"] == 2
    # Without exclusion the malicious member would contaminate both sides.
    presence_before, _ = build_presence(events, CFG)
    assert {19, 20, 21} <= presence_before["APT"]


def test_excluded_members_do_not_change_target_labels(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    events = [EARLY, KEEP_A, KEEP_B, CROSS_A, CROSS_B]
    presence, _ = build_presence(events, CFG, manifest.member_fingerprints)
    samples = generate_samples(presence, CFG, PARTS, 0, 59)
    by = {(s.campaign, s.origin_window): s for s in samples}
    # Development origin 17 (future 18-19) and validation origin 22
    # (history 20-22) see no presence from the excluded family.
    assert by[("APT", 17)].partition == "development"
    assert by[("APT", 17)].future_presence == 0
    assert by[("APT", 22)].partition == "validation"
    assert by[("APT", 22)].current_presence == 0
    assert by[("APT", 22)].recent_presence == 0


def test_excluded_members_absent_from_stage_sidecar(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    events = [EARLY, KEEP_A, KEEP_B, CROSS_A, CROSS_B]
    sidecar = build_stage_sidecar(events, CFG, manifest.member_fingerprints)
    assert ("APT", 19) not in sidecar
    assert ("APT", 20) not in sidecar
    assert sidecar[("APT", 5)] == ("Lateral Movement",)


def test_non_crossing_family_preserved(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    assert "fp-keep-a" not in manifest.member_fingerprints
    presence, excluded = build_presence(
        [KEEP_A, KEEP_B], CFG, manifest.member_fingerprints)
    assert presence["APT"] == {5}
    assert excluded == {}


def test_mixed_malicious_benign_family_excluded_in_full(tmp_path: Path) -> None:
    # CROSS_B is benign; it is still excluded, and its removal creates
    # no presence. The malicious member cannot leak across the boundary.
    manifest = _manifest(tmp_path)
    presence, excluded = build_presence(
        [CROSS_A, CROSS_B], CFG, manifest.member_fingerprints)
    assert presence["APT"] == set()
    assert excluded["collision_boundary_purge_family"] == 2


def test_canonical_equivalent_duplicates_stay_deduplicated() -> None:
    def record(fp: str) -> FlowRecord:
        return FlowRecord(
            first_seen_ms=0, last_seen_ms=1000, features={}, labels=BENIGN,
            identity=FlowIdentity("10.0.0.1", "10.0.0.2", 1, 2, 6),
            source_file="a.csv", source_row=2, fingerprint=fp)
    dedupe = Deduplicator()
    assert dedupe.classify(record("fp-same")) == "new"
    assert dedupe.classify(record("fp-same")) == "duplicate"
    assert dedupe.classify(record("fp-different")) == "key_collision"


def test_member_mapping_stable_across_executions(tmp_path: Path) -> None:
    path = _inventory(tmp_path)
    first = load_collision_inventory(path)
    second = load_collision_inventory(path)
    assert first == second
    assert family_id_for(["b", "a"]) == family_id_for(["a", "b"])


def test_same_manifest_consumed_by_feature_interface(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    records = [{"fingerprint": fp, "features": {}}
               for fp in ("fp-early", "fp-cross-a", "fp-cross-b", "fp-keep-a")]
    kept, excluded = filter_records_for_features(records, manifest)
    assert excluded == 2
    assert [r["fingerprint"] for r in kept] == ["fp-early", "fp-keep-a"]


def test_missing_inventory_fails_safely(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        ExclusionManifest.from_inventory_path(tmp_path / "absent.jsonl")


def test_inconsistent_inventory_fails_safely(tmp_path: Path) -> None:
    path = _inventory(tmp_path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    rows[0]["family_id"] = "0" * 24  # does not match member fingerprints
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    with pytest.raises(ValueError, match="family_id"):
        load_collision_inventory(path)
    # Member in two families.
    rows = [json.loads(line) for line in _inventory(tmp_path).read_text().splitlines()]
    rows[1]["member_fingerprints"] = ["fp-cross-a", "fp-keep-b"]
    rows[1]["family_id"] = family_id_for(rows[1]["member_fingerprints"])
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    with pytest.raises(ValueError, match="two families"):
        load_collision_inventory(path)


def test_excluded_member_absent_from_input_fails_safely(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    with pytest.raises(ValueError, match="absent"):
        manifest.validate_against_records({"fp-cross-a": 1})  # fp-cross-b missing
    with pytest.raises(ValueError, match="more than once"):
        manifest.validate_against_records({"fp-cross-a": 2, "fp-cross-b": 1})
    manifest.validate_against_records({"fp-cross-a": 1, "fp-cross-b": 1})
