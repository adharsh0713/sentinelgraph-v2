from pathlib import Path

import pytest

from sentinelgraph_v2.features.schema import (
    EXCLUDED_FIELDS,
    FLOW_FEATURE_NAMES,
    assert_no_leakage,
)
from sentinelgraph_v2.ingest.flow import (
    EXPECTED_HEADER,
    FileAccounting,
    ingest_flow_files,
    iter_flow_file,
    parse_flow_row,
    sort_records,
)
from tests.synthetic import flow_row, write_flow_csv


def test_quoted_commas_parse(tmp_path: Path) -> None:
    row = flow_row(user_agent="Agent, with comma")
    path = write_flow_csv(tmp_path / "a.csv", [row])
    accounting = FileAccounting(source_file="a.csv")
    records = list(iter_flow_file(path, accounting))
    assert len(records) == 1 and accounting.reconciles()


def test_malformed_extra_fields_recoverable_flagged() -> None:
    row = flow_row()
    idx = EXPECTED_HEADER.index("user_agent")
    malformed = row[:idx] + ["Agent", " with comma"] + row[idx + 1:]
    parsed = parse_flow_row(malformed, "a.csv", 2)
    assert not isinstance(parsed, str)
    assert "recovered_malformed_free_text" in parsed.flags
    assert parsed.labels.stage == "Benign"


def test_malformed_unrecoverable_quarantined() -> None:
    row = flow_row(Stage="NotAStage")
    idx = EXPECTED_HEADER.index("user_agent")
    malformed = row[:idx] + ["Agent", " x"] + row[idx + 1:]
    assert parse_flow_row(malformed, "a.csv", 2) == (
        "field_count_too_many_labels_unrecoverable"
    )
    assert parse_flow_row(row[:10], "a.csv", 2) == "field_count_too_few"


def test_exact_duplicate_and_different_source_file(tmp_path: Path) -> None:
    write_flow_csv(tmp_path / "WeekA" / "net_Flow_labeled.csv", [flow_row(), flow_row()])
    write_flow_csv(tmp_path / "WeekB" / "net_Flow_labeled.csv", [flow_row()])
    files = sorted(tmp_path.rglob("*.csv"))
    accountings, records = ingest_flow_files(files, base_dir=tmp_path)
    assert len(list(records)) == 1
    assert sum(a.duplicates_removed for a in accountings) == 2
    assert sum(a.duplicates_different_source_file for a in accountings) == 1
    assert all(a.reconciles() for a in accountings)


def test_key_collision_preserved_and_legit_repeat(tmp_path: Path) -> None:
    collision = flow_row(bidirectional_bytes="2000")  # same key, different measurement
    repeat = flow_row(bidirectional_first_seen_ms="1624492900000",
                      bidirectional_last_seen_ms="1624492901000")
    path = write_flow_csv(tmp_path / "a.csv", [flow_row(), collision, repeat])
    accountings, records = ingest_flow_files([path], base_dir=tmp_path)
    kept = list(records)
    assert len(kept) == 3
    assert accountings[0].key_collisions_preserved == 1
    assert any("key_collision_preserved" in r.flags for r in kept)


def test_accounting_invariant_mixed(tmp_path: Path) -> None:
    bad = flow_row(src_port="not-a-port")
    path = write_flow_csv(tmp_path / "a.csv", [flow_row(), flow_row(), bad])
    accountings, records = ingest_flow_files([path], base_dir=tmp_path)
    list(records)
    a = accountings[0]
    assert (a.input_rows, a.accepted, a.quarantined, a.duplicates_removed) == (3, 1, 1, 1)
    assert a.reconciles()


def test_header_mismatch_quarantines_file(tmp_path: Path) -> None:
    path = write_flow_csv(tmp_path / "a.csv", [flow_row()], header=["x", "y"])
    accounting = FileAccounting(source_file="a.csv")
    assert list(iter_flow_file(path, accounting)) == []
    assert accounting.quarantine_reasons["header_mismatch"] == 1


def test_leakage_allowlist() -> None:
    assert_no_leakage(list(FLOW_FEATURE_NAMES))
    for forbidden in ("DefenderResponse", "Signature", "Activity", "Stage",
                      "src_ip", "dst_mac"):
        assert forbidden in EXCLUDED_FIELDS
        assert forbidden not in FLOW_FEATURE_NAMES
        with pytest.raises(ValueError):
            assert_no_leakage([forbidden])
    parsed = parse_flow_row(flow_row(), "a.csv", 2)
    assert not isinstance(parsed, str)
    assert set(parsed.features) == set(FLOW_FEATURE_NAMES)


def test_missing_and_invalid_explicit() -> None:
    parsed = parse_flow_row(
        flow_row(bidirectional_mean_ps="nan", src2dst_mean_ps="bogus"), "a.csv", 2
    )
    assert not isinstance(parsed, str)
    assert parsed.features["bidirectional_mean_ps"] is None
    assert "bidirectional_mean_ps" in parsed.missing_features
    assert "src2dst_mean_ps" in parsed.invalid_features


def test_deterministic_sort_and_tie_break() -> None:
    later = parse_flow_row(flow_row(bidirectional_first_seen_ms="1624492900000",
                                    bidirectional_last_seen_ms="1624492901000"), "a", 2)
    earlier = parse_flow_row(flow_row(), "a", 3)
    assert not isinstance(later, str) and not isinstance(earlier, str)
    assert sort_records([later, earlier]) == [earlier, later]
    assert sort_records([earlier, later]) == sort_records([later, earlier])


def test_chunked_equivalence(tmp_path: Path) -> None:
    rows = [flow_row(bidirectional_first_seen_ms=str(1624492800000 + i * 1000),
                     bidirectional_last_seen_ms=str(1624492800500 + i * 1000))
            for i in range(25)]
    path = write_flow_csv(tmp_path / "a.csv", rows)
    results = []
    for chunk in (1, 7, 10_000):
        accounting = FileAccounting(source_file="a.csv")
        records = list(iter_flow_file(path, accounting, chunk_rows=chunk))
        results.append(([r.fingerprint for r in records], accounting.to_dict()))
    assert results[0] == results[1] == results[2]
