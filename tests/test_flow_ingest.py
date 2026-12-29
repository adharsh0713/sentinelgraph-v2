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


def _split_field(row: list[str], name: str, left: str, right: str) -> list[str]:
    """Simulate an unquoted comma splitting one field into two."""
    idx = EXPECTED_HEADER.index(name)
    return row[:idx] + [left, right] + row[idx + 1:]


def test_recovery_preserves_every_prefix_value_and_label() -> None:
    clean = parse_flow_row(flow_row(), "a.csv", 2)
    recovered = parse_flow_row(
        _split_field(flow_row(), "user_agent", "Agent", " with comma"), "a.csv", 2
    )
    assert not isinstance(clean, str) and not isinstance(recovered, str)
    assert "recovered_malformed_free_text" in recovered.flags
    # Every fixed-prefix feature, identity field and label is preserved.
    assert recovered.features == clean.features
    assert recovered.identity == clean.identity
    assert recovered.labels == clean.labels
    assert (recovered.first_seen_ms, recovered.last_seen_ms) == (
        clean.first_seen_ms, clean.last_seen_ms
    )
    assert recovered.fingerprint == clean.fingerprint
    assert recovered.missing_features == clean.missing_features == ()


def test_recovery_extra_delimiters_in_other_free_text_columns() -> None:
    for column, left, right in (
        ("application_name", "TLS", "1.3"),
        ("requested_server_name", "example", "invalid"),
        ("content_type", "text", "html"),
        ("client_fingerprint", "abc", "def"),
    ):
        parsed = parse_flow_row(_split_field(flow_row(), column, left, right), "a.csv", 2)
        assert not isinstance(parsed, str), column
        assert "recovered_malformed_free_text" in parsed.flags
        assert parsed.labels.stage == "Benign"


def test_recovery_rejects_delimiter_in_identity_fields() -> None:
    # An extra delimiter inside the fixed prefix shifts every later field;
    # whole-prefix validation must quarantine, never recover shifted data.
    for column, left, right in (
        ("src_ip", "192.0", "2.1"),
        ("dst_ip", "198.51", "100.2"),
        ("src_mac", "00:00:00", "00:00:01"),
        ("dst_oui", "00:00", "00"),
    ):
        parsed = parse_flow_row(_split_field(flow_row(), column, left, right), "a.csv", 2)
        assert isinstance(parsed, str), column
        assert parsed.startswith("recovery_prefix_"), (column, parsed)


def test_recovery_rejects_delimiter_in_numeric_and_timestamp_fields() -> None:
    for column, left, right in (
        ("bidirectional_bytes", "10", "00"),
        ("bidirectional_first_seen_ms", "1624492800", "000"),
        ("src_port", "123", "45"),
        ("bidirectional_mean_ps", "100", "0"),
    ):
        parsed = parse_flow_row(_split_field(flow_row(), column, left, right), "a.csv", 2)
        assert isinstance(parsed, str), column
        assert parsed.startswith("recovery_prefix_"), (column, parsed)


def test_recovery_rejects_inconsistent_prefix() -> None:
    # Extra comma in free text, but the prefix itself is corrupt:
    # mean packet size above the maximum cannot be a genuine export.
    row = flow_row(bidirectional_mean_ps="999.0")
    parsed = parse_flow_row(_split_field(row, "user_agent", "Agent", " x"), "a.csv", 2)
    assert parsed == "recovery_prefix_inconsistent:bidirectional_ps_order"
    # Directional counts that do not sum to the bidirectional count.
    row = flow_row(src2dst_packets="7")
    parsed = parse_flow_row(_split_field(row, "user_agent", "Agent", " x"), "a.csv", 2)
    assert parsed == "recovery_prefix_inconsistent:bidirectional_packets"
    # Missing prefix value: recovery cannot be established confidently.
    row = flow_row(bidirectional_bytes="nan")
    parsed = parse_flow_row(_split_field(row, "user_agent", "Agent", " x"), "a.csv", 2)
    assert parsed == "recovery_prefix_missing:bidirectional_bytes"


def test_recovery_empty_dst2src_direction_sentinel() -> None:
    # Exporter semantics: no response packets => dst2src timestamps and
    # duration are the zero sentinel, not epoch values. That exact
    # sentinel recovers; a partial sentinel is ambiguous and quarantines.
    empty = flow_row(
        bidirectional_packets="6", bidirectional_bytes="600",
        dst2src_first_seen_ms="0", dst2src_last_seen_ms="0",
        dst2src_duration_ms="0", dst2src_packets="0", dst2src_bytes="0",
        dst2src_min_ps="0", dst2src_mean_ps="0.0",
        dst2src_stddev_ps="0.0", dst2src_max_ps="0",
        dst2src_min_piat_ms="0", dst2src_mean_piat_ms="0.0",
        dst2src_stddev_piat_ms="0.0", dst2src_max_piat_ms="0",
        bidirectional_ack_packets="2", dst2src_ack_packets="0",
        bidirectional_psh_packets="1", dst2src_psh_packets="0",
        bidirectional_fin_packets="0", dst2src_fin_packets="0",
    )
    parsed = parse_flow_row(_split_field(empty, "user_agent", "Agent", " x"), "a.csv", 2)
    assert not isinstance(parsed, str)
    assert "recovered_malformed_free_text" in parsed.flags
    partial = flow_row(dst2src_first_seen_ms="0")
    parsed = parse_flow_row(
        _split_field(partial, "user_agent", "Agent", " x"), "a.csv", 2
    )
    assert parsed == "recovery_prefix_out_of_range:dst2src_first_seen_ms"


def test_invalid_label_tuples_quarantined() -> None:
    # Each field is individually in vocabulary, but the tuple never occurs
    # in the audited corpus: not a valid label, in either row shape.
    row = flow_row(Stage="Reconnaissance", DefenderResponse="Detected", Signature="AA")
    assert parse_flow_row(row, "a.csv", 2) == "label_vocabulary_mismatch"
    malformed = _split_field(row, "user_agent", "Agent", " x")
    assert parse_flow_row(malformed, "a.csv", 2) == (
        "field_count_too_many_labels_unrecoverable"
    )
    # Unknown Activity value is never invented or accepted.
    row = flow_row(Activity="Invented Activity")
    assert parse_flow_row(row, "a.csv", 2) == "label_vocabulary_mismatch"
    malformed = _split_field(row, "user_agent", "Agent", " x")
    assert parse_flow_row(malformed, "a.csv", 2) == (
        "field_count_too_many_labels_unrecoverable"
    )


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


def test_canonical_equivalent_duplicate_excluded_field_differences(
    tmp_path: Path,
) -> None:
    # Rows differing only in fingerprint-excluded raw fields (bookkeeping,
    # MAC/OUI identity, directional timestamps, DPI free text) are
    # canonical-equivalent duplicates: identical canonical representation,
    # not claimed byte-identical source records.
    variant = flow_row(
        id="999", expiration_id="7",
        src_mac="00:00:00:00:00:09", src_oui="00:00:00",
        dst2src_first_seen_ms="1624492800200",
        dst2src_last_seen_ms="1624492801100",
        application_name="HTTP", requested_server_name="other.invalid",
        user_agent="Other Agent", content_type="text/html",
    )
    path = write_flow_csv(tmp_path / "a.csv", [flow_row(), variant])
    accountings, records = ingest_flow_files([path], base_dir=tmp_path)
    assert len(list(records)) == 1
    assert accountings[0].duplicates_removed == 1
    assert accountings[0].reconciles()


def test_deduplication_audit_fingerprint_replication() -> None:
    # scripts/audit_deduplication.py replicates pipeline acceptance and
    # fingerprinting from raw fields; keep the two in lockstep.
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "audit_deduplication",
        Path(__file__).parent.parent / "scripts" / "audit_deduplication.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for row in (
        flow_row(),
        _split_field(flow_row(), "user_agent", "Agent", " with comma"),
        flow_row(bidirectional_bytes="2000"),
    ):
        parsed = parse_flow_row(row, "a.csv", 2)
        assert not isinstance(parsed, str)
        assert module.canonical_fingerprint(row) == parsed.fingerprint
    quarantined = _split_field(flow_row(), "src_ip", "192.0", "2.1")
    assert isinstance(parse_flow_row(quarantined, "a.csv", 2), str)
    assert module.canonical_fingerprint(quarantined) is None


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
