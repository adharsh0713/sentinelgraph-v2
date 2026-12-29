"""Canonical flow ingestion for Unraveled (DAPT2021) NFStream CSVs.

Design rules (Phase 2):
- The source schema is discovered and validated against the known 89-column
  NFStream layout; an unknown header quarantines the whole file explicitly.
- Malformed rows are never silently field-shifted. Rows with extra fields
  are *recoverable* only when the fields before the free-text block parse
  cleanly and the final four label fields match the known label vocabulary;
  the free-text block is then discarded as missing and the record is
  flagged. Anything else is quarantined with a machine-readable reason.
- Labels, identity and provenance live in separate containers from the
  feature mapping, which is built by iterating the feature allowlist.
- Accounting reconciles exactly per file:
  input_rows = accepted + quarantined + verified_duplicates_removed.
  Recoverable rows are a flagged subset of accepted.
- Deduplication fingerprint: BLAKE2b-128 over the canonical identity,
  timestamps, feature values and labels (provenance, row id and exporter
  bookkeeping excluded). Exact fingerprint repeats are verified duplicates
  (sub-classified as different-source-file when the duplicate appears
  in another file, e.g. another capture point or an overlapping folder).
  Records sharing a flow key (identity + first_seen) with a *different*
  fingerprint are key collisions: preserved and flagged, never removed.
  Legitimate repeats differ in first_seen and are untouched.
"""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinelgraph_v2.features.schema import FLOW_FEATURE_NAMES, LABEL_FIELDS
from sentinelgraph_v2.repro import canonical_json

csv.field_size_limit(1 << 24)

EXPECTED_HEADER: tuple[str, ...] = (
    "id", "expiration_id", "src_ip", "src_mac", "src_oui", "src_port",
    "dst_ip", "dst_mac", "dst_oui", "dst_port", "protocol", "ip_version",
    "vlan_id", "tunnel_id", "bidirectional_first_seen_ms",
    "bidirectional_last_seen_ms", "bidirectional_duration_ms",
    "bidirectional_packets", "bidirectional_bytes", "src2dst_first_seen_ms",
    "src2dst_last_seen_ms", "src2dst_duration_ms", "src2dst_packets",
    "src2dst_bytes", "dst2src_first_seen_ms", "dst2src_last_seen_ms",
    "dst2src_duration_ms", "dst2src_packets", "dst2src_bytes",
    "bidirectional_min_ps", "bidirectional_mean_ps",
    "bidirectional_stddev_ps", "bidirectional_max_ps", "src2dst_min_ps",
    "src2dst_mean_ps", "src2dst_stddev_ps", "src2dst_max_ps",
    "dst2src_min_ps", "dst2src_mean_ps", "dst2src_stddev_ps",
    "dst2src_max_ps", "bidirectional_min_piat_ms",
    "bidirectional_mean_piat_ms", "bidirectional_stddev_piat_ms",
    "bidirectional_max_piat_ms", "src2dst_min_piat_ms",
    "src2dst_mean_piat_ms", "src2dst_stddev_piat_ms", "src2dst_max_piat_ms",
    "dst2src_min_piat_ms", "dst2src_mean_piat_ms",
    "dst2src_stddev_piat_ms", "dst2src_max_piat_ms",
    "bidirectional_syn_packets", "bidirectional_cwr_packets",
    "bidirectional_ece_packets", "bidirectional_urg_packets",
    "bidirectional_ack_packets", "bidirectional_psh_packets",
    "bidirectional_rst_packets", "bidirectional_fin_packets",
    "src2dst_syn_packets", "src2dst_cwr_packets", "src2dst_ece_packets",
    "src2dst_urg_packets", "src2dst_ack_packets", "src2dst_psh_packets",
    "src2dst_rst_packets", "src2dst_fin_packets", "dst2src_syn_packets",
    "dst2src_cwr_packets", "dst2src_ece_packets", "dst2src_urg_packets",
    "dst2src_ack_packets", "dst2src_psh_packets", "dst2src_rst_packets",
    "dst2src_fin_packets", "application_name", "application_category_name",
    "application_is_guessed", "requested_server_name", "client_fingerprint",
    "server_fingerprint", "user_agent", "content_type",
    "Activity", "Stage", "DefenderResponse", "Signature",
)

# Index of the first free-text (DPI/string) column; everything before it is
# numeric or identity and is unaffected by unquoted commas in user_agent.
_FREE_TEXT_START = EXPECTED_HEADER.index("application_name")
_LABEL_START = len(EXPECTED_HEADER) - len(LABEL_FIELDS)

KNOWN_STAGES = frozenset(
    {"Benign", "Reconnaissance", "Establish Foothold", "Lateral Movement",
     "Data Exfiltration", "Cover up"}
)
KNOWN_SIGNATURES = frozenset({"None", "AA", "APT", "nan"})
KNOWN_DEFENDER = frozenset({"Benign", "Detected"})

_CORE_INT_FIELDS = (
    "src_port", "dst_port", "protocol",
    "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
    "bidirectional_packets",
)
_MISSING_TOKENS = frozenset({"", "nan", "NaN", "None", "null"})
_IDX = {name: i for i, name in enumerate(EXPECTED_HEADER)}
_FEATURE_IDX = tuple(_IDX[name] for name in FLOW_FEATURE_NAMES)


@dataclass(frozen=True)
class FlowLabels:
    activity: str
    stage: str
    defender_response: str
    signature: str

    @property
    def malicious(self) -> bool:
        return self.stage != "Benign"


@dataclass(frozen=True)
class FlowIdentity:
    """Identity for alignment/dedupe only; never a feature."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int


@dataclass
class FlowRecord:
    first_seen_ms: int
    last_seen_ms: int
    features: dict[str, float | None]
    labels: FlowLabels
    identity: FlowIdentity
    source_file: str
    source_row: int
    flags: tuple[str, ...] = ()
    missing_features: tuple[str, ...] = ()
    invalid_features: tuple[str, ...] = ()
    fingerprint: str = ""

    def sort_key(self) -> tuple[int, str]:
        return (self.first_seen_ms, self.fingerprint)

    def to_canonical(self) -> dict[str, Any]:
        return {
            "first_seen_ms": self.first_seen_ms,
            "last_seen_ms": self.last_seen_ms,
            "features": self.features,
            "labels": {
                "activity": self.labels.activity,
                "stage": self.labels.stage,
                "defender_response": self.labels.defender_response,
                "signature": self.labels.signature,
            },
            "identity": {
                "src_ip": self.identity.src_ip,
                "dst_ip": self.identity.dst_ip,
                "src_port": self.identity.src_port,
                "dst_port": self.identity.dst_port,
                "protocol": self.identity.protocol,
            },
            "provenance": {"source_file": self.source_file, "source_row": self.source_row},
            "flags": list(self.flags),
            "missing_features": list(self.missing_features),
            "invalid_features": list(self.invalid_features),
            "fingerprint": self.fingerprint,
        }


@dataclass
class FileAccounting:
    source_file: str
    input_rows: int = 0
    accepted: int = 0
    recoverable: int = 0
    quarantined: int = 0
    duplicates_removed: int = 0
    duplicates_different_source_file: int = 0
    key_collisions_preserved: int = 0
    quarantine_reasons: Counter[str] = field(default_factory=Counter)
    missing_feature_counts: Counter[str] = field(default_factory=Counter)
    invalid_feature_counts: Counter[str] = field(default_factory=Counter)
    accepted_malicious: int = 0
    header_ok: bool = True

    def reconciles(self) -> bool:
        return self.input_rows == self.accepted + self.quarantined + self.duplicates_removed

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_file": self.source_file,
            "input_rows": self.input_rows,
            "accepted": self.accepted,
            "recoverable_subset_of_accepted": self.recoverable,
            "quarantined": self.quarantined,
            "duplicates_removed": self.duplicates_removed,
            "duplicates_different_source_file": self.duplicates_different_source_file,
            "key_collisions_preserved": self.key_collisions_preserved,
            "accepted_malicious": self.accepted_malicious,
            "header_ok": self.header_ok,
            "quarantine_reasons": dict(sorted(self.quarantine_reasons.items())),
            "missing_feature_counts": dict(sorted(self.missing_feature_counts.items())),
            "invalid_feature_counts": dict(sorted(self.invalid_feature_counts.items())),
            "reconciles": self.reconciles(),
        }


class Deduplicator:
    """Cross-file exact-duplicate removal with key-collision preservation."""

    def __init__(self) -> None:
        self._fingerprints: dict[int, str] = {}  # fingerprint hash -> first source file
        self._key_to_fingerprint: dict[int, int] = {}

    @staticmethod
    def _hash(text: str) -> int:
        return int.from_bytes(hashlib.blake2b(text.encode(), digest_size=16).digest(), "big")

    def classify(self, record: FlowRecord) -> str:
        """Return 'new', 'duplicate', 'duplicate_different_file' or 'key_collision'."""
        fp = self._hash(record.fingerprint)
        folder = record.source_file
        if fp in self._fingerprints:
            return "duplicate_different_file" if self._fingerprints[fp] != folder else "duplicate"
        key = self._hash(
            "|".join((record.identity.src_ip, record.identity.dst_ip,
                      str(record.identity.src_port), str(record.identity.dst_port),
                      str(record.identity.protocol), str(record.first_seen_ms)))
        )
        collision = key in self._key_to_fingerprint
        self._fingerprints[fp] = folder
        self._key_to_fingerprint.setdefault(key, fp)
        return "key_collision" if collision else "new"


def _fingerprint(record: FlowRecord) -> str:
    parts = [
        record.identity.src_ip, record.identity.dst_ip,
        str(record.identity.src_port), str(record.identity.dst_port),
        str(record.identity.protocol), str(record.first_seen_ms),
        str(record.last_seen_ms), record.labels.activity, record.labels.stage,
        record.labels.defender_response, record.labels.signature,
    ]
    parts.extend(
        "None" if record.features[name] is None else repr(record.features[name])
        for name in FLOW_FEATURE_NAMES
    )
    return hashlib.blake2b("|".join(parts).encode(), digest_size=16).hexdigest()


def _parse_number(raw: str) -> float | None:
    if raw.strip() in _MISSING_TOKENS:
        return None
    return float(raw)


def _labels_valid(labels: FlowLabels) -> bool:
    return (
        labels.stage in KNOWN_STAGES
        and labels.signature in KNOWN_SIGNATURES
        and labels.defender_response in KNOWN_DEFENDER
        and bool(labels.activity)
    )


def parse_flow_row(
    fields: Sequence[str], source_file: str, source_row: int
) -> FlowRecord | str:
    """Parse one CSV row. Returns a record, or a quarantine reason string."""
    flags: list[str] = []
    if len(fields) < len(EXPECTED_HEADER):
        return "field_count_too_few"
    if len(fields) > len(EXPECTED_HEADER):
        # Recoverable only if the pre-free-text block is intact and the last
        # four fields are a valid label tuple. The free-text block (which
        # contains the unquoted commas) is discarded, never reinterpreted.
        labels = FlowLabels(*(f.strip() for f in fields[-4:]))
        if not _labels_valid(labels):
            return "field_count_too_many_labels_unrecoverable"
        fields = list(fields[:_FREE_TEXT_START]) + [""] * (
            _LABEL_START - _FREE_TEXT_START
        ) + list(fields[-4:])
        flags.append("recovered_malformed_free_text")
    def col(name: str) -> str:
        return fields[_IDX[name]]

    labels = FlowLabels(
        activity=col("Activity").strip(),
        stage=col("Stage").strip(),
        defender_response=col("DefenderResponse").strip(),
        signature=col("Signature").strip(),
    )
    if not _labels_valid(labels):
        return "label_vocabulary_mismatch"
    core: dict[str, int] = {}
    for name in _CORE_INT_FIELDS:
        try:
            value = _parse_number(col(name))
        except ValueError:
            return f"core_field_invalid:{name}"
        if value is None:
            return f"core_field_missing:{name}"
        core[name] = int(value)
    if core["bidirectional_last_seen_ms"] < core["bidirectional_first_seen_ms"]:
        return "last_seen_before_first_seen"
    if not col("src_ip").strip() or not col("dst_ip").strip():
        return "identity_missing"
    features: dict[str, float | None] = {}
    missing: list[str] = []
    invalid: list[str] = []
    for name, idx in zip(FLOW_FEATURE_NAMES, _FEATURE_IDX, strict=True):
        try:
            value = _parse_number(fields[idx])
        except ValueError:
            value = None
            invalid.append(name)
        features[name] = value
        if value is None and name not in invalid:
            missing.append(name)
    record = FlowRecord(
        first_seen_ms=core["bidirectional_first_seen_ms"],
        last_seen_ms=core["bidirectional_last_seen_ms"],
        features=features,
        labels=labels,
        identity=FlowIdentity(
            src_ip=col("src_ip").strip(),
            dst_ip=col("dst_ip").strip(),
            src_port=core["src_port"],
            dst_port=core["dst_port"],
            protocol=core["protocol"],
        ),
        source_file=source_file,
        source_row=source_row,
        flags=tuple(flags),
        missing_features=tuple(missing),
        invalid_features=tuple(invalid),
    )
    record.fingerprint = _fingerprint(record)
    return record


def iter_flow_file(
    path: Path,
    accounting: FileAccounting,
    deduplicator: Deduplicator | None = None,
    chunk_rows: int = 50_000,
) -> Iterator[FlowRecord]:
    """Stream accepted records from one CSV, updating accounting in place.

    ``chunk_rows`` only bounds internal buffering; results are identical for
    any chunk size (tested).
    """
    if chunk_rows <= 0:
        raise ValueError("chunk_rows must be positive")
    with path.open(newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        header = next(reader, [])
        if tuple(header) != EXPECTED_HEADER:
            accounting.header_ok = False
            for _ in reader:
                accounting.input_rows += 1
                accounting.quarantined += 1
                accounting.quarantine_reasons["header_mismatch"] += 1
            return
        buffer: list[tuple[int, list[str]]] = []

        def flush() -> Iterator[FlowRecord]:
            for row_number, fields in buffer:
                accounting.input_rows += 1
                parsed = parse_flow_row(fields, accounting.source_file, row_number)
                if isinstance(parsed, str):
                    accounting.quarantined += 1
                    accounting.quarantine_reasons[parsed] += 1
                    continue
                if deduplicator is not None:
                    verdict = deduplicator.classify(parsed)
                    if verdict in ("duplicate", "duplicate_different_file"):
                        accounting.duplicates_removed += 1
                        if verdict == "duplicate_different_file":
                            accounting.duplicates_different_source_file += 1
                        continue
                    if verdict == "key_collision":
                        accounting.key_collisions_preserved += 1
                        parsed.flags = (*parsed.flags, "key_collision_preserved")
                accounting.accepted += 1
                if "recovered_malformed_free_text" in parsed.flags:
                    accounting.recoverable += 1
                if parsed.labels.malicious:
                    accounting.accepted_malicious += 1
                accounting.missing_feature_counts.update(parsed.missing_features)
                accounting.invalid_feature_counts.update(parsed.invalid_features)
                yield parsed
            buffer.clear()

        for row_number, fields in enumerate(reader, start=2):
            if not fields:
                continue
            buffer.append((row_number, fields))
            if len(buffer) >= chunk_rows:
                yield from flush()
        yield from flush()


def discover_flow_files(data_dir: Path) -> list[Path]:
    root = data_dir / "processed" / "network-flows"
    return sorted(root.rglob("*_Flow_labeled.csv"))


def ingest_flow_files(
    paths: Sequence[Path],
    base_dir: Path | None = None,
    chunk_rows: int = 50_000,
) -> tuple[list[FileAccounting], Iterator[FlowRecord]]:
    """Ingest files in deterministic sorted order with global deduplication."""
    ordered = sorted(paths)
    accountings: list[FileAccounting] = []
    deduplicator = Deduplicator()

    def generate() -> Iterator[FlowRecord]:
        for path in ordered:
            rel = str(path.relative_to(base_dir)) if base_dir else path.name
            accounting = FileAccounting(source_file=rel)
            accountings.append(accounting)
            yield from iter_flow_file(path, accounting, deduplicator, chunk_rows)

    return accountings, generate()


def sort_records(records: Sequence[FlowRecord]) -> list[FlowRecord]:
    """Deterministic order: timestamp, then fingerprint tie-break."""
    return sorted(records, key=lambda r: r.sort_key())


def write_canonical_jsonl(records: Iterator[FlowRecord], out_path: Path) -> int:
    count = 0
    with out_path.open("w", encoding="utf-8") as fh:
        for record in records:
            fh.write(canonical_json(record.to_canonical()) + "\n")
            count += 1
    return count


def load_canonical_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)
