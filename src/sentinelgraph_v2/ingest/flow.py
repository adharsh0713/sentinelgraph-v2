"""Canonical flow ingestion for Unraveled (DAPT2021) NFStream CSVs.

Design rules (Phase 2):
- The source schema is discovered and validated against the known 89-column
  NFStream layout; an unknown header quarantines the whole file explicitly.
- Malformed rows are never silently field-shifted. Rows with extra fields
  are *recoverable* only when the entire 77-field fixed-width prefix before
  the free-text block validates field by field (schema type/format, value
  ranges, identity formats, and cross-field arithmetic invariants) and the
  final four fields form an audited label tuple exactly; the free-text
  block is then discarded as missing and the record is flagged. The label
  tuple is taken positionally from the last four fields only after that
  validation; it is never reconstructed or inferred from neighbouring
  columns. Anything else is quarantined with a machine-readable reason.
- Labels, identity and provenance live in separate containers from the
  feature mapping, which is built by iterating the feature allowlist.
- Accounting reconciles exactly per file:
  input_rows = accepted + quarantined + verified_duplicates_removed.
  Recoverable rows are a flagged subset of accepted.
- Deduplication fingerprint: BLAKE2b-128 over the canonical identity,
  timestamps, feature values and labels. The raw source fields excluded
  from the fingerprint are enumerated in ``EXCLUDED_FROM_FINGERPRINT``
  with their categories; fingerprint repeats are *canonical-equivalent*
  duplicates (identical canonical representation), which is not the same
  claim as byte-identical source records — see
  ``scripts/audit_deduplication.py`` and the Phase 2 data-quality report
  for the measured difference. Duplicates are sub-classified as
  different-source-file when they appear in another file (for example in
  an overlapping folder; a different source file alone does not establish
  a different capture point). Records sharing a flow key
  (identity + first_seen) with a *different* fingerprint are key
  collisions: preserved and flagged, never removed. Legitimate repeats
  differ in first_seen and are untouched.
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import math
import re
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
#: Audited Activity vocabulary (Phase 1): ``Normal`` plus the 11 malicious
#: values observed in the distributed flows. Nothing else is invented.
KNOWN_ACTIVITIES = frozenset(
    {
        "Normal",
        "Maintain Access",
        "Encrypted Channel: Symmetric Cryptography",
        "Bruteforce: Password Guessing",
        "Active Scanning: Scanning IP Blocks",
        "Data Transfer Size Limits",
        "Remote System Discovery",
        "Exfiltration over C2 channel",
        "Remove Traces",
        "Unsecured Credentials",
        "Hijack Execution Flow: Path Interception by PATH Environment Variable",
        "Active Scanning: Vulnerability Scanning",
    }
)
#: Audited (Activity, Stage, DefenderResponse, Signature) tuples. Label
#: validation is tuple-level, not per-field: a combination that never
#: occurs in the audited corpus is not a valid label, however plausible
#: each field looks alone. ``Detected`` occurs exactly on Reconnaissance
#: flows; the seven ``nan`` signatures are the Hijack Execution Flow rows.
ALLOWED_LABEL_TUPLES = frozenset(
    {
        ("Normal", "Benign", "Benign", "None"),
        ("Maintain Access", "Lateral Movement", "Benign", "APT"),
        ("Encrypted Channel: Symmetric Cryptography", "Establish Foothold", "Benign", "APT"),
        ("Bruteforce: Password Guessing", "Reconnaissance", "Detected", "AA"),
        ("Active Scanning: Scanning IP Blocks", "Reconnaissance", "Detected", "AA"),
        ("Active Scanning: Vulnerability Scanning", "Reconnaissance", "Detected", "AA"),
        ("Remote System Discovery", "Reconnaissance", "Detected", "APT"),
        ("Remote System Discovery", "Lateral Movement", "Benign", "APT"),
        ("Data Transfer Size Limits", "Data Exfiltration", "Benign", "APT"),
        ("Exfiltration over C2 channel", "Data Exfiltration", "Benign", "APT"),
        ("Unsecured Credentials", "Data Exfiltration", "Benign", "APT"),
        ("Remove Traces", "Cover up", "Benign", "APT"),
        (
            "Hijack Execution Flow: Path Interception by PATH Environment Variable",
            "Establish Foothold",
            "Benign",
            "nan",
        ),
    }
)

# --- Fixed-width prefix schema (fields before the free-text block) ---------
# Recovery of an extra-field row is allowed only if every one of these 77
# fields validates against its schema below. An extra delimiter anywhere
# in the prefix shifts subsequent values into wrong-typed slots and breaks
# the format, range, identity or arithmetic checks, so a shifted prefix
# cannot pass silently; ambiguous rows are quarantined instead.
PREFIX_FIELDS: tuple[str, ...] = EXPECTED_HEADER[:_FREE_TEXT_START]
_INT_PREFIX_FIELDS = frozenset(
    {
        "id", "expiration_id", "src_port", "dst_port", "protocol",
        "ip_version", "vlan_id", "tunnel_id",
        "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
        "bidirectional_duration_ms", "bidirectional_packets",
        "bidirectional_bytes", "src2dst_first_seen_ms",
        "src2dst_last_seen_ms", "src2dst_duration_ms", "src2dst_packets",
        "src2dst_bytes", "dst2src_first_seen_ms", "dst2src_last_seen_ms",
        "dst2src_duration_ms", "dst2src_packets", "dst2src_bytes",
    }
    | {
        f"{direction}_{flag}_packets"
        for direction in ("bidirectional", "src2dst", "dst2src")
        for flag in ("syn", "cwr", "ece", "urg", "ack", "psh", "rst", "fin")
    }
)
_FLOAT_PREFIX_FIELDS = frozenset(
    f"{direction}_{stat}_{kind}"
    for direction in ("bidirectional", "src2dst", "dst2src")
    for stat in ("min", "mean", "stddev", "max")
    for kind in ("ps", "piat_ms")
)
_IP_PREFIX_FIELDS = frozenset({"src_ip", "dst_ip"})
_MAC_PREFIX_FIELDS = frozenset({"src_mac", "dst_mac"})
_OUI_PREFIX_FIELDS = frozenset({"src_oui", "dst_oui"})
assert (
    _INT_PREFIX_FIELDS | _FLOAT_PREFIX_FIELDS | _IP_PREFIX_FIELDS
    | _MAC_PREFIX_FIELDS | _OUI_PREFIX_FIELDS
) == frozenset(PREFIX_FIELDS)
_INT_RE = re.compile(r"-?\d+")
_MAC_RE = re.compile(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
_OUI_RE = re.compile(r"([0-9a-fA-F]{2}:){2}[0-9a-fA-F]{2}")
# Plausible epoch-millisecond window for capture timestamps (2000-2100 UTC).
_MIN_EPOCH_MS = 946_684_800_000
_MAX_EPOCH_MS = 4_102_444_800_000

_CORE_INT_FIELDS = (
    "src_port", "dst_port", "protocol",
    "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
    "bidirectional_packets",
)
_MISSING_TOKENS = frozenset({"", "nan", "NaN", "None", "null"})
_IDX = {name: i for i, name in enumerate(EXPECTED_HEADER)}
_FEATURE_IDX = tuple(_IDX[name] for name in FLOW_FEATURE_NAMES)

#: Raw source fields included in the deduplication fingerprint: canonical
#: identity, bidirectional timestamps, allowlisted features and labels.
FINGERPRINT_FIELDS: tuple[str, ...] = tuple(
    name
    for name in EXPECTED_HEADER
    if name
    in frozenset(
        {"src_ip", "dst_ip", "bidirectional_first_seen_ms",
         "bidirectional_last_seen_ms"}
        | frozenset(FLOW_FEATURE_NAMES)
        | frozenset(LABEL_FIELDS)
    )
)
#: Every raw source field excluded from the fingerprint, by category.
#: A fingerprint repeat may therefore differ in these fields; it is a
#: canonical-equivalent duplicate, not automatically an exact source
#: record duplicate. ``scripts/audit_deduplication.py`` measures how
#: often removed duplicates actually differ in each of these fields.
EXCLUDED_FROM_FINGERPRINT: dict[str, str] = {
    "id": "bookkeeping: exporter row identifier",
    "expiration_id": "bookkeeping: exporter flow-expiry identifier",
    "src_mac": "identity/topology: raw MAC address",
    "dst_mac": "identity/topology: raw MAC address",
    "src_oui": "identity/topology: MAC vendor prefix",
    "dst_oui": "identity/topology: MAC vendor prefix",
    "vlan_id": "identity/topology: capture/topology identifier",
    "tunnel_id": "identity/topology: capture/topology identifier",
    "src2dst_first_seen_ms": "directional timestamp: alignment metadata",
    "src2dst_last_seen_ms": "directional timestamp: alignment metadata",
    "dst2src_first_seen_ms": "directional timestamp: alignment metadata",
    "dst2src_last_seen_ms": "directional timestamp: alignment metadata",
    "application_name": "DPI/free-text: application classification string",
    "application_category_name": "DPI/free-text: application category string",
    "application_is_guessed": "DPI/free-text: DPI bookkeeping flag",
    "requested_server_name": "DPI/free-text: raw hostname identity",
    "client_fingerprint": "DPI/free-text: identity fingerprint string",
    "server_fingerprint": "DPI/free-text: identity fingerprint string",
    "user_agent": "DPI/free-text: raw identity string",
    "content_type": "DPI/free-text: payload-derived string",
}
assert frozenset(FINGERPRINT_FIELDS) | frozenset(EXCLUDED_FROM_FINGERPRINT) == frozenset(
    EXPECTED_HEADER
)
assert not frozenset(FINGERPRINT_FIELDS) & frozenset(EXCLUDED_FROM_FINGERPRINT)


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
    """Cross-file canonical-equivalent duplicate removal, preserving collisions."""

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
        labels.activity in KNOWN_ACTIVITIES
        and labels.stage in KNOWN_STAGES
        and labels.signature in KNOWN_SIGNATURES
        and labels.defender_response in KNOWN_DEFENDER
        and (
            labels.activity,
            labels.stage,
            labels.defender_response,
            labels.signature,
        )
        in ALLOWED_LABEL_TUPLES
    )


def _validate_fixed_prefix(fields: Sequence[str]) -> str | None:
    """Validate all 77 fixed-width prefix fields; return a reason or None.

    Every field must be present and match its schema type/format and value
    range, identity fields must parse as IP/MAC/OUI with the OUI equal to
    the MAC prefix and ``ip_version`` matching both address families, and
    the cross-field arithmetic invariants of the NFStream export must hold
    (directional packets/bytes/flag counts sum to the bidirectional
    counts, durations equal last-minus-first, directional timestamps lie
    inside the bidirectional interval, min <= mean <= max statistics).
    A prefix shifted by an extra delimiter cannot satisfy all of these.
    """
    if len(fields) < _FREE_TEXT_START:
        return "recovery_prefix_too_short"
    numeric: dict[str, float] = {}
    for name in PREFIX_FIELDS:
        raw = fields[_IDX[name]].strip()
        if raw in _MISSING_TOKENS:
            return f"recovery_prefix_missing:{name}"
        if name in _IP_PREFIX_FIELDS:
            try:
                ipaddress.ip_address(raw)
            except ValueError:
                return f"recovery_prefix_invalid:{name}"
        elif name in _MAC_PREFIX_FIELDS:
            if not _MAC_RE.fullmatch(raw):
                return f"recovery_prefix_invalid:{name}"
        elif name in _OUI_PREFIX_FIELDS:
            if not _OUI_RE.fullmatch(raw):
                return f"recovery_prefix_invalid:{name}"
        elif name in _INT_PREFIX_FIELDS:
            if not _INT_RE.fullmatch(raw):
                return f"recovery_prefix_invalid:{name}"
            numeric[name] = float(int(raw))
        else:  # float statistic
            try:
                value = float(raw)
            except ValueError:
                return f"recovery_prefix_invalid:{name}"
            if not math.isfinite(value):
                return f"recovery_prefix_invalid:{name}"
            numeric[name] = value
    # Value ranges.
    for name in ("src_port", "dst_port"):
        if not 0 <= numeric[name] <= 65535:
            return f"recovery_prefix_out_of_range:{name}"
    if not 0 <= numeric["protocol"] <= 255:
        return "recovery_prefix_out_of_range:protocol"
    if numeric["ip_version"] not in (4, 6):
        return "recovery_prefix_out_of_range:ip_version"
    if not 0 <= numeric["vlan_id"] <= 4095:
        return "recovery_prefix_out_of_range:vlan_id"
    for name, value in numeric.items():
        if value < 0:
            return f"recovery_prefix_out_of_range:{name}"
    for name in (
        "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
        "src2dst_first_seen_ms", "src2dst_last_seen_ms",
    ):
        if not _MIN_EPOCH_MS <= numeric[name] <= _MAX_EPOCH_MS:
            return f"recovery_prefix_out_of_range:{name}"
    # Exporter semantics, verified on the corpus: an empty dst2src
    # direction (no response packets) is encoded with first/last/duration
    # all zero, not epoch timestamps. That exact sentinel is valid; any
    # other zero or out-of-range directional timestamp is not.
    dst2src_empty = numeric["dst2src_packets"] == 0
    if dst2src_empty:
        if not (
            numeric["dst2src_bytes"] == 0
            and numeric["dst2src_first_seen_ms"] == 0
            and numeric["dst2src_last_seen_ms"] == 0
            and numeric["dst2src_duration_ms"] == 0
        ):
            return "recovery_prefix_inconsistent:dst2src_empty_direction"
    else:
        for name in ("dst2src_first_seen_ms", "dst2src_last_seen_ms"):
            if not _MIN_EPOCH_MS <= numeric[name] <= _MAX_EPOCH_MS:
                return f"recovery_prefix_out_of_range:{name}"
    # Identity consistency.
    for side in ("src", "dst"):
        mac = fields[_IDX[f"{side}_mac"]].strip().lower()
        oui = fields[_IDX[f"{side}_oui"]].strip().lower()
        if oui != mac[:8]:
            return f"recovery_prefix_inconsistent:{side}_oui"
        family = ipaddress.ip_address(fields[_IDX[f"{side}_ip"]].strip()).version
        if family != int(numeric["ip_version"]):
            return f"recovery_prefix_inconsistent:{side}_ip_version"
    # Cross-field arithmetic invariants.
    for measure in ("packets", "bytes"):
        if numeric[f"bidirectional_{measure}"] != (
            numeric[f"src2dst_{measure}"] + numeric[f"dst2src_{measure}"]
        ):
            return f"recovery_prefix_inconsistent:bidirectional_{measure}"
    for flag in ("syn", "cwr", "ece", "urg", "ack", "psh", "rst", "fin"):
        if numeric[f"bidirectional_{flag}_packets"] != (
            numeric[f"src2dst_{flag}_packets"] + numeric[f"dst2src_{flag}_packets"]
        ):
            return f"recovery_prefix_inconsistent:bidirectional_{flag}_packets"
    for direction in ("bidirectional", "src2dst", "dst2src"):
        if numeric[f"{direction}_duration_ms"] != (
            numeric[f"{direction}_last_seen_ms"] - numeric[f"{direction}_first_seen_ms"]
        ):
            return f"recovery_prefix_inconsistent:{direction}_duration_ms"
        for kind in ("ps", "piat_ms"):
            if not (
                numeric[f"{direction}_min_{kind}"]
                <= numeric[f"{direction}_mean_{kind}"]
                <= numeric[f"{direction}_max_{kind}"]
            ):
                return f"recovery_prefix_inconsistent:{direction}_{kind}_order"
    if numeric["src2dst_first_seen_ms"] != numeric["bidirectional_first_seen_ms"]:
        return "recovery_prefix_inconsistent:src2dst_first_seen_ms"
    if numeric["bidirectional_last_seen_ms"] != max(
        numeric["src2dst_last_seen_ms"], numeric["dst2src_last_seen_ms"]
    ):
        return "recovery_prefix_inconsistent:bidirectional_last_seen_ms"
    for direction in ("src2dst", "dst2src"):
        if direction == "dst2src" and dst2src_empty:
            continue  # zero sentinel, checked above
        if not (
            numeric["bidirectional_first_seen_ms"]
            <= numeric[f"{direction}_first_seen_ms"]
            <= numeric[f"{direction}_last_seen_ms"]
            <= numeric["bidirectional_last_seen_ms"]
        ):
            return f"recovery_prefix_inconsistent:{direction}_timestamps"
    return None


def parse_flow_row(
    fields: Sequence[str], source_file: str, source_row: int
) -> FlowRecord | str:
    """Parse one CSV row. Returns a record, or a quarantine reason string."""
    flags: list[str] = []
    if len(fields) < len(EXPECTED_HEADER):
        return "field_count_too_few"
    if len(fields) > len(EXPECTED_HEADER):
        # Recoverable only if the entire fixed-width prefix validates field
        # by field and the last four fields are an audited label tuple.
        # The free-text block (which contains the unquoted commas) is
        # discarded, never reinterpreted; labels are never inferred from
        # neighbouring columns. Ambiguous corruption is quarantined.
        prefix_reason = _validate_fixed_prefix(fields)
        if prefix_reason is not None:
            return prefix_reason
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
