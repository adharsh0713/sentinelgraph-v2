"""Feature allowlist and provenance for canonical telemetry (Phase 2).

Only fields named here may enter a model feature matrix. Labels, identity
fields, capture-point identity and NIDS output are structurally separate:
they are parsed into label/metadata/identity containers and can never be
selected as features because feature construction iterates this allowlist,
never the source columns.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class FeatureSpec:
    """Provenance for one retained feature."""

    name: str
    source_field: str
    transformation: str
    dtype: str
    missing_treatment: str
    origin: str  # "flow" or "packet"
    available_at_inference: bool
    identity_or_label: bool = False


def _flow(name: str, dtype: str = "float") -> FeatureSpec:
    return FeatureSpec(
        name=name,
        source_field=name,
        transformation="identity (numeric parse); missing/invalid -> None + flag",
        dtype=dtype,
        missing_treatment="explicit None; counted in state missingness, never zero-filled",
        origin="flow",
        available_at_inference=True,
    )


_FLOW_FEATURE_NAMES: tuple[str, ...] = (
    "src_port",
    "dst_port",
    "protocol",
    "ip_version",
    "bidirectional_duration_ms",
    "bidirectional_packets",
    "bidirectional_bytes",
    "src2dst_duration_ms",
    "src2dst_packets",
    "src2dst_bytes",
    "dst2src_duration_ms",
    "dst2src_packets",
    "dst2src_bytes",
    "bidirectional_min_ps",
    "bidirectional_mean_ps",
    "bidirectional_stddev_ps",
    "bidirectional_max_ps",
    "src2dst_min_ps",
    "src2dst_mean_ps",
    "src2dst_stddev_ps",
    "src2dst_max_ps",
    "dst2src_min_ps",
    "dst2src_mean_ps",
    "dst2src_stddev_ps",
    "dst2src_max_ps",
    "bidirectional_min_piat_ms",
    "bidirectional_mean_piat_ms",
    "bidirectional_stddev_piat_ms",
    "bidirectional_max_piat_ms",
    "src2dst_min_piat_ms",
    "src2dst_mean_piat_ms",
    "src2dst_stddev_piat_ms",
    "src2dst_max_piat_ms",
    "dst2src_min_piat_ms",
    "dst2src_mean_piat_ms",
    "dst2src_stddev_piat_ms",
    "dst2src_max_piat_ms",
    "bidirectional_syn_packets",
    "bidirectional_cwr_packets",
    "bidirectional_ece_packets",
    "bidirectional_urg_packets",
    "bidirectional_ack_packets",
    "bidirectional_psh_packets",
    "bidirectional_rst_packets",
    "bidirectional_fin_packets",
    "src2dst_syn_packets",
    "src2dst_cwr_packets",
    "src2dst_ece_packets",
    "src2dst_urg_packets",
    "src2dst_ack_packets",
    "src2dst_psh_packets",
    "src2dst_rst_packets",
    "src2dst_fin_packets",
    "dst2src_syn_packets",
    "dst2src_cwr_packets",
    "dst2src_ece_packets",
    "dst2src_urg_packets",
    "dst2src_ack_packets",
    "dst2src_psh_packets",
    "dst2src_rst_packets",
    "dst2src_fin_packets",
)

FLOW_FEATURES: tuple[FeatureSpec, ...] = tuple(_flow(n) for n in _FLOW_FEATURE_NAMES)
FLOW_FEATURE_NAMES: tuple[str, ...] = _FLOW_FEATURE_NAMES

_PACKET_DEFS: tuple[tuple[str, str, str], ...] = (
    ("packet_length", "captured frame length", "int"),
    ("ip_total_length", "IPv4 total length / IPv6 payload length + header", "int"),
    ("ttl_or_hop_limit", "IPv4 TTL / IPv6 hop limit", "int"),
    ("ip_fragmented", "IPv4 MF flag or non-zero fragment offset", "bool"),
    ("tcp_window", "TCP window size (TCP only, else missing)", "int"),
    ("tcp_syn", "TCP SYN flag", "bool"),
    ("tcp_ack", "TCP ACK flag", "bool"),
    ("tcp_psh", "TCP PSH flag", "bool"),
    ("tcp_rst", "TCP RST flag", "bool"),
    ("tcp_fin", "TCP FIN flag", "bool"),
    ("tcp_urg", "TCP URG flag", "bool"),
    ("tcp_ece", "TCP ECE flag", "bool"),
    ("tcp_cwr", "TCP CWR flag", "bool"),
    ("payload_length", "derived transport payload byte count; payload never retained", "int"),
    (
        "possible_retransmission",
        "same flow+direction TCP sequence and payload length seen before in capture",
        "bool",
    ),
)

PACKET_FEATURES: tuple[FeatureSpec, ...] = tuple(
    FeatureSpec(
        name=name,
        source_field=source,
        transformation="header parse; unsupported/absent -> None + coverage count",
        dtype=dtype,
        missing_treatment="explicit None; counted in state missingness, never zero-filled",
        origin="packet",
        available_at_inference=True,
    )
    for name, source, dtype in _PACKET_DEFS
)
PACKET_FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in PACKET_FEATURES)

#: Source fields that must never enter a feature matrix, with the reason.
EXCLUDED_FIELDS: dict[str, str] = {
    "id": "row identifier, not behaviour",
    "expiration_id": "exporter bookkeeping, not behaviour",
    "src_ip": "raw identity; memorisation shortcut",
    "dst_ip": "raw identity; memorisation shortcut",
    "src_mac": "raw identity",
    "dst_mac": "raw identity",
    "src_oui": "identity-derived vendor prefix",
    "dst_oui": "identity-derived vendor prefix",
    "vlan_id": "capture/topology identity",
    "tunnel_id": "capture/topology identity",
    "bidirectional_first_seen_ms": "timestamp; window index, not a feature",
    "bidirectional_last_seen_ms": "timestamp; alignment metadata",
    "src2dst_first_seen_ms": "timestamp; alignment metadata",
    "src2dst_last_seen_ms": "timestamp; alignment metadata",
    "dst2src_first_seen_ms": "timestamp; alignment metadata",
    "dst2src_last_seen_ms": "timestamp; alignment metadata",
    "application_name": "DPI classification; identity-like, availability varies",
    "application_category_name": "DPI classification; identity-like",
    "application_is_guessed": "DPI bookkeeping",
    "requested_server_name": "raw hostname identity",
    "client_fingerprint": "identity fingerprint",
    "server_fingerprint": "identity fingerprint",
    "user_agent": "raw identity string; also the malformed-row source",
    "content_type": "payload-derived string",
    "Activity": "label",
    "Stage": "label",
    "DefenderResponse": "label; deterministic function of Stage (leakage)",
    "Signature": "label; attacker-group identity (leakage)",
}

LABEL_FIELDS: tuple[str, ...] = ("Activity", "Stage", "DefenderResponse", "Signature")
IDENTITY_FIELDS: tuple[str, ...] = ("src_ip", "dst_ip", "src_port", "dst_port", "protocol")


def assert_no_leakage(feature_names: tuple[str, ...] | list[str]) -> None:
    """Raise if any proposed feature is excluded or label/identity-derived."""
    bad = [n for n in feature_names if n in EXCLUDED_FIELDS]
    if bad:
        raise ValueError(f"leakage/identity fields proposed as features: {bad}")
