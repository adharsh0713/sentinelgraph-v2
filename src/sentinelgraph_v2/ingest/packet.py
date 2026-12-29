"""Deterministic PCAP header ingestion (Phase 2).

Stdlib-only parser for classic libpcap captures (Ethernet or raw-IP link
type, microsecond or nanosecond timestamps, either byte order). Only header
fields are extracted; payload bytes are counted, never retained. Malformed
packets and unsupported protocols are counted with machine-readable reasons
rather than silently dropped. No new dependency is introduced: the sampled
capture is plain Ethernet/IPv4/IPv6, which this parser covers and tests
synthetically.
"""

from __future__ import annotations

import struct
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_MAGIC_LE_US = 0xA1B2C3D4
_MAGIC_LE_NS = 0xA1B23C4D
_LINK_ETHERNET = 1
_LINK_RAW_IP = 101


@dataclass(frozen=True)
class PacketIdentity:
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: int


@dataclass
class PacketRecord:
    timestamp_ms: int
    features: dict[str, float | bool | None]
    identity: PacketIdentity
    sequence: int  # position in capture, deterministic tie-break
    tcp_sequence: int | None = None

    def to_canonical(self) -> dict[str, Any]:
        return {
            "timestamp_ms": self.timestamp_ms,
            "features": self.features,
            "identity": {
                "src_ip": self.identity.src_ip,
                "dst_ip": self.identity.dst_ip,
                "src_port": self.identity.src_port,
                "dst_port": self.identity.dst_port,
                "protocol": self.identity.protocol,
            },
            "sequence": self.sequence,
        }


@dataclass
class PacketAccounting:
    input_packets: int = 0
    parsed: int = 0
    malformed: Counter[str] = field(default_factory=Counter)
    unsupported: Counter[str] = field(default_factory=Counter)
    protocol_counts: Counter[int] = field(default_factory=Counter)
    ethertype_counts: Counter[int] = field(default_factory=Counter)
    feature_coverage: Counter[str] = field(default_factory=Counter)
    first_timestamp_ms: int | None = None
    last_timestamp_ms: int | None = None
    link_type: int | None = None
    truncated_records: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "input_packets": self.input_packets,
            "parsed": self.parsed,
            "malformed": dict(sorted(self.malformed.items())),
            "unsupported": dict(sorted(self.unsupported.items())),
            "protocol_counts": {str(k): v for k, v in sorted(self.protocol_counts.items())},
            "ethertype_counts": {str(k): v for k, v in sorted(self.ethertype_counts.items())},
            "feature_coverage": dict(sorted(self.feature_coverage.items())),
            "first_timestamp_ms": self.first_timestamp_ms,
            "last_timestamp_ms": self.last_timestamp_ms,
            "link_type": self.link_type,
            "truncated_records": self.truncated_records,
        }


def _ipv4(data: bytes) -> str:
    return ".".join(str(b) for b in data)


def _ipv6(data: bytes) -> str:
    groups = [struct.unpack_from("!H", data, i)[0] for i in range(0, 16, 2)]
    return ":".join(f"{g:x}" for g in groups)


def _parse_ip(
    data: bytes, version: int, accounting: PacketAccounting
) -> tuple[PacketIdentity, dict[str, float | bool | None], int | None, int] | str:
    """Return (identity, features, tcp_sequence, payload_length) or a reason."""
    features: dict[str, float | bool | None] = {
        "packet_length": None, "ip_total_length": None, "ttl_or_hop_limit": None,
        "ip_fragmented": None, "tcp_window": None, "tcp_syn": None, "tcp_ack": None,
        "tcp_psh": None, "tcp_rst": None, "tcp_fin": None, "tcp_urg": None,
        "tcp_ece": None, "tcp_cwr": None, "payload_length": None,
        "possible_retransmission": None,
    }
    if version == 4:
        if len(data) < 20:
            return "ipv4_header_truncated"
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            return "ipv4_header_invalid"
        total_length = struct.unpack_from("!H", data, 2)[0]
        frag = struct.unpack_from("!H", data, 6)[0]
        protocol = data[9]
        features["ip_total_length"] = total_length
        features["ttl_or_hop_limit"] = data[8]
        features["ip_fragmented"] = bool(frag & 0x2000) or bool(frag & 0x1FFF)
        src_ip, dst_ip = _ipv4(data[12:16]), _ipv4(data[16:20])
        transport = data[ihl:total_length] if total_length >= ihl else data[ihl:]
        fragmented = bool(features["ip_fragmented"])
    elif version == 6:
        if len(data) < 40:
            return "ipv6_header_truncated"
        payload_length = struct.unpack_from("!H", data, 4)[0]
        protocol = data[6]
        features["ip_total_length"] = payload_length + 40
        features["ttl_or_hop_limit"] = data[7]
        features["ip_fragmented"] = None  # extension headers not walked; explicit missing
        src_ip, dst_ip = _ipv6(data[8:24]), _ipv6(data[24:40])
        transport = data[40:40 + payload_length]
        fragmented = False
        if protocol in (0, 43, 44, 50, 51, 60):
            accounting.unsupported[f"ipv6_extension_header_{protocol}"] += 1
            return "ipv6_extension_header_unsupported"
    else:
        return f"ip_version_unsupported_{version}"

    src_port: int | None = None
    dst_port: int | None = None
    tcp_sequence: int | None = None
    payload_length = 0
    if fragmented:
        # Non-first fragments carry no transport header; ports stay missing.
        features["payload_length"] = len(transport)
        payload_length = len(transport)
    elif protocol == 6:  # TCP
        if len(transport) < 20:
            return "tcp_header_truncated"
        src_port, dst_port = struct.unpack_from("!HH", transport, 0)
        tcp_sequence = struct.unpack_from("!I", transport, 4)[0]
        header_len = (transport[12] >> 4) * 4
        if header_len < 20 or len(transport) < header_len:
            return "tcp_header_invalid"
        flags = transport[13]
        features["tcp_window"] = struct.unpack_from("!H", transport, 14)[0]
        for name, bit in (("tcp_fin", 0x01), ("tcp_syn", 0x02), ("tcp_rst", 0x04),
                          ("tcp_psh", 0x08), ("tcp_ack", 0x10), ("tcp_urg", 0x20),
                          ("tcp_ece", 0x40), ("tcp_cwr", 0x80)):
            features[name] = bool(flags & bit)
        payload_length = len(transport) - header_len
        features["payload_length"] = payload_length
    elif protocol == 17:  # UDP
        if len(transport) < 8:
            return "udp_header_truncated"
        src_port, dst_port = struct.unpack_from("!HH", transport, 0)
        payload_length = max(0, len(transport) - 8)
        features["payload_length"] = payload_length
    elif protocol in (1, 58):  # ICMP / ICMPv6: no ports, type/code not retained as identity
        payload_length = len(transport)
        features["payload_length"] = payload_length
    else:
        accounting.unsupported[f"ip_protocol_{protocol}"] += 1
        features["payload_length"] = len(transport)
        payload_length = len(transport)
    identity = PacketIdentity(src_ip, dst_ip, src_port, dst_port, protocol)
    return identity, features, tcp_sequence, payload_length


def iter_pcap(path: Path, accounting: PacketAccounting) -> Iterator[PacketRecord]:
    """Stream parsed packets from a classic pcap file, deterministically."""
    seen_tcp: set[tuple[str, str, int, int, int, int]] = set()
    with path.open("rb") as fh:
        header = fh.read(24)
        if len(header) < 24:
            accounting.malformed["pcap_global_header_truncated"] += 1
            return
        magic = struct.unpack("<I", header[:4])[0]
        if magic == _MAGIC_LE_US:
            endian, divisor = "<", 1_000
        elif magic == _MAGIC_LE_NS:
            endian, divisor = "<", 1_000_000
        elif struct.unpack(">I", header[:4])[0] == _MAGIC_LE_US:
            endian, divisor = ">", 1_000
        elif struct.unpack(">I", header[:4])[0] == _MAGIC_LE_NS:
            endian, divisor = ">", 1_000_000
        else:
            accounting.malformed["pcap_magic_unknown"] += 1
            return
        link_type = struct.unpack(endian + "I", header[20:24])[0]
        accounting.link_type = link_type
        if link_type not in (_LINK_ETHERNET, _LINK_RAW_IP):
            accounting.unsupported[f"link_type_{link_type}"] += 1
            return
        sequence = 0
        while True:
            record_header = fh.read(16)
            if not record_header:
                break
            if len(record_header) < 16:
                accounting.truncated_records += 1
                break
            ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(
                endian + "IIII", record_header
            )
            data = fh.read(incl_len)
            if len(data) < incl_len:
                accounting.truncated_records += 1
                break
            accounting.input_packets += 1
            timestamp_ms = ts_sec * 1000 + ts_frac // divisor
            if accounting.first_timestamp_ms is None:
                accounting.first_timestamp_ms = timestamp_ms
            accounting.last_timestamp_ms = timestamp_ms
            if link_type == _LINK_ETHERNET:
                if len(data) < 14:
                    accounting.malformed["ethernet_frame_truncated"] += 1
                    sequence += 1
                    continue
                ethertype = struct.unpack_from("!H", data, 12)[0]
                offset = 14
                if ethertype == 0x8100:  # VLAN tag
                    if len(data) < 18:
                        accounting.malformed["vlan_frame_truncated"] += 1
                        sequence += 1
                        continue
                    ethertype = struct.unpack_from("!H", data, 16)[0]
                    offset = 18
                accounting.ethertype_counts[ethertype] += 1
                if ethertype == 0x0800:
                    version = 4
                elif ethertype == 0x86DD:
                    version = 6
                else:
                    accounting.unsupported[f"ethertype_0x{ethertype:04x}"] += 1
                    sequence += 1
                    continue
                payload = data[offset:]
            else:
                if not data:
                    accounting.malformed["raw_ip_empty"] += 1
                    sequence += 1
                    continue
                version = data[0] >> 4
                payload = data
            parsed = _parse_ip(payload, version, accounting)
            if isinstance(parsed, str):
                accounting.malformed[parsed] += 1
                sequence += 1
                continue
            identity, features, tcp_sequence, payload_length = parsed
            features["packet_length"] = len(data)
            if identity.protocol == 6 and tcp_sequence is not None and payload_length > 0:
                key = (identity.src_ip, identity.dst_ip, identity.src_port or 0,
                       identity.dst_port or 0, tcp_sequence, payload_length)
                features["possible_retransmission"] = key in seen_tcp
                seen_tcp.add(key)
            accounting.parsed += 1
            accounting.protocol_counts[identity.protocol] += 1
            for name, value in features.items():
                if value is not None:
                    accounting.feature_coverage[name] += 1
            yield PacketRecord(
                timestamp_ms=timestamp_ms,
                features=features,
                identity=identity,
                sequence=sequence,
                tcp_sequence=tcp_sequence,
            )
            sequence += 1
