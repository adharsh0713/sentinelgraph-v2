"""Synthetic fixtures only: no dataset rows, IPs are documentation ranges."""

from __future__ import annotations

import csv
import struct
from pathlib import Path

from sentinelgraph_v2.ingest.flow import EXPECTED_HEADER


def flow_row(**overrides: str) -> list[str]:
    row = {name: "0" for name in EXPECTED_HEADER}
    row.update(
        {
            "src_ip": "192.0.2.1", "dst_ip": "198.51.100.2",
            "src_mac": "00:00:00:00:00:01", "dst_mac": "00:00:00:00:00:02",
            "src_oui": "00:00:00", "dst_oui": "00:00:00",
            "src_port": "12345", "dst_port": "443", "protocol": "6",
            "ip_version": "4",
            "bidirectional_first_seen_ms": "1624492800000",
            "bidirectional_last_seen_ms": "1624492801000",
            "bidirectional_duration_ms": "1000",
            "bidirectional_packets": "10", "bidirectional_bytes": "1000",
            "src2dst_first_seen_ms": "1624492800000",
            "src2dst_last_seen_ms": "1624492801000",
            "src2dst_duration_ms": "1000",
            "src2dst_packets": "6", "src2dst_bytes": "600",
            "dst2src_first_seen_ms": "1624492800100",
            "dst2src_last_seen_ms": "1624492801000",
            "dst2src_duration_ms": "900",
            "dst2src_packets": "4", "dst2src_bytes": "400",
            "bidirectional_min_ps": "40", "bidirectional_mean_ps": "100.0",
            "bidirectional_stddev_ps": "10.0", "bidirectional_max_ps": "200",
            "src2dst_min_ps": "40", "src2dst_mean_ps": "100.0",
            "src2dst_stddev_ps": "10.0", "src2dst_max_ps": "200",
            "dst2src_min_ps": "40", "dst2src_mean_ps": "100.0",
            "dst2src_stddev_ps": "10.0", "dst2src_max_ps": "200",
            "bidirectional_min_piat_ms": "0", "bidirectional_mean_piat_ms": "100.0",
            "bidirectional_stddev_piat_ms": "10.0", "bidirectional_max_piat_ms": "500",
            "src2dst_min_piat_ms": "0", "src2dst_mean_piat_ms": "100.0",
            "src2dst_stddev_piat_ms": "10.0", "src2dst_max_piat_ms": "500",
            "dst2src_min_piat_ms": "0", "dst2src_mean_piat_ms": "100.0",
            "dst2src_stddev_piat_ms": "10.0", "dst2src_max_piat_ms": "500",
            "bidirectional_syn_packets": "1", "src2dst_syn_packets": "1",
            "bidirectional_ack_packets": "5", "src2dst_ack_packets": "2",
            "dst2src_ack_packets": "3",
            "bidirectional_psh_packets": "2", "src2dst_psh_packets": "1",
            "dst2src_psh_packets": "1",
            "bidirectional_fin_packets": "1", "dst2src_fin_packets": "1",
            "application_name": "TLS", "application_category_name": "Network",
            "requested_server_name": "example.invalid",
            "client_fingerprint": "nan", "server_fingerprint": "nan",
            "user_agent": "nan", "content_type": "nan",
            "Activity": "Normal", "Stage": "Benign",
            "DefenderResponse": "Benign", "Signature": "None",
        }
    )
    row.update(overrides)
    return [row[name] for name in EXPECTED_HEADER]


def write_flow_csv(path: Path, rows: list[list[str]], header: list[str] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(header or list(EXPECTED_HEADER))
        writer.writerows(rows)
    return path


def tcp_packet(
    src_ip: str = "192.0.2.1", dst_ip: str = "198.51.100.2",
    src_port: int = 12345, dst_port: int = 443, seq: int = 100,
    flags: int = 0x18, window: int = 8192, ttl: int = 64,
    payload: bytes = b"abcd", fragmented: bool = False,
) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 0, 5 << 4,
                      flags, window, 0, 0) + payload
    total = 20 + len(tcp)
    frag = 0x2000 if fragmented else 0
    ip = struct.pack("!BBHHHBBH", 0x45, 0, total, 1, frag, ttl, 6, 0)
    ip += bytes(int(p) for p in src_ip.split("."))
    ip += bytes(int(p) for p in dst_ip.split("."))
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    return eth + ip + tcp


def udp_packet(payload: bytes = b"xy") -> bytes:
    udp = struct.pack("!HHHH", 5353, 53, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 32, 17, 0)
    ip += bytes([192, 0, 2, 1]) + bytes([198, 51, 100, 2])
    return b"\x00" * 12 + struct.pack("!H", 0x0800) + ip + udp


def write_pcap(path: Path, packets: list[tuple[int, bytes]]) -> Path:
    """packets: (timestamp_ms, frame)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts_ms, frame in packets:
            fh.write(struct.pack("<IIII", ts_ms // 1000, (ts_ms % 1000) * 1000,
                                 len(frame), len(frame)))
            fh.write(frame)
    return path
