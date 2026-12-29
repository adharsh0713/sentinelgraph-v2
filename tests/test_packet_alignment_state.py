import struct
from pathlib import Path

from sentinelgraph_v2.ingest.alignment import align_packets_to_flows
from sentinelgraph_v2.ingest.flow import parse_flow_row
from sentinelgraph_v2.ingest.packet import PacketAccounting, iter_pcap
from sentinelgraph_v2.repro import canonical_json
from sentinelgraph_v2.state.builder import StateConfig, build_states, window_index
from tests.synthetic import flow_row, tcp_packet, udp_packet, write_pcap

BASE = 1624492800000


def _flow(**overrides: str):  # type: ignore[no-untyped-def]
    parsed = parse_flow_row(flow_row(**overrides), "a.csv", 2)
    assert not isinstance(parsed, str)
    return parsed


def test_packet_feature_extraction(tmp_path: Path) -> None:
    path = write_pcap(tmp_path / "c.pcap", [(BASE, tcp_packet()), (BASE + 10, udp_packet())])
    accounting = PacketAccounting()
    packets = list(iter_pcap(path, accounting))
    assert accounting.parsed == 2 and accounting.input_packets == 2
    tcp = packets[0]
    assert tcp.features["ttl_or_hop_limit"] == 64
    assert tcp.features["tcp_window"] == 8192
    assert tcp.features["tcp_psh"] is True and tcp.features["tcp_syn"] is False
    assert tcp.features["payload_length"] == 4
    assert packets[1].features["tcp_window"] is None  # explicit missing, not zero


def test_packet_malformed_and_unsupported(tmp_path: Path) -> None:
    arp = b"\x00" * 12 + struct.pack("!H", 0x0806) + b"\x00" * 28
    path = write_pcap(tmp_path / "c.pcap", [(BASE, arp), (BASE + 1, b"\x00\x01")])
    accounting = PacketAccounting()
    assert list(iter_pcap(path, accounting)) == []
    assert accounting.unsupported["ethertype_0x0806"] == 1
    assert accounting.malformed["ethernet_frame_truncated"] == 1


def test_possible_retransmission_indicator(tmp_path: Path) -> None:
    path = write_pcap(tmp_path / "c.pcap",
                      [(BASE, tcp_packet(seq=100)), (BASE + 5, tcp_packet(seq=100)),
                       (BASE + 9, tcp_packet(seq=104))])
    packets = list(iter_pcap(path, PacketAccounting()))
    assert [p.features["possible_retransmission"] for p in packets] == [False, True, False]


def test_alignment_exact_ambiguous_unmatched(tmp_path: Path) -> None:
    flow = _flow(bidirectional_packets="2")
    packets = list(iter_pcap(write_pcap(tmp_path / "c.pcap", [
        (BASE + 100, tcp_packet()),
        (BASE + 200, tcp_packet(src_ip="198.51.100.2", dst_ip="192.0.2.1",
                                src_port=443, dst_port=12345)),
        (BASE + 60_000, tcp_packet()),  # outside interval
    ]), PacketAccounting()))
    report = align_packets_to_flows([flow], packets)
    assert report.packets_matched == 2
    assert report.matched_forward == 1 and report.matched_reverse == 1
    assert report.packets_unmatched == 1
    assert report.flows_exact_packet_count == 1
    twin = _flow(bidirectional_bytes="2000", bidirectional_packets="2")
    ambiguous = align_packets_to_flows([flow, twin], packets[:1])
    assert ambiguous.packets_ambiguous == 1 and ambiguous.packets_matched == 0


def test_state_windows_empty_and_boundary() -> None:
    assert window_index(BASE, 60) * 60_000 <= BASE < (window_index(BASE, 60) + 1) * 60_000
    flow = _flow()
    states = build_states([flow], [], StateConfig(
        window_seconds=60, start_ms=flow.first_seen_ms,
        end_ms=flow.first_seen_ms + 180_000))
    assert len(states) == 3
    assert states[0]["flow_block"]["count"] == 1
    empty = states[1]
    assert empty["flow_block"]["count"] == 0
    assert empty["flow_block"]["feature_means"]["bidirectional_bytes"] is None
    assert empty["packet_block"]["count"] == 0
    assert empty["label_block"]["malicious_flows"] == 0


def test_state_deterministic_and_label_separation(tmp_path: Path) -> None:
    flow = _flow(Activity="Active Scanning: Scanning IP Blocks",
                 Stage="Reconnaissance", DefenderResponse="Detected", Signature="AA")
    packets = list(iter_pcap(write_pcap(tmp_path / "c.pcap", [(BASE, tcp_packet())]),
                             PacketAccounting()))
    config = StateConfig(window_seconds=60)
    first = build_states([flow], packets, config)
    second = build_states([flow], packets, config)
    assert canonical_json(first) == canonical_json(second)
    state = first[0]
    assert state["label_block"]["malicious_flows"] == 1
    for block in ("flow_block", "packet_block"):
        assert "Stage" not in state[block]["feature_means"]
        assert "Signature" not in state[block]["feature_means"]
