"""Deterministic packet-to-flow alignment (Phase 2).

A packet matches a flow when the unordered 5-tuple agrees (either
direction) and the packet timestamp lies inside
[first_seen - tolerance, last_seen + tolerance]. If more than one flow
matches, the packet is ambiguous and is never force-matched. Unmatched
packets and flows are counted, not hidden.
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sentinelgraph_v2.ingest.flow import FlowRecord
from sentinelgraph_v2.ingest.packet import PacketRecord

_TupleKey = tuple[str, str, int, int, int]


def _flow_key(flow: FlowRecord) -> _TupleKey:
    a = (flow.identity.src_ip, flow.identity.src_port)
    b = (flow.identity.dst_ip, flow.identity.dst_port)
    lo, hi = sorted((a, b))
    return (lo[0], hi[0], lo[1], hi[1], flow.identity.protocol)


def _packet_key(packet: PacketRecord) -> _TupleKey | None:
    if packet.identity.src_port is None or packet.identity.dst_port is None:
        return None
    a = (packet.identity.src_ip, packet.identity.src_port)
    b = (packet.identity.dst_ip, packet.identity.dst_port)
    lo, hi = sorted((a, b))
    return (lo[0], hi[0], lo[1], hi[1], packet.identity.protocol)


@dataclass
class AlignmentReport:
    flows: int = 0
    packets: int = 0
    packets_matched: int = 0
    packets_ambiguous: int = 0
    packets_unmatched: int = 0
    packets_without_ports: int = 0
    flows_with_packets: int = 0
    flows_without_packets: int = 0
    flows_exact_packet_count: int = 0
    flows_packet_count_mismatch: int = 0
    matched_forward: int = 0
    matched_reverse: int = 0
    tolerance_ms: int = 1000
    per_flow_packet_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self, include_per_flow: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {
            "flows": self.flows,
            "packets": self.packets,
            "packets_matched": self.packets_matched,
            "packets_ambiguous": self.packets_ambiguous,
            "packets_unmatched": self.packets_unmatched,
            "packets_without_ports": self.packets_without_ports,
            "flows_with_packets": self.flows_with_packets,
            "flows_without_packets": self.flows_without_packets,
            "flows_exact_packet_count": self.flows_exact_packet_count,
            "flows_packet_count_mismatch": self.flows_packet_count_mismatch,
            "matched_forward": self.matched_forward,
            "matched_reverse": self.matched_reverse,
            "tolerance_ms": self.tolerance_ms,
        }
        if include_per_flow:
            result["per_flow_packet_counts"] = dict(sorted(self.per_flow_packet_counts.items()))
        return result


def align_packets_to_flows(
    flows: Sequence[FlowRecord],
    packets: Sequence[PacketRecord],
    tolerance_ms: int = 1000,
) -> AlignmentReport:
    report = AlignmentReport(flows=len(flows), packets=len(packets),
                               tolerance_ms=tolerance_ms)
    by_key: dict[_TupleKey, list[FlowRecord]] = defaultdict(list)
    for flow in flows:
        by_key[_flow_key(flow)].append(flow)
    starts: dict[_TupleKey, list[int]] = {}
    for key, group in by_key.items():
        group.sort(key=lambda f: (f.first_seen_ms, f.fingerprint))
        starts[key] = [f.first_seen_ms - tolerance_ms for f in group]
    counts: dict[str, int] = {f.fingerprint: 0 for f in flows}
    for packet in sorted(packets, key=lambda p: (p.timestamp_ms, p.sequence)):
        packet_key = _packet_key(packet)
        if packet_key is None:
            report.packets_without_ports += 1
            report.packets_unmatched += 1
            continue
        group = by_key.get(packet_key, [])
        idx = bisect.bisect_right(starts.get(packet_key, []), packet.timestamp_ms)
        candidates = [
            f for f in group[:idx]
            if f.first_seen_ms - tolerance_ms <= packet.timestamp_ms
            <= f.last_seen_ms + tolerance_ms
        ]
        if len(candidates) == 1:
            flow = candidates[0]
            report.packets_matched += 1
            counts[flow.fingerprint] += 1
            if (packet.identity.src_ip, packet.identity.src_port) == (
                flow.identity.src_ip, flow.identity.src_port
            ):
                report.matched_forward += 1
            else:
                report.matched_reverse += 1
        elif len(candidates) > 1:
            report.packets_ambiguous += 1
        else:
            report.packets_unmatched += 1
    for flow in flows:
        matched = counts[flow.fingerprint]
        if matched:
            report.flows_with_packets += 1
        else:
            report.flows_without_packets += 1
        expected = flow.features.get("bidirectional_packets")
        if expected is not None:
            if int(expected) == matched:
                report.flows_exact_packet_count += 1
            else:
                report.flows_packet_count_mismatch += 1
    report.per_flow_packet_counts = counts
    return report
