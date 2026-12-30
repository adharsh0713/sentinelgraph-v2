"""Deterministic temporal state construction (Phase 2).

Windows are aligned to the Unix epoch in UTC: window k covers
[k*W, (k+1)*W) milliseconds. Flow and packet feature blocks stay separate;
labels are aggregated into a separate label block and never enter feature
blocks. Empty windows emit zero counts, explicit zero coverage and ``None``
feature means -- missing measurements are never zero-filled. Window
duration, history length and horizon remain configuration, not constants
baked into the representation.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from sentinelgraph_v2.features.schema import FLOW_FEATURE_NAMES, PACKET_FEATURE_NAMES
from sentinelgraph_v2.ingest.flow import FlowRecord
from sentinelgraph_v2.ingest.packet import PacketRecord


@dataclass(frozen=True)
class StateConfig:
    window_seconds: int = 60
    history_windows: int | None = None  # descriptive only in Phase 2
    horizon_windows: int | None = None  # frozen in Phase 3, not here
    emit_empty_windows: bool = True
    start_ms: int | None = None
    end_ms: int | None = None

    def validate(self) -> None:
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if self.start_ms is not None and self.end_ms is not None and self.end_ms <= self.start_ms:
            raise ValueError("end_ms must exceed start_ms")


@dataclass
class _Block:
    count: int = 0
    sums: dict[str, float] = field(default_factory=dict)
    present: dict[str, int] = field(default_factory=dict)
    missing: dict[str, int] = field(default_factory=dict)

    def add(self, features: dict[str, float | bool | None], names: Sequence[str]) -> None:
        self.count += 1
        for name in names:
            value = features.get(name)
            if value is None:
                self.missing[name] = self.missing.get(name, 0) + 1
            else:
                self.sums[name] = self.sums.get(name, 0.0) + float(value)
                self.present[name] = self.present.get(name, 0) + 1

    def to_dict(self, names: Sequence[str]) -> dict[str, Any]:
        means: dict[str, float | None] = {}
        coverage: dict[str, float] = {}
        for name in names:
            present = self.present.get(name, 0)
            means[name] = (self.sums[name] / present) if present else None
            coverage[name] = (present / self.count) if self.count else 0.0
        return {
            "count": self.count,
            "feature_means": means,
            "feature_coverage": coverage,
            "missing_counts": {n: self.missing.get(n, 0) for n in names},
        }


@dataclass
class _Window:
    flow: _Block = field(default_factory=_Block)
    packet: _Block = field(default_factory=_Block)
    malicious_flows: int = 0
    stage_counts: dict[str, int] = field(default_factory=dict)


def window_index(timestamp_ms: int, window_seconds: int) -> int:
    return math.floor(timestamp_ms / (window_seconds * 1000))


def build_states(
    flows: Iterable[FlowRecord],
    packets: Iterable[PacketRecord],
    config: StateConfig,
) -> list[dict[str, Any]]:
    """Aggregate flow+packet telemetry into deterministic window states."""
    config.validate()
    windows: dict[int, _Window] = defaultdict(_Window)
    seen: list[int] = []
    for flow in flows:
        idx = window_index(flow.first_seen_ms, config.window_seconds)
        window = windows[idx]
        window.flow.add(flow.features, FLOW_FEATURE_NAMES)
        if flow.labels.malicious:
            window.malicious_flows += 1
        window.stage_counts[flow.labels.stage] = window.stage_counts.get(flow.labels.stage, 0) + 1
        seen.append(idx)
    for packet in packets:
        idx = window_index(packet.timestamp_ms, config.window_seconds)
        windows[idx].packet.add(packet.features, PACKET_FEATURE_NAMES)
        seen.append(idx)
    if config.start_ms is not None:
        lo = window_index(config.start_ms, config.window_seconds)
    elif seen:
        lo = min(seen)
    else:
        return []
    if config.end_ms is not None:
        hi = window_index(config.end_ms - 1, config.window_seconds)
    elif seen:
        hi = max(seen)
    else:
        hi = lo
    indices = range(lo, hi + 1) if config.emit_empty_windows else sorted(
        i for i in windows if lo <= i <= hi
    )
    states: list[dict[str, Any]] = []
    width_ms = config.window_seconds * 1000
    for idx in indices:
        window = windows.get(idx, _Window())
        states.append(
            {
                "window_index": idx,
                "window_start_ms": idx * width_ms,
                "window_end_ms": (idx + 1) * width_ms,
                "window_seconds": config.window_seconds,
                "flow_block": window.flow.to_dict(FLOW_FEATURE_NAMES),
                "packet_block": window.packet.to_dict(PACKET_FEATURE_NAMES),
                "label_block": {
                    "malicious_flows": window.malicious_flows,
                    "stage_counts": dict(sorted(window.stage_counts.items())),
                },
            }
        )
    return states


def descriptive_window_evidence(
    flows: Sequence[FlowRecord] | Sequence[int], window_seconds_options: Sequence[int]
) -> list[dict[str, Any]]:
    """Descriptive (label-blind) evidence for Phase 3 window choice.

    Reports flow density and empty-window share per candidate width using
    timestamps only -- no label or prediction metric is consulted.
    """
    if not flows:
        return []
    stamps = sorted(f if isinstance(f, int) else f.first_seen_ms for f in flows)
    span_ms = max(1, stamps[-1] - stamps[0])
    evidence: list[dict[str, Any]] = []
    for width in window_seconds_options:
        indices = [window_index(ts, width) for ts in stamps]
        occupied = len(set(indices))
        total = indices[-1] - indices[0] + 1
        evidence.append(
            {
                "window_seconds": width,
                "flows": len(flows),
                "occupied_windows": occupied,
                "total_windows_in_span": total,
                "empty_window_share": round(1 - occupied / total, 6) if total else None,
                "mean_flows_per_occupied_window": round(len(flows) / occupied, 3),
                "span_days": round(span_ms / 86_400_000, 3),
            }
        )
    return evidence
