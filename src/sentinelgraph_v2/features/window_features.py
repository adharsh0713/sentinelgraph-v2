"""Causal label-blind window features for Phase 4 baselines.

A completed-flow record's measurements (duration, packets, bytes,
flags, packet-size and inter-arrival statistics) are only available
at ``last_seen_ms``. Phase 4 therefore assigns every flow to its
*completion window* ``last_seen_ms // window_ms``; a feature history
ending at origin window ``j`` can only contain flows completed in
windows ``<= j``. This deliberately differs from the Phase 2
descriptive state builder, which aggregates by first-seen window and
would leak final flow totals into earlier windows.

The representation is global network state: flows are never selected
by label (``Signature`` filtering would be label leakage even with
the column dropped). Boundary-purge collision families are excluded
by canonical fingerprint via the Phase 3 ExclusionManifest.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from sentinelgraph_v2.targets.core import assert_feature_schema_clean

#: Per-window base series (completion-window assignment).
BASE_SERIES: tuple[str, ...] = (
    "completed_flow_count",
    "bidirectional_bytes_sum",
    "bidirectional_packets_sum",
    "src2dst_bytes_sum",
    "dst2src_bytes_sum",
    "bidirectional_duration_ms_mean",
    "bidirectional_mean_ps_mean",
    "bidirectional_mean_piat_ms_mean",
    "distinct_dst_ports",
    "distinct_src_ports",
    "tcp_flow_share",
    "bidirectional_syn_packets_sum",
    "bidirectional_rst_packets_sum",
    "bidirectional_fin_packets_sum",
    "bidirectional_psh_packets_sum",
)
#: Series that are missing (None) in empty windows; counts/sums are
#: true zeros there.
MEAN_SERIES: frozenset[str] = frozenset(
    {
        "bidirectional_duration_ms_mean",
        "bidirectional_mean_ps_mean",
        "bidirectional_mean_piat_ms_mean",
        "tcp_flow_share",
    }
)
_SUM_SOURCES: dict[str, str] = {
    "bidirectional_bytes_sum": "bidirectional_bytes",
    "bidirectional_packets_sum": "bidirectional_packets",
    "src2dst_bytes_sum": "src2dst_bytes",
    "dst2src_bytes_sum": "dst2src_bytes",
    "bidirectional_syn_packets_sum": "bidirectional_syn_packets",
    "bidirectional_rst_packets_sum": "bidirectional_rst_packets",
    "bidirectional_fin_packets_sum": "bidirectional_fin_packets",
    "bidirectional_psh_packets_sum": "bidirectional_psh_packets",
}
_MEAN_SOURCES: dict[str, str] = {
    "bidirectional_duration_ms_mean": "bidirectional_duration_ms",
    "bidirectional_mean_ps_mean": "bidirectional_mean_ps",
    "bidirectional_mean_piat_ms_mean": "bidirectional_mean_piat_ms",
}

FORBIDDEN_PHASE4_FEATURES: frozenset[str] = frozenset(
    {"campaign", "current_presence", "recent_presence", "future_presence"}
)


class FlowLike(Protocol):
    first_seen_ms: int
    last_seen_ms: int
    features: dict[str, float | None]
    fingerprint: str

    @property
    def identity(self) -> Any: ...


@dataclass
class _WindowAgg:
    count: int = 0
    sums: dict[str, float] = field(default_factory=lambda: defaultdict(float))
    mean_sums: dict[str, float] = field(default_factory=lambda: defaultdict(float))
    mean_counts: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    dst_ports: set[int] = field(default_factory=set)
    src_ports: set[int] = field(default_factory=set)
    tcp_count: int = 0


@dataclass(frozen=True)
class WindowSeries:
    """Dense per-window base series over [start_window, end_window]."""

    start_window: int
    end_window: int
    window_ms: int
    values: Mapping[str, tuple[float | None, ...]]

    def value(self, name: str, window: int) -> float | None:
        if window < self.start_window or window > self.end_window:
            return None
        return self.values[name][window - self.start_window]

    def history(self, name: str, origin_window: int, length: int) -> list[float | None]:
        return [
            self.value(name, w)
            for w in range(origin_window - length + 1, origin_window + 1)
        ]


class CausalWindowAggregator:
    """Streaming completion-window aggregation with exclusions."""

    def __init__(
        self,
        window_ms: int = 60_000,
        excluded_fingerprints: frozenset[str] = frozenset(),
    ) -> None:
        self.window_ms = window_ms
        self.excluded_fingerprints = excluded_fingerprints
        self._windows: dict[int, _WindowAgg] = defaultdict(_WindowAgg)
        self.records_used = 0
        self.records_excluded = 0

    def add(self, record: FlowLike) -> None:
        if record.fingerprint in self.excluded_fingerprints:
            self.records_excluded += 1
            return
        window = record.last_seen_ms // self.window_ms
        agg = self._windows[window]
        agg.count += 1
        self.records_used += 1
        for series, source in _SUM_SOURCES.items():
            value = record.features.get(source)
            if value is not None:
                agg.sums[series] += float(value)
        for series, source in _MEAN_SOURCES.items():
            value = record.features.get(source)
            if value is not None:
                agg.mean_sums[series] += float(value)
                agg.mean_counts[series] += 1
        agg.dst_ports.add(int(record.identity.dst_port))
        agg.src_ports.add(int(record.identity.src_port))
        if int(record.identity.protocol) == 6:
            agg.tcp_count += 1

    def build(self, start_window: int, end_window: int) -> WindowSeries:
        values: dict[str, list[float | None]] = {name: [] for name in BASE_SERIES}
        for window in range(start_window, end_window + 1):
            agg = self._windows.get(window)
            count = agg.count if agg else 0
            values["completed_flow_count"].append(float(count))
            for series in _SUM_SOURCES:
                values[series].append(float(agg.sums[series]) if agg else 0.0)
            for series in _MEAN_SOURCES:
                if agg and agg.mean_counts[series]:
                    values[series].append(
                        agg.mean_sums[series] / agg.mean_counts[series]
                    )
                else:
                    values[series].append(None)
            values["distinct_dst_ports"].append(
                float(len(agg.dst_ports)) if agg else 0.0
            )
            values["distinct_src_ports"].append(
                float(len(agg.src_ports)) if agg else 0.0
            )
            values["tcp_flow_share"].append(
                (agg.tcp_count / count) if agg and count else None
            )
        return WindowSeries(
            start_window=start_window,
            end_window=end_window,
            window_ms=self.window_ms,
            values={k: tuple(v) for k, v in values.items()},
        )


def assert_phase4_schema_clean(names: Iterable[str]) -> None:
    names = list(names)
    assert_feature_schema_clean(names)
    leaked = sorted(set(names) & FORBIDDEN_PHASE4_FEATURES)
    if leaked:
        raise ValueError(f"forbidden Phase 4 features: {leaked}")
    for name in names:
        base = name.split("__")[0]
        if base not in BASE_SERIES and not name.endswith("_missing"):
            raise ValueError(f"feature outside causal allowlist: {name}")


def current_window_features(
    series: WindowSeries, origin_window: int
) -> tuple[list[float | None], list[str]]:
    """Base series at window j plus missing indicators for means."""
    values: list[float | None] = []
    names: list[str] = []
    for name in BASE_SERIES:
        value = series.value(name, origin_window)
        if name not in MEAN_SERIES and value is None:
            value = 0.0
        values.append(value)
        names.append(name)
        if name in MEAN_SERIES:
            values.append(1.0 if value is None else 0.0)
            names.append(f"{name}_missing")
    assert_phase4_schema_clean(names)
    return values, names


def _summaries(history: list[float | None]) -> dict[str, float | None]:
    present = [v for v in history if v is not None]
    if not present:
        return {
            "mean": None, "std": None, "min": None, "max": None,
            "last": None, "recent_minus_earlier": None,
            "nonempty_windows": 0.0, "missing_share": 1.0,
        }
    mean = sum(present) / len(present)
    var = sum((v - mean) ** 2 for v in present) / len(present)
    recent = [v for v in history[-15:] if v is not None]
    earlier = [v for v in history[:-15] if v is not None]
    return {
        "mean": mean,
        "std": math.sqrt(var),
        "min": min(present),
        "max": max(present),
        "last": history[-1],
        "recent_minus_earlier": (
            sum(recent) / len(recent) - sum(earlier) / len(earlier)
            if recent and earlier else None
        ),
        "nonempty_windows": float(len(present)),
        "missing_share": 1.0 - len(present) / len(history),
    }


def history_summary_features(
    series: WindowSeries, origin_window: int, history_windows: int = 60
) -> tuple[list[float | None], list[str]]:
    """Predeclared summaries over windows j-L+1..j (origin-available)."""
    values: list[float | None] = []
    names: list[str] = []
    for name in BASE_SERIES:
        history = series.history(name, origin_window, history_windows)
        if name not in MEAN_SERIES:
            history = [0.0 if v is None else v for v in history]
        for stat, value in _summaries(history).items():
            values.append(value)
            names.append(f"{name}__{stat}")
    assert_phase4_schema_clean(names)
    return values, names


def traffic_heuristic_score(
    series: WindowSeries, origin_window: int, recent_windows: int = 15
) -> float:
    """Frozen label-blind heuristic (preregistration formula)."""
    flows = series.history("completed_flow_count", origin_window, recent_windows)
    bytes_ = series.history("bidirectional_bytes_sum", origin_window, recent_windows)
    mean_flows = sum(v or 0.0 for v in flows) / recent_windows
    mean_bytes = sum(v or 0.0 for v in bytes_) / recent_windows
    return 0.5 * math.log1p(mean_flows) + 0.5 * math.log1p(mean_bytes / 1000.0)
