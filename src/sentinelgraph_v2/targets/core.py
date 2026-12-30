"""Deterministic Phase 3 targets, splits and persistence baseline.

Scientific contract (docs/v2/label_provenance.md, split_protocol.md):

- Campaign identity is the dataset-native ``Signature`` field only
  (``APT`` / ``AA``). It is a label-side identifier, never a feature.
  The 7 ``nan``-signature malicious flows have no established campaign
  and are excluded from campaign targets with an explicit reason.
- A sample origin is the end of window ``j`` (epoch-aligned UTC windows
  ``[j*Delta, (j+1)*Delta)``). History is windows ``j-L+1..j``; the
  future label covers windows ``j+1..j+H`` (interval ``(origin,
  origin+H*Delta]`` in window terms). Presence in a window means a
  malicious flow interval ``[first_seen, last_seen]`` intersects it.
- Eligibility requires the campaign to have been observed at or before
  the origin window. No pre-observation (initial-onset) origins exist.
- A sample belongs to a partition only if its complete temporal
  support ``[(j-L+1)*Delta, (j+H+1)*Delta)`` lies inside it; otherwise
  it is purged with a reason. Purge width derives from frozen L and H.
- Labels live in this module's outputs only; feature schemas are
  checked against ``FORBIDDEN_FEATURE_FIELDS``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sentinelgraph_v2.ingest.flow import ALLOWED_LABEL_TUPLES, FlowLabels
from sentinelgraph_v2.repro import canonical_json

CAMPAIGNS: tuple[str, ...] = ("APT", "AA")
#: Dataset-native stage vocabulary, original spelling preserved.
STAGES: tuple[str, ...] = (
    "Reconnaissance",
    "Establish Foothold",
    "Lateral Movement",
    "Data Exfiltration",
    "Cover up",
)
FORBIDDEN_FEATURE_FIELDS: frozenset[str] = frozenset(
    {
        "Activity", "Stage", "DefenderResponse", "Signature",
        "activity", "stage", "defender_response", "signature",
        "src_ip", "dst_ip", "src_mac", "dst_mac", "src_oui", "dst_oui",
        "vlan_id", "tunnel_id", "capture_point", "nids_alert",
        "campaign", "campaign_id", "current_presence", "recent_presence",
        "future_presence",
    }
)


@dataclass(frozen=True)
class LabelVerdict:
    malicious: bool | None  # None = cannot establish
    campaign: str | None
    stage: str | None
    reason: str


def classify_labels(labels: FlowLabels) -> LabelVerdict:
    """Map one audited label tuple to presence/campaign/stage verdicts.

    Unknown or contradictory tuples are never repaired by inference.
    """
    tup = (labels.activity, labels.stage, labels.defender_response, labels.signature)
    if tup not in ALLOWED_LABEL_TUPLES:
        return LabelVerdict(None, None, None, "unknown_or_contradictory_label_tuple")
    if labels.stage == "Benign":
        return LabelVerdict(False, None, None, "benign")
    if labels.signature in CAMPAIGNS:
        return LabelVerdict(True, labels.signature, labels.stage, "malicious_campaign_known")
    return LabelVerdict(True, None, labels.stage, "malicious_campaign_unknown_signature_nan")


@dataclass(frozen=True)
class TargetConfig:
    window_seconds: int = 60
    history_windows: int = 60
    horizon_windows: int = 60
    gap_windows: int = 60  # secondary sensitivity target A3
    persistence_recent_windows: int = 15

    def validate(self) -> None:
        if min(self.window_seconds, self.history_windows, self.horizon_windows,
               self.gap_windows, self.persistence_recent_windows) <= 0:
            raise ValueError("target parameters must be positive")

    @property
    def window_ms(self) -> int:
        return self.window_seconds * 1000

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_seconds": self.window_seconds,
            "history_windows": self.history_windows,
            "horizon_windows": self.horizon_windows,
            "gap_windows": self.gap_windows,
            "persistence_recent_windows": self.persistence_recent_windows,
        }


@dataclass(frozen=True)
class Partition:
    name: str
    start_ms: int  # inclusive
    end_ms: int  # exclusive

    def contains_support(self, support_start_ms: int, support_end_ms: int) -> bool:
        return self.start_ms <= support_start_ms and support_end_ms <= self.end_ms


def windows_intersected(first_ms: int, last_ms: int, window_ms: int) -> range:
    if last_ms < first_ms:
        raise ValueError("flow interval ends before it starts")
    return range(first_ms // window_ms, last_ms // window_ms + 1)


@dataclass(frozen=True)
class TargetEvent:
    """One canonical record reduced to label-side fields + fingerprint."""

    first_seen_ms: int
    last_seen_ms: int
    labels: FlowLabels
    fingerprint: str = ""


EventLike = TargetEvent | tuple[int, int, FlowLabels]


def _as_event(event: EventLike) -> TargetEvent:
    if isinstance(event, TargetEvent):
        return event
    first_ms, last_ms, labels = event
    return TargetEvent(first_ms, last_ms, labels)


def build_presence(
    events: Iterable[EventLike],
    config: TargetConfig,
    excluded_fingerprints: frozenset[str] = frozenset(),
) -> tuple[dict[str, set[int]], dict[str, int]]:
    """Campaign -> set of presence windows; plus exclusion counters.

    Records whose canonical fingerprint is in ``excluded_fingerprints``
    (boundary-purge collision families) never contribute presence.
    """
    presence: dict[str, set[int]] = {c: set() for c in CAMPAIGNS}
    excluded: dict[str, int] = {}
    for raw in events:
        event = _as_event(raw)
        first_ms, last_ms, labels = event.first_seen_ms, event.last_seen_ms, event.labels
        if event.fingerprint in excluded_fingerprints:
            key = "collision_boundary_purge_family"
            excluded[key] = excluded.get(key, 0) + 1
            continue
        verdict = classify_labels(labels)
        if verdict.malicious is not True or verdict.campaign is None:
            if verdict.malicious is not False:
                excluded[verdict.reason] = excluded.get(verdict.reason, 0) + 1
            continue
        presence[verdict.campaign].update(
            windows_intersected(first_ms, last_ms, config.window_ms)
        )
    return presence, excluded


def build_stage_sidecar(
    events: Iterable[EventLike],
    config: TargetConfig,
    excluded_fingerprints: frozenset[str] = frozenset(),
) -> dict[tuple[str, int], tuple[str, ...]]:
    """(campaign, window) -> sorted native stages present (multi-label).

    Physically separate from features; no order is imposed and unknown
    stages are excluded rather than mapped.
    """
    acc: dict[tuple[str, int], set[str]] = {}
    for raw in events:
        event = _as_event(raw)
        if event.fingerprint in excluded_fingerprints:
            continue
        first_ms, last_ms, labels = event.first_seen_ms, event.last_seen_ms, event.labels
        verdict = classify_labels(labels)
        if verdict.campaign is None or verdict.stage not in STAGES:
            continue
        for w in windows_intersected(first_ms, last_ms, config.window_ms):
            acc.setdefault((verdict.campaign, w), set()).add(verdict.stage)
    return {k: tuple(sorted(v)) for k, v in sorted(acc.items())}


@dataclass(frozen=True)
class Sample:
    sample_id: str
    campaign: str
    origin_window: int
    origin_ms: int  # end of origin window, exclusive bound of history
    support_start_ms: int
    support_end_ms: int
    current_presence: int
    recent_presence: int
    future_presence: int  # primary target A1
    eligible_secondary_gap: bool  # A3 sensitivity subset flag
    partition: str | None
    exclusion_reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "campaign": self.campaign,
            "origin_window": self.origin_window,
            "origin_ms": self.origin_ms,
            "support_start_ms": self.support_start_ms,
            "support_end_ms": self.support_end_ms,
            "current_presence": self.current_presence,
            "recent_presence": self.recent_presence,
            "future_presence": self.future_presence,
            "eligible_secondary_gap": self.eligible_secondary_gap,
            "partition": self.partition,
            "exclusion_reason": self.exclusion_reason,
        }


def assign_partition(
    support_start_ms: int, support_end_ms: int, partitions: Sequence[Partition]
) -> tuple[str | None, str | None]:
    for part in partitions:
        if part.contains_support(support_start_ms, support_end_ms):
            return part.name, None
    return None, "support_crosses_partition_boundary_purged"


def generate_samples(
    presence: Mapping[str, set[int]],
    config: TargetConfig,
    partitions: Sequence[Partition],
    first_window: int,
    last_window: int,
) -> list[Sample]:
    """All candidate origins in [first_window, last_window] per campaign.

    Ineligible origins (campaign not yet observed, support crossing a
    partition boundary) are emitted with exclusion reasons, never
    silently dropped, so accounting reconciles.
    """
    config.validate()
    samples: list[Sample] = []
    for campaign in CAMPAIGNS:
        active = presence.get(campaign, set())
        first_observed = min(active) if active else None
        for j in range(first_window, last_window + 1):
            support_start = (j - config.history_windows + 1) * config.window_ms
            support_end = (j + config.horizon_windows + 1) * config.window_ms
            partition: str | None
            reason: str | None
            if first_observed is None or j < first_observed:
                partition, reason = None, "campaign_not_yet_observed_no_onset_origin"
            else:
                partition, reason = assign_partition(support_start, support_end, partitions)
            future = int(any((j + k) in active for k in range(1, config.horizon_windows + 1)))
            gap_ok = j not in active and not any(
                (j - k) in active for k in range(0, config.gap_windows)
            )
            payload = {
                "campaign": campaign, "origin_window": j, "config": config.to_dict(),
            }
            sample_id = hashlib.sha256(canonical_json(payload).encode()).hexdigest()[:32]
            samples.append(
                Sample(
                    sample_id=sample_id,
                    campaign=campaign,
                    origin_window=j,
                    origin_ms=(j + 1) * config.window_ms,
                    support_start_ms=support_start,
                    support_end_ms=support_end,
                    current_presence=int(j in active),
                    recent_presence=int(
                        any((j - k) in active
                            for k in range(0, config.persistence_recent_windows))
                    ),
                    future_presence=future,
                    eligible_secondary_gap=bool(gap_ok and reason is None),
                    partition=partition,
                    exclusion_reason=reason,
                )
            )
    return samples


def persistence_prediction(sample: Sample, variant: str = "current_window") -> int:
    """Frozen non-learned baseline; uses origin-available information only."""
    if variant == "current_window":
        return sample.current_presence
    if variant == "recent_history":
        return sample.recent_presence
    raise ValueError(f"unknown persistence variant: {variant}")


def assert_feature_schema_clean(feature_names: Iterable[str]) -> None:
    leaked = sorted(set(feature_names) & FORBIDDEN_FEATURE_FIELDS)
    if leaked:
        raise ValueError(f"label/identity fields in feature schema: {leaked}")
