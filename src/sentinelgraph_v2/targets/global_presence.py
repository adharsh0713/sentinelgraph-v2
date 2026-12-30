"""Phase 5 candidate G1: global future malicious-presence target.

One sample per unique eligible global origin (never duplicated per
campaign). Campaign identity is recorded only in an audit sidecar and
never reaches a predictor; input records are never selected by
Signature. Known-malicious flows with unknown Signature are included
in primary G1 (malicious status established by the audited label
tuple) with an excluding sensitivity variant. Unknown or
contradictory label tuples are excluded with a reason. G1 is a
candidate formulation, not an approved replacement for A1, and it
makes no onset or early-warning claim.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from sentinelgraph_v2.repro import canonical_json
from sentinelgraph_v2.targets.core import (
    EventLike,
    Partition,
    TargetConfig,
    _as_event,
    assign_partition,
    classify_labels,
    windows_intersected,
)

UNKNOWN_CAMPAIGN = "unknown_signature"


@dataclass(frozen=True)
class GlobalPresence:
    windows: frozenset[int]
    # Audit sidecar only: window -> campaigns contributing presence.
    audit_sidecar: dict[int, tuple[str, ...]]
    counters: dict[str, int]


def build_global_presence(
    events: Iterable[EventLike],
    config: TargetConfig,
    excluded_fingerprints: frozenset[str] = frozenset(),
    include_unknown_campaign: bool = True,
) -> GlobalPresence:
    windows: set[int] = set()
    sidecar: dict[int, set[str]] = {}
    counters: dict[str, int] = {}

    def bump(key: str) -> None:
        counters[key] = counters.get(key, 0) + 1

    for raw in events:
        event = _as_event(raw)
        if event.fingerprint in excluded_fingerprints:
            bump("collision_boundary_purge_family")
            continue
        verdict = classify_labels(event.labels)
        if verdict.malicious is None:
            bump(verdict.reason)
            continue
        if verdict.malicious is False:
            continue
        campaign = verdict.campaign or UNKNOWN_CAMPAIGN
        if campaign == UNKNOWN_CAMPAIGN:
            bump("known_malicious_unknown_signature_flows")
            if not include_unknown_campaign:
                bump("known_malicious_unknown_signature_excluded_sensitivity")
                continue
        else:
            bump(f"malicious_flows_{campaign}")
        for w in windows_intersected(
            event.first_seen_ms, event.last_seen_ms, config.window_ms
        ):
            windows.add(w)
            sidecar.setdefault(w, set()).add(campaign)
    return GlobalPresence(
        windows=frozenset(windows),
        audit_sidecar={w: tuple(sorted(c)) for w, c in sorted(sidecar.items())},
        counters=dict(sorted(counters.items())),
    )


@dataclass(frozen=True)
class GlobalSample:
    sample_id: str
    origin_window: int
    origin_ms: int
    support_start_ms: int
    support_end_ms: int
    current_presence: int
    recent_presence: int
    future_presence: int  # candidate target G1
    partition: str | None
    exclusion_reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "origin_window": self.origin_window,
            "origin_ms": self.origin_ms,
            "support_start_ms": self.support_start_ms,
            "support_end_ms": self.support_end_ms,
            "current_presence": self.current_presence,
            "recent_presence": self.recent_presence,
            "future_presence": self.future_presence,
            "partition": self.partition,
            "exclusion_reason": self.exclusion_reason,
        }


def generate_global_samples(
    presence: GlobalPresence,
    config: TargetConfig,
    partitions: Sequence[Partition],
    first_window: int,
    last_window: int,
) -> list[GlobalSample]:
    """One candidate origin per window; ineligible origins carry reasons."""
    config.validate()
    active = presence.windows
    first_observed = min(active) if active else None
    samples: list[GlobalSample] = []
    for j in range(first_window, last_window + 1):
        support_start = (j - config.history_windows + 1) * config.window_ms
        support_end = (j + config.horizon_windows + 1) * config.window_ms
        partition: str | None
        reason: str | None
        if first_observed is None or j < first_observed:
            partition, reason = None, "global_presence_not_yet_observed_no_onset_origin"
        else:
            partition, reason = assign_partition(
                support_start, support_end, partitions
            )
        payload = {
            "target": "G1_global_future_presence",
            "origin_window": j,
            "config": config.to_dict(),
        }
        samples.append(
            GlobalSample(
                sample_id=hashlib.sha256(
                    canonical_json(payload).encode()
                ).hexdigest()[:32],
                origin_window=j,
                origin_ms=(j + 1) * config.window_ms,
                support_start_ms=support_start,
                support_end_ms=support_end,
                current_presence=int(j in active),
                recent_presence=int(
                    any(
                        (j - k) in active
                        for k in range(0, config.persistence_recent_windows)
                    )
                ),
                future_presence=int(
                    any(
                        (j + k) in active
                        for k in range(1, config.horizon_windows + 1)
                    )
                ),
                partition=partition,
                exclusion_reason=reason,
            )
        )
    return samples


def presence_episodes(windows: Iterable[int]) -> list[tuple[int, int]]:
    """Maximal consecutive presence-window runs [start, end] inclusive."""
    ordered = sorted(set(windows))
    if not ordered:
        return []
    episodes: list[tuple[int, int]] = []
    start = prev = ordered[0]
    for w in ordered[1:]:
        if w == prev + 1:
            prev = w
        else:
            episodes.append((start, prev))
            start = prev = w
    episodes.append((start, prev))
    return episodes
