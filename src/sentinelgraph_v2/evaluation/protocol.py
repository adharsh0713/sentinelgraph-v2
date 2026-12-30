"""Pre-registered evaluation primitives (Phase 3; no model is trained).

Metric definitions are frozen here so Phase 4 cannot redefine them
after seeing results. Interpretation and limitations:
docs/v2/evaluation_protocol.md.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class Confusion:
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        if p is None or r is None or p + r == 0:
            return None
        return 2 * p * r / (p + r)


def confusion(y_true: Sequence[int], y_pred: Sequence[int]) -> Confusion:
    if len(y_true) != len(y_pred):
        raise ValueError("length mismatch")
    tp = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t == 1 and p == 0)
    tn = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t == 0 and p == 0)
    return Confusion(tp, fp, fn, tn)


def pr_auc(y_true: Sequence[int], scores: Sequence[float]) -> float | None:
    """Stepwise average-precision form of PR-AUC; None if no positives."""
    if len(y_true) != len(scores):
        raise ValueError("length mismatch")
    positives = sum(y_true)
    if positives == 0:
        return None
    order = sorted(range(len(scores)), key=lambda i: (-scores[i], i))
    tp = fp = 0
    area = 0.0
    prev_recall = 0.0
    for i in order:
        if y_true[i] == 1:
            tp += 1
        else:
            fp += 1
        recall = tp / positives
        if y_true[i] == 1:
            area += (recall - prev_recall) * (tp / (tp + fp))
            prev_recall = recall
    return area


def false_alarms_per_benign_hour(
    y_true: Sequence[int], y_pred: Sequence[int], window_seconds: int
) -> float | None:
    """FP origins per hour of negative (benign-future) origin time."""
    negatives = sum(1 for t in y_true if t == 0)
    if negatives == 0:
        return None
    fp = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t == 0 and p == 1)
    return fp / (negatives * window_seconds / 3600.0)


def classify_collision_family(
    fingerprints: Sequence[str], first_ms: int, last_ms: int,
    boundaries_ms: Sequence[int],
) -> dict[str, object]:
    """Split treatment for one flow-key family (hashes only, no identity).

    Canonical-equivalent repeats (one fingerprint) are deduplicated
    before splitting and can never straddle partitions. Distinct
    fingerprints under one key are preserved; if the family interval
    crosses a boundary the whole family is boundary-purged from
    sample support rather than split.
    """
    distinct = len(set(fingerprints))
    crosses = any(first_ms < b <= last_ms for b in boundaries_ms)
    if distinct == 1:
        kind, treatment = "canonical_equivalent_duplicate_group", "dedupe_before_split"
    elif crosses:
        kind, treatment = "key_collision_crossing_boundary", "boundary_purge_family"
    else:
        kind, treatment = "key_collision_distinct_measurements", "preserve_same_partition"
    return {
        "records": len(fingerprints),
        "distinct_fingerprints": distinct,
        "interval_crosses_boundary": crosses,
        "kind": kind,
        "split_treatment": treatment,
    }
