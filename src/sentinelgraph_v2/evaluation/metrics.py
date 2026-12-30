"""Phase 4 metric computation (definitions preregistered)."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any

from sentinelgraph_v2.evaluation.protocol import (
    confusion,
    false_alarms_per_benign_hour,
    pr_auc,
)


def roc_auc(y_true: Sequence[int], scores: Sequence[float]) -> float | None:
    positives = sum(y_true)
    negatives = len(y_true) - positives
    if positives == 0 or negatives == 0:
        return None
    order = sorted(range(len(scores)), key=lambda i: scores[i])
    ranks = [0.0] * len(scores)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = avg_rank
        i = j + 1
    rank_sum_pos = sum(r for r, y in zip(ranks, y_true, strict=True) if y == 1)
    return (rank_sum_pos - positives * (positives + 1) / 2.0) / (positives * negatives)


def evaluate_scores(
    y_true: Sequence[int],
    scores: Sequence[float],
    threshold: float = 0.5,
    window_seconds: int = 60,
) -> dict[str, Any]:
    """Full preregistered metric set; prevalence always included."""
    if len(y_true) != len(scores) or not y_true:
        raise ValueError("empty or mismatched evaluation population")
    y_pred = [1 if s >= threshold else 0 for s in scores]
    conf = confusion(y_true, y_pred)
    positives = sum(y_true)
    clipped = [min(max(s, 1e-15), 1 - 1e-15) for s in scores]
    return {
        "origins": len(y_true),
        "positives": positives,
        "negatives": len(y_true) - positives,
        "prevalence": positives / len(y_true),
        "average_precision": pr_auc(y_true, scores),
        "roc_auc": roc_auc(y_true, scores),
        "threshold": threshold,
        "precision": conf.precision,
        "recall": conf.recall,
        "f1": conf.f1,
        "false_positive_rate": (
            conf.fp / (conf.fp + conf.tn) if conf.fp + conf.tn else None
        ),
        "false_alarms_per_benign_hour": false_alarms_per_benign_hour(
            y_true, y_pred, window_seconds
        ),
        "brier": sum((s - y) ** 2 for s, y in zip(scores, y_true, strict=True))
        / len(y_true),
        "log_loss": -sum(
            y * math.log(s) + (1 - y) * math.log(1 - s)
            for s, y in zip(clipped, y_true, strict=True)
        )
        / len(y_true),
        "confusion": {"tp": conf.tp, "fp": conf.fp, "fn": conf.fn, "tn": conf.tn},
    }
