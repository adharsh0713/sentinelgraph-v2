"""Phase 3 target construction: same-campaign future presence only.

Onset/early-warning targets are descoped (Phase 1 decision); burst
resumption after a gap is future presence, never initial onset.
"""

from sentinelgraph_v2.targets.core import (
    CAMPAIGNS,
    FORBIDDEN_FEATURE_FIELDS,
    STAGES,
    LabelVerdict,
    Partition,
    Sample,
    TargetConfig,
    assign_partition,
    build_presence,
    build_stage_sidecar,
    classify_labels,
    generate_samples,
    persistence_prediction,
)

__all__ = [
    "CAMPAIGNS",
    "FORBIDDEN_FEATURE_FIELDS",
    "STAGES",
    "LabelVerdict",
    "Partition",
    "Sample",
    "TargetConfig",
    "assign_partition",
    "build_presence",
    "build_stage_sidecar",
    "classify_labels",
    "generate_samples",
    "persistence_prediction",
]
