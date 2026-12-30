"""Phase 3 target construction: same-campaign future presence only.

Onset/early-warning targets are descoped (Phase 1 decision); burst
resumption after a gap is future presence, never initial onset.
"""

from sentinelgraph_v2.targets.collisions import (
    CollisionFamily,
    ExclusionManifest,
    apply_exclusion_manifest,
    load_collision_inventory,
)
from sentinelgraph_v2.targets.core import (
    CAMPAIGNS,
    FORBIDDEN_FEATURE_FIELDS,
    STAGES,
    LabelVerdict,
    Partition,
    Sample,
    TargetConfig,
    TargetEvent,
    assign_partition,
    build_presence,
    build_stage_sidecar,
    classify_labels,
    generate_samples,
    persistence_prediction,
)

__all__ = [
    "CAMPAIGNS",
    "CollisionFamily",
    "ExclusionManifest",
    "TargetEvent",
    "apply_exclusion_manifest",
    "load_collision_inventory",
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
