"""Feature-construction entry point honouring collision exclusions.

Phase 4 feature building must consume the same ExclusionManifest as
target generation (docs/v2/collision_exclusion_policy.md): a record
excluded from targets as part of a boundary-purge collision family
must never re-enter through the feature pipeline.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from sentinelgraph_v2.targets.collisions import (
    ExclusionManifest,
    apply_exclusion_manifest,
)
from sentinelgraph_v2.targets.core import assert_feature_schema_clean


def filter_records_for_features(
    canonical_records: Iterable[Mapping[str, Any]],
    exclusion_manifest: ExclusionManifest,
) -> tuple[list[Mapping[str, Any]], int]:
    """Drop excluded canonical records before any feature construction."""
    return apply_exclusion_manifest(
        canonical_records,
        exclusion_manifest,
        fingerprint_of=lambda rec: str(rec["fingerprint"]),
    )


def assert_feature_names_clean(feature_names: Iterable[str]) -> None:
    assert_feature_schema_clean(feature_names)
