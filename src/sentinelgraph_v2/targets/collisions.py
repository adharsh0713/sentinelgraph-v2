"""Collision-family exclusion manifest: the single source of truth.

Policy: docs/v2/collision_exclusion_policy.md. Boundary-crossing
key-collision families are excluded in full (both members) from target
generation, the stage sidecar and feature construction. Records are
identified by Phase 2 canonical fingerprint only; raw identities never
appear here. Loading fails safe: a missing or inconsistent inventory
raises instead of silently meaning "no exclusions".
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

BOUNDARY_PURGE = "boundary_purge_family"
PRESERVE = "preserve_same_partition"
_TREATMENTS = frozenset({BOUNDARY_PURGE, PRESERVE})

T = TypeVar("T")


def family_id_for(member_fingerprints: Iterable[str]) -> str:
    joined = ",".join(sorted(member_fingerprints))
    return hashlib.sha256(joined.encode()).hexdigest()[:24]


@dataclass(frozen=True)
class CollisionFamily:
    family_id: str
    member_fingerprints: tuple[str, ...]
    split_treatment: str
    first_seen_ms: int
    span_ms: int

    @property
    def excluded(self) -> bool:
        return self.split_treatment == BOUNDARY_PURGE


def load_collision_inventory(path: Path) -> list[CollisionFamily]:
    """Load and fully validate the hash-only collision inventory."""
    if not path.exists():
        raise FileNotFoundError(f"collision inventory missing: {path}")
    families: list[CollisionFamily] = []
    seen_members: dict[str, str] = {}
    seen_families: set[str] = set()
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row: dict[str, Any] = json.loads(line)
            members = row["member_fingerprints"]
            family = CollisionFamily(
                family_id=str(row["family_id"]),
                member_fingerprints=tuple(sorted(str(m) for m in members)),
                split_treatment=str(row["split_treatment"]),
                first_seen_ms=int(row["first_seen_ms"]),
                span_ms=int(row["span_ms"]),
            )
            records = int(row["records"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"collision inventory line {lineno} malformed: {exc}") from exc
        if family.split_treatment not in _TREATMENTS:
            raise ValueError(f"line {lineno}: unknown split_treatment "
                             f"{family.split_treatment!r}")
        if records != len(family.member_fingerprints) or records < 2:
            raise ValueError(f"line {lineno}: records={records} inconsistent with "
                             f"{len(family.member_fingerprints)} member fingerprints")
        if len(set(family.member_fingerprints)) != records:
            raise ValueError(f"line {lineno}: duplicate member fingerprint in family")
        if family.family_id != family_id_for(family.member_fingerprints):
            raise ValueError(f"line {lineno}: family_id does not match member fingerprints")
        if family.family_id in seen_families:
            raise ValueError(f"line {lineno}: duplicate family {family.family_id}")
        seen_families.add(family.family_id)
        for member in family.member_fingerprints:
            if member in seen_members:
                raise ValueError(f"member fingerprint in two families: "
                                 f"{seen_members[member]} and {family.family_id}")
            seen_members[member] = family.family_id
        families.append(family)
    if not families:
        raise ValueError("collision inventory is empty; refusing to assume no exclusions")
    return families


@dataclass(frozen=True)
class ExclusionManifest:
    """Excluded families/records, consumable by targets and features alike."""

    family_ids: tuple[str, ...]
    member_fingerprints: frozenset[str]
    inventory_sha256: str

    @classmethod
    def from_inventory(cls, families: Iterable[CollisionFamily],
                       inventory_sha256: str) -> ExclusionManifest:
        excluded = [f for f in families if f.excluded]
        return cls(
            family_ids=tuple(sorted(f.family_id for f in excluded)),
            member_fingerprints=frozenset(
                m for f in excluded for m in f.member_fingerprints),
            inventory_sha256=inventory_sha256,
        )

    @classmethod
    def from_inventory_path(cls, path: Path) -> ExclusionManifest:
        families = load_collision_inventory(path)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return cls.from_inventory(families, digest)

    def validate_against_records(self, fingerprint_counts: Mapping[str, int]) -> None:
        """Fail safe unless every excluded member is present exactly once."""
        missing = sorted(m for m in self.member_fingerprints
                         if fingerprint_counts.get(m, 0) == 0)
        duplicated = sorted(m for m in self.member_fingerprints
                            if fingerprint_counts.get(m, 0) > 1)
        if missing or duplicated:
            raise ValueError(
                "collision exclusion cannot be applied safely: "
                f"{len(missing)} excluded member(s) absent from canonical input, "
                f"{len(duplicated)} present more than once")

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy": "boundary_purge_family excluded in full from targets, "
                      "stage sidecar and feature construction",
            "excluded_family_ids": list(self.family_ids),
            "excluded_member_fingerprints": sorted(self.member_fingerprints),
            "excluded_families": len(self.family_ids),
            "excluded_records": len(self.member_fingerprints),
            "collision_inventory_sha256": self.inventory_sha256,
        }


def apply_exclusion_manifest(
    records: Iterable[T],
    manifest: ExclusionManifest,
    fingerprint_of: Callable[[T], str],
) -> tuple[list[T], int]:
    """Drop excluded records; return (kept, excluded_count)."""
    kept: list[T] = []
    excluded = 0
    for record in records:
        if fingerprint_of(record) in manifest.member_fingerprints:
            excluded += 1
        else:
            kept.append(record)
    return kept, excluded
