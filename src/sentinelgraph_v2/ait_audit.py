"""Synthetic-testable helpers for the Phase 7 AIT sample forensic audit.

No dataset content lives here.  The functions encode the audit rules:
archive integrity, deterministic manifests, timezone-aware timestamps,
packet/flow matching that never forces an ambiguous match, interval
association (not per-flow technique ground truth), and feature
availability at a prediction origin.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def sha256_file(path: Path, chunk_bytes: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_bytes):
            digest.update(chunk)
    return digest.hexdigest()


def zip_integrity(path: Path) -> dict[str, Any]:
    """Verify ZIP CRCs; report members without extracting anything."""
    with zipfile.ZipFile(path) as archive:
        bad = archive.testzip()
        members = [
            {"name": info.filename, "bytes": info.file_size, "compressed_bytes": info.compress_size}
            for info in archive.infolist()
        ]
    return {"ok": bad is None, "bad_member": bad, "members": members}


def file_manifest(paths: list[Path]) -> list[dict[str, Any]]:
    """Deterministic manifest: sorted by name, SHA-256 per file."""
    return [
        {"name": p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        for p in sorted(paths, key=lambda p: p.name)
    ]


def manifest_hash(manifest: list[dict[str, Any]]) -> str:
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def parse_timestamp(value: str, *, assume_utc: bool = False) -> datetime:
    """Parse an ISO-like timestamp; naive values need an explicit policy."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        if not assume_utc:
            raise ValueError("naive timestamp without an explicit timezone policy")
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class FlowRecord:
    src: str
    dst: str
    src_port: int
    dst_port: int
    protocol: str
    start: float
    end: float
    packets: int
    bytes_total: int


@dataclass(frozen=True)
class PacketGroup:
    src: str
    dst: str
    src_port: int
    dst_port: int
    protocol: str
    first: float
    last: float
    packets: int
    bytes_total: int


def _key(src: str, dst: str, sport: int, dport: int, protocol: str) -> tuple[Any, ...]:
    """Bidirectional five-tuple key (direction kept separately by caller)."""
    ends = sorted([(src, sport), (dst, dport)])
    return (ends[0], ends[1], protocol.lower())


def match_flows_to_packets(
    flows: list[FlowRecord], groups: list[PacketGroup], *, time_tolerance: float = 1.0
) -> dict[str, int]:
    """Classify flows as unique / ambiguous / unmatched; never force a match.

    A candidate must share the bidirectional five-tuple and protocol,
    overlap in time within tolerance, and agree on packet and byte
    counts.  Duplicate flows competing for one group are ambiguous.
    """
    by_key: dict[tuple[Any, ...], list[int]] = defaultdict(list)
    for idx, group in enumerate(groups):
        by_key[_key(group.src, group.dst, group.src_port, group.dst_port, group.protocol)].append(
            idx
        )
    candidates: list[list[int]] = []
    for flow in flows:
        found = []
        for idx in by_key.get(
            _key(flow.src, flow.dst, flow.src_port, flow.dst_port, flow.protocol), []
        ):
            group = groups[idx]
            if (
                group.packets == flow.packets
                and group.bytes_total == flow.bytes_total
                and group.first >= flow.start - time_tolerance
                and group.last <= flow.end + time_tolerance
            ):
                found.append(idx)
        candidates.append(found)
    claims: dict[int, int] = defaultdict(int)
    for found in candidates:
        for idx in found:
            claims[idx] += 1
    unique = ambiguous = unmatched = 0
    for found in candidates:
        if not found:
            unmatched += 1
        elif len(found) == 1 and claims[found[0]] == 1:
            unique += 1
        else:
            ambiguous += 1
    matched_groups = {idx for found in candidates for idx in found}
    return {
        "unique": unique,
        "ambiguous": ambiguous,
        "unmatched_flows": unmatched,
        "unmatched_packet_groups": len(groups) - len(matched_groups),
    }


def interval_association(
    flow_start: float, flow_end: float, step_start: float, step_end: float
) -> str:
    """Temporal association only; this is not per-flow technique truth."""
    if flow_end < step_start or flow_start > step_end:
        return "outside"
    if flow_start >= step_start and flow_end <= step_end:
        return "inside"
    return "overlapping"


def feature_available_at(
    feature: str, *, flow_start: float, flow_end: float, origin: float
) -> bool:
    """Earliest-availability rule for completed-flow (tstat-style) fields.

    Identity/label fields are never legitimate predictive features.
    Final totals, duration and terminal flags exist only at completion;
    first-seen timing exists at flow start.  Future flows are excluded.
    """
    forbidden = {"label", "src_ip", "dst_ip", "role_cli", "role_serv"}
    if feature in forbidden:
        return False
    if flow_start > origin:
        return False
    if feature in {"first_seen", "src_port", "dst_port", "protocol"}:
        return flow_start <= origin
    return flow_end <= origin


def label_provenance(label: str, benign_labels: set[str], malicious_labels: set[str]) -> str:
    if label in benign_labels:
        return "benign"
    if label in malicious_labels:
        return "malicious"
    return "unknown"
