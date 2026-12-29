"""Reproducibility utilities: checksums and canonical serialisation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from sentinelgraph_v2 import __version__

PIPELINE_VERSION = "phase2-v1"


def sha256_file(path: Path, chunk_bytes: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_bytes):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(obj: Any) -> str:
    """Deterministic JSON: sorted keys, fixed separators, no NaN/Infinity."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def config_fingerprint(config: dict[str, Any]) -> str:
    payload = {"config": config, "pipeline_version": PIPELINE_VERSION, "package": __version__}
    return hashlib.sha256(canonical_json(payload).encode()).hexdigest()


def run_manifest(config: dict[str, Any], inputs: list[Path]) -> dict[str, Any]:
    return {
        "pipeline_version": PIPELINE_VERSION,
        "package_version": __version__,
        "config_fingerprint": config_fingerprint(config),
        "config": config,
        "inputs": [
            {"name": p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)}
            for p in inputs
        ],
    }
