"""Audit deduplication semantics against the raw source records.

The Phase 2 fingerprint covers canonical identity, timestamps, allowlisted
features and labels. Twenty raw source fields are excluded from it
(``EXCLUDED_FROM_FINGERPRINT``), so a fingerprint repeat is a
*canonical-equivalent* duplicate, not automatically an exact source-record
duplicate. This script measures, for every duplicate occurrence the
pipeline removes, whether it differs from the retained first occurrence in
any excluded field, and whether it is an exact source-record duplicate
(all raw fields identical).

Two passes over the flow CSVs in deterministic sorted order. Pass 1
replicates the pipeline fingerprint and acceptance rules from raw fields
(verified equivalent to ``parse_flow_row`` fingerprints by unit tests on
synthetic rows); pass 2 re-reads only duplicate groups. Aggregates only:
no rows, addresses or other dataset material are written.

Usage:
    python scripts/audit_deduplication.py --data-dir <unraveled-dir> \
        --out reports/v2/phase2_deduplication_audit.json
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

from sentinelgraph_v2.features.schema import FLOW_FEATURE_NAMES
from sentinelgraph_v2.ingest.flow import (
    ALLOWED_LABEL_TUPLES,
    EXCLUDED_FROM_FINGERPRINT,
    EXPECTED_HEADER,
    _validate_fixed_prefix,
    discover_flow_files,
)

csv.field_size_limit(1 << 24)

_IDX = {name: i for i, name in enumerate(EXPECTED_HEADER)}
_FEATURE_IDX = tuple(_IDX[name] for name in FLOW_FEATURE_NAMES)
_EXCLUDED = tuple(EXCLUDED_FROM_FINGERPRINT)
_MISSING = frozenset({"", "nan", "NaN", "None", "null"})
_CORE = (
    "src_port", "dst_port", "protocol",
    "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
    "bidirectional_packets",
)


def _norm_feature(raw: str) -> str:
    raw = raw.strip()
    if raw in _MISSING:
        return "None"
    # Fast path: integer-format values normalise exactly as repr(float())
    # for magnitudes below 1e15, which covers every count/byte/statistic
    # field in this schema; anything else takes the exact float path.
    if raw.isdigit() and len(raw) <= 15:
        return raw + ".0"
    try:
        return repr(float(raw))
    except ValueError:
        return "None"


def canonical_fingerprint(fields: list[str]) -> str | None:
    """Replicate ``parse_flow_row`` acceptance + fingerprint from raw fields.

    Returns None for rows the pipeline would quarantine.
    """
    if len(fields) < len(EXPECTED_HEADER):
        return None
    if len(fields) > len(EXPECTED_HEADER):
        if _validate_fixed_prefix(fields) is not None:
            return None
        fields = list(fields[:77]) + [""] * 8 + list(fields[-4:])
    labels = tuple(fields[_IDX[name]].strip() for name in
                   ("Activity", "Stage", "DefenderResponse", "Signature"))
    if labels not in ALLOWED_LABEL_TUPLES:
        return None
    core: dict[str, int] = {}
    for name in _CORE:
        raw = fields[_IDX[name]].strip()
        if raw in _MISSING:
            return None
        try:
            core[name] = int(float(raw))
        except ValueError:
            return None
    if core["bidirectional_last_seen_ms"] < core["bidirectional_first_seen_ms"]:
        return None
    if not fields[_IDX["src_ip"]].strip() or not fields[_IDX["dst_ip"]].strip():
        return None
    parts = [
        fields[_IDX["src_ip"]].strip(), fields[_IDX["dst_ip"]].strip(),
        str(core["src_port"]), str(core["dst_port"]), str(core["protocol"]),
        str(core["bidirectional_first_seen_ms"]),
        str(core["bidirectional_last_seen_ms"]), *labels,
    ]
    parts.extend(_norm_feature(fields[i]) for i in _FEATURE_IDX)
    return hashlib.blake2b("|".join(parts).encode(), digest_size=16).hexdigest()


def _iter_rows(files: list[Path], base: Path) -> Any:
    for path in files:
        rel = str(path.relative_to(base))
        with path.open(newline="", encoding="utf-8", errors="replace") as fh:
            reader = csv.reader(fh)
            header = next(reader, [])
            if tuple(header) != EXPECTED_HEADER:
                continue
            for row in reader:
                if row:
                    yield rel, row


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    files = discover_flow_files(args.data_dir)

    # Pass 1: fingerprint every parseable row, remembering the global row
    # ordinal of each fingerprint's first occurrence and of every repeat,
    # so pass 2 only re-reads duplicate groups.
    first_ordinal: dict[str, int] = {}
    targets: dict[int, str] = {}
    input_rows = 0
    parseable = 0
    removed = 0
    for _rel, row in _iter_rows(files, args.data_dir):
        ordinal = input_rows
        input_rows += 1
        fp = canonical_fingerprint(row)
        if fp is None:
            continue
        parseable += 1
        if fp in first_ordinal:
            removed += 1
            targets[first_ordinal[fp]] = fp
            targets[ordinal] = fp
        else:
            first_ordinal[fp] = ordinal
    duplicate_fps = set(targets.values())
    del first_ordinal

    first: dict[str, tuple[str, tuple[str, ...], bool]] = {}
    differing: Counter[str] = Counter()
    exact_source = 0
    canonical_only = 0
    any_excluded_diff = 0
    only_bookkeeping_diff = 0
    category_diff: Counter[str] = Counter()
    free_text_not_comparable = 0
    different_file = 0
    seen_removed = 0
    for ordinal, (rel, row) in enumerate(_iter_rows(files, args.data_dir)):
        fp = targets.get(ordinal)
        if fp is None:
            continue
        malformed = len(row) > len(EXPECTED_HEADER)
        # Excluded fields in the fixed prefix are positionally aligned even
        # in malformed rows; free-text excluded fields are not comparable
        # when either occurrence is malformed (segments are shifted).
        if malformed:
            excluded = tuple(
                row[_IDX[name]] if _IDX[name] < 77 else "" for name in _EXCLUDED
            )
        else:
            excluded = tuple(row[_IDX[name]] for name in _EXCLUDED)
        raw_tuple = tuple(row)
        if fp not in first:
            first[fp] = (rel, excluded + raw_tuple, malformed)
            continue
        seen_removed += 1
        first_rel, first_blob, first_malformed = first[fp]
        first_excluded = first_blob[: len(_EXCLUDED)]
        first_raw = first_blob[len(_EXCLUDED):]
        if rel != first_rel:
            different_file += 1
        if raw_tuple == first_raw:
            exact_source += 1
        else:
            canonical_only += 1
        diffs = []
        for name, mine, theirs in zip(_EXCLUDED, excluded, first_excluded, strict=True):
            if _IDX[name] >= 77 and (malformed or first_malformed):
                continue
            if mine != theirs:
                diffs.append(name)
                differing[name] += 1
        if malformed or first_malformed:
            free_text_not_comparable += 1
        if diffs:
            any_excluded_diff += 1
            categories = {EXCLUDED_FROM_FINGERPRINT[n].split(":")[0] for n in diffs}
            category_diff.update(categories)
            if categories == {"bookkeeping"}:
                only_bookkeeping_diff += 1

    report = {
        "files": len(files),
        "input_rows": input_rows,
        "parseable_rows": parseable,
        "duplicate_groups": len(duplicate_fps),
        "duplicates_removed": removed,
        "duplicates_removed_recounted_pass2": seen_removed,
        "duplicates_different_source_file": different_file,
        "exact_source_record_duplicates": exact_source,
        "canonical_equivalent_only_duplicates": canonical_only,
        "removed_differing_in_any_excluded_field": any_excluded_diff,
        "removed_differing_only_in_bookkeeping": only_bookkeeping_diff,
        "removed_differing_by_category": dict(sorted(category_diff.items())),
        "removed_differing_by_excluded_field": {
            name: differing[name] for name in _EXCLUDED
        },
        "free_text_excluded_not_comparable_malformed": free_text_not_comparable,
        "excluded_from_fingerprint": EXCLUDED_FROM_FINGERPRINT,
        "definition": (
            "Canonical-equivalent duplicate: identical canonical identity, "
            "bidirectional timestamps, allowlisted feature values and labels "
            "(BLAKE2b-128 fingerprint). Exact source-record duplicate: all "
            "raw CSV fields identical to the retained first occurrence."
        ),
        "interpretation_note": (
            "Free-text excluded fields could not be compared for the "
            "malformed duplicate occurrences counted in "
            "free_text_excluded_not_comparable_malformed, so measured "
            "excluded-field differences are not conclusively limited to "
            "the fields with non-zero counts. MAC differences are "
            "consistent with multiple observation points, but this audit "
            "does not independently establish that explanation."
        ),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in report.items()
                      if k != "excluded_from_fingerprint"}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
