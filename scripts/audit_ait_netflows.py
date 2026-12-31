"""Offline NetFlow-only audit for the acquired AIT-NDS russellmitchell sample.

Reads extracted CSVs from an external data directory (never committed) and
emits aggregate counts only. No network access. Ambiguous labels are counted
as untrusted, never relabelled.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

ATTACK_START = datetime(2022, 1, 24, 3, 1)
ATTACK_END = datetime(2022, 1, 24, 4, 39)

BENIGN_TCP = {
    "browsing/update", "benign_share", "broken flow - benign", "mail",
    "monitoring", "HTTP(S) intra", "HTTP(S) DMZ", "HTTP", "HTTPS", "DNS",
    "SSH", "proxy", "update/command on unassigned port",
}
BENIGN_UDP = {
    "mDNSv6", "mDNS", "bootp", "NTP", "systemd-resolver (local)",
    "benign DNS - attacker requesting updates", "benign DNS", "OpenVPN",
    "QUIC", "STUN VoIP", "NetBIOS", "GoogleDNS",
}
MALICIOUS_UDP = {"data exfiltration"}


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.strip())


def classify(label: str, protocol: str) -> str:
    if protocol == "udp":
        if label in MALICIOUS_UDP:
            return "malicious_labelled_untrusted"
        return "benign_labelled" if label in BENIGN_UDP else "unknown"
    if label in BENIGN_TCP:
        return "benign_labelled"
    return "malicious_labelled" if label else "unknown"


def audit_file(path: Path, protocol: str) -> dict:
    rows = 0
    labels: Counter[str] = Counter()
    classes: Counter[str] = Counter()
    windows: Counter[str] = Counter()
    decreases = 0
    prev: datetime | None = None
    first_ts = last_ts = None
    seen: set[tuple] = set()
    duplicate_keys = 0
    with path.open(newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows += 1
            label = (row.get("label") or "").strip()
            labels[label] += 1
            cls = classify(label, protocol)
            classes[cls] += 1
            ts = parse_ts(row["timestamp"])
            first_ts = ts if first_ts is None or ts < first_ts else first_ts
            last_ts = ts if last_ts is None or ts > last_ts else last_ts
            if prev is not None and ts < prev:
                decreases += 1
            prev = ts
            window = "pre" if ts < ATTACK_START else "attack" if ts <= ATTACK_END else "post"
            windows[f"{cls}:{window}"] += 1
            key = (row.get("c_ip"), row.get("c_port"), row.get("s_ip"),
                   row.get("s_port"), row.get("timestamp"))
            if key in seen:
                duplicate_keys += 1
            seen.add(key)
    return {
        "file": path.name, "protocol": protocol, "rows": rows,
        "first_timestamp": first_ts.isoformat() if first_ts else None,
        "last_timestamp": last_ts.isoformat() if last_ts else None,
        "label_counts": dict(labels.most_common()),
        "class_counts": dict(classes),
        "class_by_attack_window": dict(sorted(windows.items())),
        "timestamp_order_decreases": decreases,
        "duplicate_five_tuple_timestamp_keys": duplicate_keys,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("netflow_dir", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    summary = {
        "attack_window_documented": [ATTACK_START.isoformat(), ATTACK_END.isoformat()],
        "files": [
            audit_file(args.netflow_dir / "tcp_complete.csv", "tcp"),
            audit_file(args.netflow_dir / "tcp_nocomplete.csv", "tcp"),
            audit_file(args.netflow_dir / "udp_complete.csv", "udp"),
        ],
        "note": "UDP data-exfiltration labels are untrusted pending PCAP/host-log evidence.",
    }
    args.out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
