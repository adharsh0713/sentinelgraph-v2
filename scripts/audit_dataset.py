"""Reproducible qualification audit for the Unraveled (DAPT2021) dataset.

Streams the processed NFStream flow CSVs, raw host logs, and the processed
Snort aggregate from a local data directory and emits a JSON report with the
coverage, alignment, leakage, and split-feasibility numbers quoted in
docs/v2/dataset_audit.md. Optionally verifies packet-to-flow alignment
against one raw PCAP.

Usage:
    python scripts/audit_dataset.py --data-dir <dir> --out reports/v2/dataset_audit.json
    python scripts/audit_dataset.py --data-dir <dir> --out <json> \
        --pcap <capture.pcap> --pcap-flow-file <matching Flow_labeled.csv>

The data directory mirrors the public S3 bucket layout:
    processed/network-flows/<WeekDay>/<subnet>_Flow_labeled.csv
    processed/nids/all_snort
    raw/host-logs/<host>/...
No dataset files are read from or written to git.
"""

from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import gzip
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

csv.field_size_limit(1 << 24)

EPISODE_GAP_HOURS = (1, 6, 24)


def iso(ms: int | None) -> str | None:
    if ms is None:
        return None
    return dt.datetime.fromtimestamp(ms / 1000, tz=dt.UTC).isoformat()


def audit_flows(data_dir: Path) -> dict[str, Any]:
    flow_files = sorted((data_dir / "processed" / "network-flows").rglob("*_Flow_labeled.csv"))
    result: dict[str, Any] = {"files": len(flow_files)}
    stage: collections.Counter[str] = collections.Counter()
    signature: collections.Counter[str] = collections.Counter()
    activity: collections.Counter[str] = collections.Counter()
    defender: collections.Counter[str] = collections.Counter()
    stage_x_signature: collections.Counter[str] = collections.Counter()
    defender_x_stage: collections.Counter[str] = collections.Counter()
    activity_x_stage: collections.Counter[str] = collections.Counter()
    per_day: dict[str, dict[str, int]] = {}
    per_subnet: dict[str, dict[str, int]] = {}
    time_range: dict[str, list[int]] = {}
    malicious_starts: dict[str, list[int]] = collections.defaultdict(list)
    stage_first_seen: dict[str, dict[str, int]] = collections.defaultdict(dict)
    malicious_src_counter: collections.Counter[str] = collections.Counter()
    malicious_dst_counter: collections.Counter[str] = collections.Counter()
    seen_flow_keys: set[int] = set()
    exact_duplicate_flow_keys = 0
    src_ips_benign: set[str] = set()
    src_ips_malicious: set[str] = set()
    dst_ips_malicious: set[str] = set()
    rows = 0
    monotonic_violations = 0
    negative_duration = 0
    last_before_first = 0
    missing_labels = 0
    malformed_field_count_rows = 0
    columns: list[str] = []

    def note_time(key: str, ms: int) -> None:
        cur = time_range.setdefault(key, [ms, ms])
        cur[0] = min(cur[0], ms)
        cur[1] = max(cur[1], ms)

    for path in flow_files:
        day = path.parent.name
        subnet = path.name.split("_")[0]
        day_stats = per_day.setdefault(day, {"rows": 0, "malicious": 0})
        subnet_stats = per_subnet.setdefault(subnet, {"rows": 0, "malicious": 0})
        prev_first: int | None = None
        with path.open(newline="", encoding="utf-8", errors="replace") as fh:
            reader = csv.reader(fh)
            header = next(reader, [])
            if not columns:
                columns = header
            idx = {name: i for i, name in enumerate(header)}
            for fields in reader:
                if not fields:
                    continue
                rows += 1
                day_stats["rows"] += 1
                subnet_stats["rows"] += 1
                # The user_agent field contains unquoted commas in some rows,
                # shifting every later column. The four labels are always the
                # last four fields; numeric fields precede application_name
                # and are unaffected. Count and recover such rows explicitly.
                if len(fields) != len(header):
                    malformed_field_count_rows += 1
                act, st, dfn, sig = (f.strip() for f in fields[-4:])
                row = {
                    name: fields[i] if i < len(fields) else ""
                    for name, i in idx.items()
                }
                if not st or not sig or not act or not dfn:
                    missing_labels += 1
                stage[st] += 1
                signature[sig] += 1
                activity[act] += 1
                defender[dfn] += 1
                stage_x_signature[f"{st} | {sig}"] += 1
                defender_x_stage[f"{dfn} | {st}"] += 1
                activity_x_stage[f"{act} | {st}"] += 1
                try:
                    first = int(float(row["bidirectional_first_seen_ms"]))
                    last = int(float(row["bidirectional_last_seen_ms"]))
                    duration = int(float(row["bidirectional_duration_ms"]))
                except (KeyError, TypeError, ValueError):
                    continue
                if prev_first is not None and first < prev_first:
                    monotonic_violations += 1
                prev_first = first
                if duration < 0:
                    negative_duration += 1
                if last < first:
                    last_before_first += 1
                flow_key = hash((
                    row.get("src_ip", ""), row.get("dst_ip", ""),
                    row.get("src_port", ""), row.get("dst_port", ""),
                    row.get("protocol", ""), first,
                ))
                if flow_key in seen_flow_keys:
                    exact_duplicate_flow_keys += 1
                else:
                    seen_flow_keys.add(flow_key)
                note_time("overall", first)
                note_time(f"stage:{st}", first)
                note_time(f"signature:{sig}", first)
                malicious = st != "Benign"
                if malicious:
                    day_stats["malicious"] += 1
                    subnet_stats["malicious"] += 1
                    malicious_starts[sig].append(first)
                    prev_stage_first = stage_first_seen[sig].get(st)
                    if prev_stage_first is None or first < prev_stage_first:
                        stage_first_seen[sig][st] = first
                    src_ips_malicious.add(row.get("src_ip", ""))
                    dst_ips_malicious.add(row.get("dst_ip", ""))
                    malicious_src_counter[row.get("src_ip", "")] += 1
                    malicious_dst_counter[row.get("dst_ip", "")] += 1
                else:
                    src_ips_benign.add(row.get("src_ip", ""))

    episodes: dict[str, Any] = {}
    for sig, starts in sorted(malicious_starts.items()):
        starts.sort()
        entry: dict[str, Any] = {
            "malicious_flows": len(starts),
            "first": iso(starts[0]),
            "last": iso(starts[-1]),
            "stage_first_seen_utc": {
                st: iso(ms)
                for st, ms in sorted(stage_first_seen[sig].items(), key=lambda kv: kv[1])
            },
        }
        for gap_h in EPISODE_GAP_HOURS:
            gap_ms = gap_h * 3600 * 1000
            entry[f"episodes_gap_{gap_h}h"] = 1 + sum(
                1 for a, b in zip(starts, starts[1:], strict=False) if b - a > gap_ms
            )
        episodes[sig] = entry

    benign = stage.get("Benign", 0)
    result.update(
        {
            "rows": rows,
            "columns": len(columns),
            "column_names": columns,
            "benign_rows": benign,
            "malicious_rows": rows - benign,
            "malicious_fraction": round((rows - benign) / rows, 6) if rows else None,
            "stage_counts": dict(stage.most_common()),
            "signature_counts": dict(signature.most_common()),
            "activity_counts": dict(activity.most_common()),
            "defender_response_counts": dict(defender.most_common()),
            "stage_x_signature": dict(sorted(stage_x_signature.items())),
            "defender_x_stage": dict(sorted(defender_x_stage.items())),
            "activity_x_stage": dict(sorted(activity_x_stage.items())),
            "time_ranges_utc": {
                k: {"first": iso(v[0]), "last": iso(v[1])} for k, v in sorted(time_range.items())
            },
            "per_day": dict(sorted(per_day.items())),
            "per_subnet_file": dict(sorted(per_subnet.items())),
            "episodes_by_signature": episodes,
            "unique_src_ips_benign": len(src_ips_benign),
            "unique_src_ips_malicious": len(src_ips_malicious),
            "unique_dst_ips_malicious": len(dst_ips_malicious),
            "src_ips_both_benign_and_malicious": len(src_ips_benign & src_ips_malicious),
            "malicious_src_ip_counts": dict(malicious_src_counter.most_common()),
            "malicious_dst_ip_counts": dict(malicious_dst_counter.most_common()),
            "exact_duplicate_flow_keys_across_files": exact_duplicate_flow_keys,
            "monotonic_violations_within_files": monotonic_violations,
            "negative_duration_rows": negative_duration,
            "last_before_first_rows": last_before_first,
            "missing_label_rows": missing_labels,
            "malformed_field_count_rows": malformed_field_count_rows,
            "malformed_note": "Rows whose field count differs from the header, "
            "caused by unquoted commas in user_agent; labels recovered from "
            "the last four fields.",
        }
    )
    return result


SYSLOG_RE = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})"
)
AUDIT_RE = re.compile(r"audit\((\d{10})\.\d+:\d+\)")
MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
)}


def audit_host_logs(data_dir: Path) -> dict[str, Any]:
    root = data_dir / "raw" / "host-logs"
    files = [p for p in sorted(root.rglob("*")) if p.is_file()] if root.exists() else []
    by_host: collections.Counter[str] = collections.Counter()
    by_kind: collections.Counter[str] = collections.Counter()
    total_bytes = 0
    total_lines = 0
    epoch_min: int | None = None
    epoch_max: int | None = None
    windows_rows = 0
    windows_min: dt.datetime | None = None
    windows_max: dt.datetime | None = None
    windows_unparsed = 0

    for path in files:
        rel = path.relative_to(root)
        by_host[rel.parts[0]] += 1
        name = path.name.lower()
        if "securityevents" in name:
            kind = "windows-security"
        elif name.endswith(".csv"):
            kind = "windows-other"
        elif "audit" in str(rel):
            kind = "audit"
        elif "auth" in str(rel):
            kind = "auth"
        elif "kali" in name:
            kind = "kali-attacker"
        else:
            kind = "syslog"
        by_kind[kind] += 1
        total_bytes += path.stat().st_size
        opener = gzip.open if path.suffix == ".gz" else open
        try:
            with opener(path, "rt", encoding="utf-8", errors="replace") as fh:  # type: ignore[operator]
                if kind.startswith("windows"):
                    reader = csv.DictReader(fh)
                    date_col = None
                    for col in reader.fieldnames or []:
                        if "date" in col.lower():
                            date_col = col
                            break
                    for row in reader:
                        total_lines += 1
                        windows_rows += 1
                        if date_col and row.get(date_col):
                            try:
                                val = dt.datetime.strptime(
                                    row[date_col].strip(), "%m/%d/%Y %I:%M:%S %p"
                                )
                            except ValueError:
                                windows_unparsed += 1
                                continue
                            windows_min = val if windows_min is None else min(windows_min, val)
                            windows_max = val if windows_max is None else max(windows_max, val)
                else:
                    for line in fh:
                        total_lines += 1
                        m = AUDIT_RE.search(line)
                        if m:
                            epoch = int(m.group(1))
                        else:
                            sm = SYSLOG_RE.match(line)
                            if not sm:
                                continue
                            epoch = int(
                                dt.datetime(
                                    2021, MONTHS[sm.group(1)], int(sm.group(2)),
                                    int(sm.group(3)), int(sm.group(4)), int(sm.group(5)),
                                    tzinfo=dt.UTC,
                                ).timestamp()
                            )
                        epoch_min = epoch if epoch_min is None else min(epoch_min, epoch)
                        epoch_max = epoch if epoch_max is None else max(epoch_max, epoch)
        except (OSError, EOFError):
            continue

    return {
        "note": "Raw host logs in the bucket are unlabelled; processed/labelled "
                "host logs are not present under processed/host-logs/ in S3.",
        "files": len(files),
        "total_bytes": total_bytes,
        "total_lines_or_rows": total_lines,
        "files_by_host": dict(sorted(by_host.items())),
        "files_by_kind": dict(sorted(by_kind.items())),
        "linux_log_epoch_range_utc_assuming_2021_syslog": {
            "first": iso(epoch_min * 1000) if epoch_min else None,
            "last": iso(epoch_max * 1000) if epoch_max else None,
        },
        "windows_csv_rows": windows_rows,
        "windows_date_range_local_naive": {
            "first": windows_min.isoformat() if windows_min else None,
            "last": windows_max.isoformat() if windows_max else None,
            "unparsed_rows": windows_unparsed,
            "note": "12-hour clock with AM/PM, no timezone in the source; "
                    "alignment to UTC flow timestamps needs an explicit offset "
                    "assumption and verification.",
        },
    }


def audit_snort(data_dir: Path) -> dict[str, Any]:
    path = data_dir / "processed" / "nids" / "all_snort"
    if not path.exists():
        return {"present": False}
    magic = path.open("rb").read(4).hex()
    lines = 0
    first_lines: list[str] = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            lines += 1
            if len(first_lines) < 3:
                first_lines.append(line.rstrip("\n")[:300])
    return {
        "present": True,
        "bytes": path.stat().st_size,
        "magic_hex": magic,
        "format": "pcap (libpcap magic d4c3b2a1), not text Snort alerts"
        if magic == "d4c3b2a1"
        else "text or unknown",
        "lines_if_read_as_text": lines,
        "first_lines": first_lines,
    }


def audit_pcap_alignment(pcap_path: Path, flow_file: Path, sample: int = 200) -> dict[str, Any]:
    """Check sampled labelled flows trace to packets in the matching capture."""
    sampled: list[dict[str, Any]] = []
    malicious: list[dict[str, Any]] = []
    benign: list[dict[str, Any]] = []
    with flow_file.open(newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        header = next(reader, [])
        idx = {name: i for i, name in enumerate(header)}
        for fields in reader:
            if not fields:
                continue
            entry = {
                "src_ip": fields[idx["src_ip"]],
                "dst_ip": fields[idx["dst_ip"]],
                "src_port": int(float(fields[idx["src_port"]])),
                "dst_port": int(float(fields[idx["dst_port"]])),
                "protocol": int(float(fields[idx["protocol"]])),
                "first_ms": int(float(fields[idx["bidirectional_first_seen_ms"]])),
                "last_ms": int(float(fields[idx["bidirectional_last_seen_ms"]])),
                "packets": int(float(fields[idx["bidirectional_packets"]])),
                "stage": fields[-3].strip(),
                "signature": fields[-1].strip(),
            }
            (malicious if entry["stage"] != "Benign" else benign).append(entry)
    step_m = max(1, len(malicious) // sample) if malicious else 1
    step_b = max(1, len(benign) // sample) if benign else 1
    sampled = malicious[::step_m][:sample] + benign[::step_b][:sample]

    wanted: dict[tuple[str, str, int, int, int], list[dict[str, Any]]] = (
        collections.defaultdict(list)
    )
    for entry in sampled:
        key = (entry["src_ip"], entry["dst_ip"], entry["src_port"],
               entry["dst_port"], entry["protocol"])
        rkey = (entry["dst_ip"], entry["src_ip"], entry["dst_port"],
                entry["src_port"], entry["protocol"])
        entry["matched_packets"] = 0
        wanted[key].append(entry)
        wanted[rkey].append(entry)

    packets = 0
    pcap_first: float | None = None
    pcap_last: float | None = None
    with pcap_path.open("rb") as fh:
        header = fh.read(24)
        magic = header[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, ts_scale = "<", 1e6
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, ts_scale = ">", 1e6
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, ts_scale = "<", 1e9
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, ts_scale = ">", 1e9
        else:
            return {"error": f"unrecognised pcap magic {magic.hex()}"}
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                break
            ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(endian + "IIII", rec)
            frame = fh.read(incl_len)
            if len(frame) < incl_len:
                break
            packets += 1
            ts = ts_sec + ts_frac / ts_scale
            pcap_first = ts if pcap_first is None else min(pcap_first, ts)
            pcap_last = ts if pcap_last is None else max(pcap_last, ts)
            if len(frame) < 14:
                continue
            ethertype = struct.unpack(">H", frame[12:14])[0]
            offset = 14
            if ethertype == 0x8100 and len(frame) >= 18:
                ethertype = struct.unpack(">H", frame[16:18])[0]
                offset = 18
            if ethertype != 0x0800 or len(frame) < offset + 20:
                continue
            ip = frame[offset:]
            ihl = (ip[0] & 0x0F) * 4
            proto = ip[9]
            src = ".".join(str(b) for b in ip[12:16])
            dst = ".".join(str(b) for b in ip[16:20])
            sport = dport = 0
            if proto in (6, 17) and len(ip) >= ihl + 4:
                sport, dport = struct.unpack(">HH", ip[ihl:ihl + 4])
            for entry in wanted.get((src, dst, sport, dport, proto), ()):
                if entry["first_ms"] / 1000 - 1 <= ts <= entry["last_ms"] / 1000 + 1:
                    entry["matched_packets"] += 1

    def summarise(entries: list[dict[str, Any]]) -> dict[str, Any]:
        matched = [e for e in entries if e["matched_packets"] > 0]
        exact = [e for e in entries if e["matched_packets"] == e["packets"]]
        return {
            "sampled": len(entries),
            "with_at_least_one_packet_in_window": len(matched),
            "packet_count_exactly_matches_flow": len(exact),
        }

    return {
        "pcap_file": pcap_path.name,
        "pcap_bytes": pcap_path.stat().st_size,
        "flow_file": flow_file.name,
        "packets_in_capture": packets,
        "capture_time_range_utc": {
            "first": iso(int(pcap_first * 1000)) if pcap_first else None,
            "last": iso(int(pcap_last * 1000)) if pcap_last else None,
        },
        "malicious_flows_in_file": len(malicious),
        "benign_flows_in_file": len(benign),
        "malicious_sample": summarise(malicious[::step_m][:sample]),
        "benign_sample": summarise(benign[::step_b][:sample]),
        "match_rule": "5-tuple either direction, packet timestamp within "
                      "[flow_first_seen - 1s, flow_last_seen + 1s]",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--pcap", type=Path, default=None)
    parser.add_argument("--pcap-flow-file", type=Path, default=None)
    args = parser.parse_args()

    report: dict[str, Any] = {
        "dataset": "Unraveled (DAPT2021)",
        "audit_date_utc": dt.datetime.now(dt.UTC).date().isoformat(),
        "flows": audit_flows(args.data_dir),
        "host_logs_raw": audit_host_logs(args.data_dir),
        "snort_processed": audit_snort(args.data_dir),
    }
    if args.pcap and args.pcap_flow_file:
        report["pcap_flow_alignment"] = audit_pcap_alignment(args.pcap, args.pcap_flow_file)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    flows = report["flows"]
    print(f"flow files={flows['files']} rows={flows['rows']} "
          f"malicious={flows['malicious_rows']} benign={flows['benign_rows']}")
    print(f"stages={flows['stage_counts']}")
    print(f"signatures={flows['signature_counts']}")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
