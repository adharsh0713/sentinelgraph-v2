"""Synthetic tests for the offline AIT NetFlow audit script."""

import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "audit_ait_netflows.py"
spec = importlib.util.spec_from_file_location("audit_ait_netflows", SCRIPT)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def test_udp_exfiltration_is_untrusted_not_malicious() -> None:
    assert mod.classify("data exfiltration", "udp") == "malicious_labelled_untrusted"
    assert mod.classify("benign DNS", "udp") == "benign_labelled"
    assert mod.classify("service_scan", "tcp") == "malicious_labelled"
    assert mod.classify("mystery", "udp") == "unknown"


def test_audit_counts_windows_and_duplicates(tmp_path: Path) -> None:
    csv_path = tmp_path / "udp_complete.csv"
    csv_path.write_text(
        "c_ip,c_port,s_ip,s_port,timestamp,label\n"
        "10.0.0.1,1000,10.0.0.2,53,2022-01-21 00:00:09,data exfiltration\n"
        "10.0.0.1,1000,10.0.0.2,53,2022-01-21 00:00:09,data exfiltration\n"
        "10.0.0.3,1001,10.0.0.2,53,2022-01-24 03:30:00,benign DNS\n",
        encoding="utf-8",
    )
    result = mod.audit_file(csv_path, "udp")
    assert result["rows"] == 3
    assert result["duplicate_five_tuple_timestamp_keys"] == 1
    assert result["class_by_attack_window"]["malicious_labelled_untrusted:pre"] == 2
    assert result["class_by_attack_window"]["benign_labelled:attack"] == 1
