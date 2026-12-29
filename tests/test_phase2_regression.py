import json
from pathlib import Path

import yaml

from sentinelgraph_v2.cli import build_states_main, ingest_flows_main
from sentinelgraph_v2.features.schema import EXCLUDED_FIELDS, FLOW_FEATURES, PACKET_FEATURES
from tests.synthetic import flow_row, tcp_packet, write_flow_csv, write_pcap

ROOT = Path(__file__).resolve().parents[1]
BASE = 1624492800000


def test_phase1_audit_results_unchanged() -> None:
    audit = json.loads((ROOT / "reports/v2/dataset_audit.json").read_text())
    flows = audit["flows"] if "flows" in audit else audit
    text = json.dumps(audit)
    # Headline Phase 1 numbers must not silently drift.
    for expected in ("6877157", "97243", "13169", "13963"):
        assert expected in text.replace(",", ""), expected
    assert flows is not None


def test_features_config_in_sync() -> None:
    config = yaml.safe_load((ROOT / "configs/features.yaml").read_text())
    assert [f["name"] for f in config["flow_features"]] == [s.name for s in FLOW_FEATURES]
    assert [f["name"] for f in config["packet_features"]] == [s.name for s in PACKET_FEATURES]
    assert config["excluded_fields"] == EXCLUDED_FIELDS


def test_pipeline_config_scope() -> None:
    config = yaml.safe_load((ROOT / "configs/pipeline.yaml").read_text())
    assert config["scope"]["mandatory_baselines"] == ["persistence"]
    assert config["scope"]["onset_hazard"] == "descoped"
    assert config["packet"]["host_logs"] == "excluded"
    assert config["state"]["horizon_windows"] is None


def test_cli_ingest_and_states_synthetic(tmp_path: Path) -> None:
    data = tmp_path / "data"
    write_flow_csv(
        data / "processed/network-flows/WeekX/net_Flow_labeled.csv",
        [flow_row(), flow_row()],
    )
    out = tmp_path / "out"
    assert ingest_flows_main(["--data-dir", str(data), "--out-dir", str(out),
                              "--allow-in-repo"]) == 0
    report = json.loads((out / "flow_ingestion_report.json").read_text())
    assert report["totals"]["all_files_reconcile"] is True
    assert report["totals"]["accepted"] == 1
    assert report["totals"]["duplicates_removed"] == 1
    # Cache/resume: second run succeeds and reuses manifest.
    assert ingest_flows_main(["--data-dir", str(data), "--out-dir", str(out),
                              "--allow-in-repo"]) == 0
    pcap = write_pcap(tmp_path / "c.pcap", [(BASE, tcp_packet())])
    states_out = tmp_path / "states.jsonl"
    assert build_states_main([
        "--data-dir", str(data), "--out", str(states_out),
        "--pcap", str(pcap),
        "--pcap-flow-file", str(data / "processed/network-flows/WeekX/net_Flow_labeled.csv"),
        "--allow-in-repo",
    ]) == 0
    lines = states_out.read_text().strip().splitlines()
    assert len(lines) == 1
    state = json.loads(lines[0])
    assert state["flow_block"]["count"] == 1
    assert state["packet_block"]["count"] == 1
