from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_dataset_candidates_metadata() -> None:
    parsed = yaml.safe_load((ROOT / "configs/dataset_candidates.yaml").read_text())
    assert parsed["full_acquisition_authorized"] is False
    assert parsed["sample_qualification_authorized"] is False
    assert parsed["model_training_authorized"] is False
    assert parsed["phase6_overall_verdict"] == "partial"
    assert parsed["fully_qualified_candidates"] == []
    ids = [c["id"] for c in parsed["candidates"]]
    assert len(ids) == len(set(ids)) >= 8
    for candidate in parsed["candidates"]:
        assert candidate["source"].startswith("https://")
        assert candidate["licence"]
        assert candidate["licence_checked"] == "2026-12-30"
        assert candidate["verdict"]
    by_id = {c["id"]: c for c in parsed["candidates"]}
    # Component licences stay separate; UNKNOWNs are never inherited.
    assert by_id["ait-lds-v2.0"]["licence"] == "CC BY-NC-SA 4.0"
    assert by_id["ait-nds-v2"]["licence"] == "CC BY 4.0"
    assert by_id["cam-lds-logs-flows"]["licence"] == "CC BY 4.0"
    assert by_id["cam-lds-pcap"]["licence"] == "UNKNOWN"
    assert by_id["uwf-zeekdata22"]["licence"] == "UNKNOWN"
    assert by_id["ainception"]["licence"] == "UNKNOWN"
    assert by_id["cicapt-iiot2024"]["licence"] == "UNKNOWN"
    # Compressed and unpacked sizes are recorded separately.
    assert by_id["ait-lds-v2.0"]["sample_size_gb_compressed"] == 7.1
    assert by_id["ait-lds-v2.0"]["sample_size_gb_unpacked"] == 14
    assert by_id["ait-nds-v2"]["sample_size_mb_compressed"] == 20.8
