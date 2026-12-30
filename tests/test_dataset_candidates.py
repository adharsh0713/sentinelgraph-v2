from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_dataset_candidates_metadata() -> None:
    parsed = yaml.safe_load((ROOT / "configs/dataset_candidates.yaml").read_text())
    assert parsed["full_acquisition_authorized"] is False
    assert parsed["model_training_authorized"] is False
    ids = [c["id"] for c in parsed["candidates"]]
    assert len(ids) == len(set(ids)) >= 8
    for candidate in parsed["candidates"]:
        assert candidate["source"].startswith("https://")
        assert candidate["licence"]
        assert candidate["verdict"]
