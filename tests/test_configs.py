from pathlib import Path

import yaml

CONFIG_DIR = Path(__file__).resolve().parents[1] / "configs"


def test_config_files_parse() -> None:
    for name in ["data.yaml", "model.yaml", "evaluation.yaml"]:
        parsed = yaml.safe_load((CONFIG_DIR / name).read_text())
        assert isinstance(parsed, dict) and parsed, f"{name} must be a non-empty mapping"


def test_evaluation_config_lists_three_targets() -> None:
    parsed = yaml.safe_load((CONFIG_DIR / "evaluation.yaml").read_text())
    assert parsed["targets"] == [
        "future_attack_presence",
        "conditional_onset_hazard",
        "future_attack_progression",
    ]
    assert parsed["splits"]["sealed_confirmation_reserved_before_modelling"] is True
