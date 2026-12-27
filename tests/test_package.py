import importlib

import sentinelgraph_v2

SUBPACKAGES = [
    "ingest",
    "features",
    "state",
    "models",
    "rollout",
    "mitre",
    "explainability",
    "evaluation",
    "labels",
]


def test_version_is_set() -> None:
    assert sentinelgraph_v2.__version__ == "0.1.0"


def test_subpackages_import() -> None:
    for name in SUBPACKAGES:
        module = importlib.import_module(f"sentinelgraph_v2.{name}")
        assert module.__doc__, f"{name} must document its phase and purpose"
