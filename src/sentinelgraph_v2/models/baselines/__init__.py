"""Phase 4 conventional baselines (fixed configurations only)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

Matrix = Sequence[Sequence[float | None]]


def _to_array(matrix: Matrix) -> Any:
    import numpy as np

    return np.array(
        [[float("nan") if v is None else float(v) for v in row] for row in matrix],
        dtype=float,
    )


def train_logistic(x_train: Matrix, y_train: Sequence[int]) -> Any:
    """Median imputation + scaling (train-fitted) + logistic C=1.0."""
    from sklearn.impute import SimpleImputer  # type: ignore[import-untyped]
    from sklearn.linear_model import LogisticRegression  # type: ignore[import-untyped]
    from sklearn.pipeline import Pipeline  # type: ignore[import-untyped]
    from sklearn.preprocessing import StandardScaler  # type: ignore[import-untyped]

    model = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            (
                "logreg",
                LogisticRegression(C=1.0, solver="lbfgs", max_iter=1000),
            ),
        ]
    )
    model.fit(_to_array(x_train), list(y_train))
    return model


def train_hist_gradient_boosting(x_train: Matrix, y_train: Sequence[int]) -> Any:
    """One fixed shallow nonlinear tabular control; no search."""
    from sklearn.ensemble import HistGradientBoostingClassifier  # type: ignore[import-untyped]

    model = HistGradientBoostingClassifier(
        max_iter=200,
        learning_rate=0.05,
        max_leaf_nodes=15,
        min_samples_leaf=50,
        l2_regularization=0.1,
        random_state=0,
    )
    model.fit(_to_array(x_train), list(y_train))
    return model


def predict_scores(model: Any, matrix: Matrix) -> list[float]:
    probabilities = model.predict_proba(_to_array(matrix))
    return [float(row[1]) for row in probabilities]
