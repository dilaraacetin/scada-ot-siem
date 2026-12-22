"""Classical anomaly detection baselines (MAD, PCA-residual, IsolationForest).

Used to justify deep sequence/graph models quantitatively on identical preprocessed data.
"""

from __future__ import annotations

import numpy as np


class MADBaseline:
    """Per-channel robust z-score (median / MAD), aggregated via channel max."""

    name = "mad"
    display_name = "MAD (Robust Z)"

    def __init__(self, eps: float = 1e-6) -> None:
        self.eps = eps
        self.median: np.ndarray | None = None
        self.mad: np.ndarray | None = None

    def fit(self, x: np.ndarray) -> MADBaseline:
        arr = np.asarray(x, dtype=float)
        self.median = np.median(arr, axis=0)
        self.mad = 1.4826 * np.median(np.abs(arr - self.median), axis=0) + self.eps
        return self

    def score(self, x: np.ndarray) -> np.ndarray:
        if self.median is None or self.mad is None:
            raise RuntimeError("MADBaseline must be fitted before score().")
        arr = np.asarray(x, dtype=float)
        return (np.abs(arr - self.median) / self.mad).max(axis=1)


class PCAResidualBaseline:
    """Linear PCA reconstruction residual norm (linear counterpart to Autoencoders)."""

    name = "pca"
    display_name = "PCA Residual"

    def __init__(self, n_components: float | int = 0.95) -> None:
        self.n_components = n_components
        self.mean: np.ndarray | None = None
        self.components: np.ndarray | None = None

    def fit(self, x: np.ndarray) -> PCAResidualBaseline:
        arr = np.asarray(x, dtype=float)
        self.mean = arr.mean(axis=0)
        xc = arr - self.mean
        _, s, vt = np.linalg.svd(xc, full_matrices=False)
        if isinstance(self.n_components, float):
            var = s**2
            ratio = np.cumsum(var) / max(float(var.sum()), 1e-12)
            k = int(np.searchsorted(ratio, self.n_components) + 1)
        else:
            k = int(self.n_components)
        k = max(1, min(k, vt.shape[0]))
        self.components = vt[:k]
        return self

    def score(self, x: np.ndarray) -> np.ndarray:
        if self.mean is None or self.components is None:
            raise RuntimeError("PCAResidualBaseline must be fitted before score().")
        xc = np.asarray(x, dtype=float) - self.mean
        proj = xc @ self.components.T @ self.components
        return np.linalg.norm(xc - proj, axis=1)


class IsolationForestBaseline:
    """Isolation Forest baseline (optional scikit-learn dependency)."""

    name = "isoforest"
    display_name = "Isolation Forest"

    def __init__(self, seed: int = 42, n_estimators: int = 200) -> None:
        self.seed = seed
        self.n_estimators = n_estimators
        self.model = None

    @staticmethod
    def available() -> bool:
        try:
            import sklearn  # noqa: F401

            return True
        except ImportError:
            return False

    def fit(self, x: np.ndarray) -> IsolationForestBaseline:
        from sklearn.ensemble import IsolationForest

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            random_state=self.seed,
            contamination="auto",
        ).fit(np.asarray(x, dtype=float))
        return self

    def score(self, x: np.ndarray) -> np.ndarray:
        if self.model is None:
            raise RuntimeError("IsolationForestBaseline must be fitted before score().")
        return -self.model.score_samples(np.asarray(x, dtype=float))


def all_baselines(seed: int = 42) -> list[MADBaseline | PCAResidualBaseline | IsolationForestBaseline]:
    out: list[MADBaseline | PCAResidualBaseline | IsolationForestBaseline] = [
        MADBaseline(),
        PCAResidualBaseline(),
    ]
    if IsolationForestBaseline.available():
        out.append(IsolationForestBaseline(seed=seed))
    return out
