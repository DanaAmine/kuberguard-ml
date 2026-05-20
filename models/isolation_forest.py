"""Isolation Forest baseline model for KubeGuard-ML."""

from __future__ import annotations

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
except ImportError:  # pragma: no cover
    IsolationForest = None


class IsolationForestBaseline:
    """Baseline anomaly model with a deterministic numpy fallback."""

    def __init__(self, contamination: float = 0.1, random_state: int = 42) -> None:
        """Create the baseline model."""
        self.contamination = contamination
        self.random_state = random_state
        self.center: np.ndarray | None = None
        self.scale: float = 1.0
        self.model = (
            IsolationForest(contamination=contamination, random_state=random_state)
            if IsolationForest is not None
            else None
        )

    def fit(self, x: np.ndarray) -> "IsolationForestBaseline":
        """Fit the baseline model on feature windows or vectors."""
        flat = self._flatten(x)
        self.center = flat.mean(axis=0)
        distances = np.linalg.norm(flat - self.center, axis=1)
        self.scale = float(np.percentile(distances, 95) + 1e-8)
        if self.model is not None:
            self.model.fit(flat)
        return self

    def score(self, x: np.ndarray) -> np.ndarray:
        """Return normalized anomaly scores in [0, 1]."""
        flat = self._flatten(x)
        if self.model is not None:
            raw = -self.model.score_samples(flat)
            return (raw - raw.min()) / (raw.max() - raw.min() + 1e-8)
        if self.center is None:
            raise RuntimeError("model must be fitted before scoring")
        distances = np.linalg.norm(flat - self.center, axis=1)
        return np.clip(distances / self.scale, 0.0, 1.0)

    @staticmethod
    def _flatten(x: np.ndarray) -> np.ndarray:
        """Flatten temporal windows into tabular vectors."""
        return x.reshape((x.shape[0], -1)) if x.ndim == 3 else x
