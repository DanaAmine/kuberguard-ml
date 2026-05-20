"""Anomaly scoring and adaptive thresholding."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List

import numpy as np


@dataclass
class AnomalyScorer:
    """Compute reconstruction errors and severity labels."""

    threshold: float = 0.5
    mean_error: float = 0.0
    std_error: float = 0.0

    def fit_threshold(self, training_errors: Iterable[float]) -> float:
        """Fit adaptive threshold as mean plus three standard deviations."""
        errors = np.asarray(list(training_errors), dtype=float)
        self.mean_error = float(np.mean(errors))
        self.std_error = float(np.std(errors))
        self.threshold = self.mean_error + 3.0 * self.std_error
        return self.threshold

    def reconstruction_error(self, actual: np.ndarray, reconstructed: np.ndarray) -> np.ndarray:
        """Compute per-sample reconstruction error."""
        return np.mean((actual - reconstructed) ** 2, axis=tuple(range(1, actual.ndim)))

    def normalize_scores(self, errors: np.ndarray) -> np.ndarray:
        """Normalize reconstruction errors relative to the adaptive threshold."""
        return np.clip(errors / max(self.threshold, 1e-8), 0.0, 1.0)

    def severity(self, score: float) -> str:
        """Map an anomaly score to NORMAL, LOW, MEDIUM, HIGH, or CRITICAL."""
        if score < 0.3:
            return "NORMAL"
        if score < 0.5:
            return "LOW"
        if score < 0.7:
            return "MEDIUM"
        if score < 0.9:
            return "HIGH"
        return "CRITICAL"

    def label_scores(self, scores: Iterable[float]) -> List[str]:
        """Return severity labels for a sequence of scores."""
        return [self.severity(float(score)) for score in scores]
