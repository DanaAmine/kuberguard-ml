"""Weighted ensemble for DBTA and Isolation Forest anomaly scores."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np


@dataclass
class WeightedEnsemble:
    """Combine DBTA and Isolation Forest scores."""

    dbta_weight: float = 0.65
    iforest_weight: float = 0.35

    def adjust_weights(self, dbta_f1: float, iforest_f1: float) -> None:
        """Dynamically adjust weights based on validation F1 scores."""
        total = max(dbta_f1 + iforest_f1, 1e-8)
        self.dbta_weight = float(dbta_f1 / total)
        self.iforest_weight = float(iforest_f1 / total)

    def score(self, dbta_score: np.ndarray, iforest_score: np.ndarray) -> np.ndarray:
        """Return final ensemble anomaly scores in [0, 1]."""
        total = self.dbta_weight + self.iforest_weight
        combined = (self.dbta_weight * dbta_score + self.iforest_weight * iforest_score) / total
        return np.clip(combined, 0.0, 1.0)
