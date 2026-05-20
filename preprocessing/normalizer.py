"""Normalization utilities for KubeGuard-ML features."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

import numpy as np


@dataclass
class Normalizer:
    """MinMax and Z-score normalization with stored training statistics."""

    method: str = "zscore"
    min_: Optional[np.ndarray] = None
    max_: Optional[np.ndarray] = None
    mean_: Optional[np.ndarray] = None
    std_: Optional[np.ndarray] = None

    def fit(self, x: np.ndarray) -> "Normalizer":
        """Fit normalization statistics from a 2D matrix."""
        self.min_ = np.min(x, axis=0)
        self.max_ = np.max(x, axis=0)
        self.mean_ = np.mean(x, axis=0)
        self.std_ = np.std(x, axis=0) + 1e-8
        return self

    def transform(self, x: np.ndarray) -> np.ndarray:
        """Normalize a 2D matrix with the fitted method."""
        if self.mean_ is None or self.min_ is None:
            raise RuntimeError("normalizer must be fitted before transform")
        if self.method == "minmax":
            return (x - self.min_) / (self.max_ - self.min_ + 1e-8)
        if self.method == "zscore":
            return (x - self.mean_) / self.std_
        raise ValueError(f"unknown normalization method: {self.method}")

    def fit_transform(self, x: np.ndarray) -> np.ndarray:
        """Fit and transform a matrix."""
        return self.fit(x).transform(x)
