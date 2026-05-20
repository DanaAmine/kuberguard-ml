"""Sliding window builder for temporal Kubernetes features."""

from __future__ import annotations

import numpy as np


class WindowGenerator:
    """Build fixed-length sliding windows for model training and inference."""

    def __init__(self, window_size: int = 10, stride: int = 1) -> None:
        """Create a sliding window generator."""
        self.window_size = window_size
        self.stride = stride

    def transform(self, x: np.ndarray) -> np.ndarray:
        """Convert a 2D feature matrix into 3D windows."""
        if x.ndim != 2:
            raise ValueError("input must be a 2D matrix")
        if len(x) < self.window_size:
            pad = np.repeat(x[:1], self.window_size - len(x), axis=0)
            x = np.vstack([pad, x])
        windows = []
        for start in range(0, len(x) - self.window_size + 1, self.stride):
            windows.append(x[start : start + self.window_size])
        return np.asarray(windows, dtype=float)
