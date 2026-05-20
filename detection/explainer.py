"""Explanation generation for KubeGuard-ML alerts."""

from __future__ import annotations

from typing import Dict, Iterable, List

import numpy as np

try:
    import shap
except ImportError:  # pragma: no cover
    shap = None


class ExplanationGenerator:
    """Generate SHAP-style feature explanations for anomaly scores."""

    def __init__(self, feature_names: Iterable[str]) -> None:
        """Create an explainer with stable feature names."""
        self.feature_names = list(feature_names)

    def explain(self, feature_vector: np.ndarray, baseline: np.ndarray, top_k: int = 5) -> List[Dict[str, float]]:
        """Return the top contributing feature deviations."""
        contributions = np.abs(feature_vector - baseline)
        order = np.argsort(contributions)[::-1][:top_k]
        return [
            {"feature": self.feature_names[int(i)], "contribution": float(contributions[int(i)])}
            for i in order
        ]
