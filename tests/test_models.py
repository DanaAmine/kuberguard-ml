"""Model tests for KubeGuard-ML."""

import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "models"))

from autoencoder import reconstruction_error, split_feature_branches
from ensemble import WeightedEnsemble


def test_feature_branch_split() -> None:
    """Verify DBTA branch split dimensions."""
    x = np.zeros((2, 10, 42))
    behavioral, network = split_feature_branches(x)
    assert behavioral.shape[-1] == 22
    assert network.shape[-1] == 20


def test_ensemble_score_bounds() -> None:
    """Verify ensemble scores are clipped to [0, 1]."""
    score = WeightedEnsemble().score(np.array([0.2, 2.0]), np.array([0.1, 0.9]))
    assert np.all(score >= 0)
    assert np.all(score <= 1)


def test_reconstruction_error_shape() -> None:
    """Verify reconstruction error returns one score per sample."""
    x = np.ones((3, 4, 42))
    y = np.zeros((3, 4, 42))
    assert reconstruction_error(x, y).shape == (3,)
