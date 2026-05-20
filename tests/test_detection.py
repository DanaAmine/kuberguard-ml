"""Detection tests for KubeGuard-ML."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "detection"))

from anomaly_scorer import AnomalyScorer


def test_severity_mapping() -> None:
    """Verify anomaly score severity mapping."""
    scorer = AnomalyScorer()
    assert scorer.severity(0.1) == "NORMAL"
    assert scorer.severity(0.4) == "LOW"
    assert scorer.severity(0.6) == "MEDIUM"
    assert scorer.severity(0.8) == "HIGH"
    assert scorer.severity(0.95) == "CRITICAL"
