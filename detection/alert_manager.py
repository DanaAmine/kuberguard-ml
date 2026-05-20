"""Alert manager for severity classification and routing."""

from __future__ import annotations

import time
from dataclasses import dataclass, asdict
from typing import Dict, List


@dataclass
class Alert:
    """Structured security alert."""

    timestamp: float
    pod_name: str
    namespace: str
    score: float
    severity: str
    explanation: List[Dict[str, float]]

    def to_dict(self) -> Dict[str, object]:
        """Return the alert as a serializable dictionary."""
        return asdict(self)


class AlertManager:
    """Create and store anomaly alerts."""

    def __init__(self) -> None:
        """Initialize an in-memory alert store."""
        self.alerts: List[Alert] = []

    def create_alert(
        self,
        pod_name: str,
        namespace: str,
        score: float,
        severity: str,
        explanation: List[Dict[str, float]],
    ) -> Alert:
        """Create and retain a structured alert."""
        alert = Alert(time.time(), pod_name, namespace, score, severity, explanation)
        self.alerts.append(alert)
        return alert
