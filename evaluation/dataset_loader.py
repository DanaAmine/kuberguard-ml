"""Dataset loader for CICIDS2017-inspired and synthetic Kubernetes attacks."""

from __future__ import annotations

from typing import Dict, Tuple

import numpy as np


ATTACK_TYPES = [
    "port_scan",
    "privilege_escalation",
    "crypto_mining",
    "data_exfiltration",
    "container_escape",
    "lateral_movement",
    "dos",
    "supply_chain",
]


class DatasetLoader:
    """Load or synthesize evaluation data for KubeGuard-ML."""

    def __init__(self, random_state: int = 42) -> None:
        """Create a deterministic dataset loader."""
        self.rng = np.random.default_rng(random_state)

    def load(self, n_normal: int = 500, n_attack_per_type: int = 50) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return feature matrix, binary labels, and attack type labels."""
        normal = self.rng.normal(0.0, 0.35, size=(n_normal, 42))
        xs = [normal]
        ys = [np.zeros(n_normal, dtype=int)]
        types = [np.array(["normal"] * n_normal, dtype=object)]
        for idx, attack in enumerate(ATTACK_TYPES):
            data = self.rng.normal(0.0, 0.35, size=(n_attack_per_type, 42))
            start = (idx * 5) % 32
            data[:, start : start + 10] += self.rng.uniform(1.8, 3.2)
            data[:, 0] += 0.5 + idx * 0.1
            xs.append(data)
            ys.append(np.ones(n_attack_per_type, dtype=int))
            types.append(np.array([attack] * n_attack_per_type, dtype=object))
        return np.vstack(xs), np.concatenate(ys), np.concatenate(types)
