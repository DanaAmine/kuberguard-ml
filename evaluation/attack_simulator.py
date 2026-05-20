"""Synthetic in-cluster attack simulator for eight Kubernetes attack types."""

from __future__ import annotations

from typing import Dict, List

from dataset_loader import ATTACK_TYPES


class AttackSimulator:
    """Generate safe dry-run attack scenario descriptions."""

    def scenarios(self) -> List[Dict[str, str]]:
        """Return the supported attack simulations."""
        return [
            {
                "attack_type": attack,
                "namespace": "kuberguard-lab",
                "mode": "dry-run",
                "description": f"synthetic {attack.replace('_', ' ')} telemetry injection",
            }
            for attack in ATTACK_TYPES
        ]
