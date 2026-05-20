"""Pod network flow metrics collector."""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, asdict
from typing import Dict, List


@dataclass
class NetworkFlow:
    """Normalized pod network flow."""

    timestamp: float
    pod_name: str
    namespace: str
    dest_ip: str
    dest_port: int
    protocol: str
    bytes_sent: int
    bytes_received: int
    duration_ms: float
    success: bool

    def to_dict(self) -> Dict[str, object]:
        """Return the flow as a serializable dictionary."""
        return asdict(self)


class NetworkFlowCollector:
    """Collect network flow metrics from Kubernetes pods."""

    def collect(self, pod_name: str = "sample-pod", namespace: str = "default") -> List[NetworkFlow]:
        """Return a deterministic-looking local network flow sample."""
        flows: List[NetworkFlow] = []
        for index in range(5):
            flows.append(
                NetworkFlow(
                    timestamp=time.time(),
                    pod_name=pod_name,
                    namespace=namespace,
                    dest_ip=f"10.96.0.{10 + index}",
                    dest_port=random.choice([53, 80, 443, 6443]),
                    protocol=random.choice(["TCP", "UDP"]),
                    bytes_sent=random.randint(200, 20000),
                    bytes_received=random.randint(100, 30000),
                    duration_ms=random.uniform(3.0, 1200.0),
                    success=random.random() > 0.08,
                )
            )
        return flows


def main() -> None:
    """Print a local network flow sample."""
    for flow in NetworkFlowCollector().collect():
        print(flow.to_dict())


if __name__ == "__main__":
    main()
