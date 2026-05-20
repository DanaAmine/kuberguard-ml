"""Resource monitor for CPU, memory, I/O, and network metrics."""

from __future__ import annotations

import time
from dataclasses import dataclass, asdict
from typing import Dict

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None


@dataclass
class ResourceSnapshot:
    """Point-in-time pod or host resource snapshot."""

    timestamp: float
    cpu_percent: float
    memory_percent: float
    disk_write_bytes: int
    network_bytes_sent: int
    network_bytes_recv: int
    process_count: int
    io_wait_percent: float
    swap_percent: float

    def to_dict(self) -> Dict[str, object]:
        """Return the snapshot as a serializable dictionary."""
        return asdict(self)


class ResourceMonitor:
    """Read resource metrics from psutil or a Prometheus-compatible source."""

    def snapshot(self) -> ResourceSnapshot:
        """Return the current resource snapshot."""
        if psutil is None:
            return ResourceSnapshot(time.time(), 0.0, 0.0, 0, 0, 0, 0, 0.0, 0.0)
        disk = psutil.disk_io_counters()
        net = psutil.net_io_counters()
        cpu_times = psutil.cpu_times_percent(interval=0.1)
        return ResourceSnapshot(
            timestamp=time.time(),
            cpu_percent=float(psutil.cpu_percent(interval=0.1)),
            memory_percent=float(psutil.virtual_memory().percent),
            disk_write_bytes=int(getattr(disk, "write_bytes", 0)),
            network_bytes_sent=int(getattr(net, "bytes_sent", 0)),
            network_bytes_recv=int(getattr(net, "bytes_recv", 0)),
            process_count=len(psutil.pids()),
            io_wait_percent=float(getattr(cpu_times, "iowait", 0.0)),
            swap_percent=float(psutil.swap_memory().percent),
        )


def main() -> None:
    """Print one resource snapshot."""
    print(ResourceMonitor().snapshot().to_dict())


if __name__ == "__main__":
    main()
