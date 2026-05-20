"""Security feature extraction for KubeGuard-ML."""

from __future__ import annotations

import math
import statistics
from typing import Dict, Iterable, List, Sequence

import numpy as np


FEATURE_NAMES: List[str] = [
    "syscall_frequency",
    "unique_syscall_count",
    "exec_rate",
    "file_open_rate",
    "network_connect_rate",
    "privilege_escalation_attempts",
    "secret_access_count",
    "rbac_change_rate",
    "lateral_movement_score",
    "exfiltration_score",
    "container_escape_attempts",
    "anomalous_user_agent",
    "request_rate_60s",
    "burst_score",
    "off_hours_activity",
    "weekday_pattern_deviation",
    "time_since_last_alert",
    "inter_arrival_mean",
    "inter_arrival_std",
    "periodicity_score",
    "request_spike_ratio",
    "idle_time_ratio",
    "unique_dest_ips",
    "unique_dest_ports",
    "bytes_sent_received_ratio",
    "dns_query_rate",
    "external_connection_ratio",
    "east_west_traffic_ratio",
    "connection_duration_mean",
    "failed_connection_rate",
    "new_connection_burst",
    "protocol_diversity",
    "cpu_usage_delta",
    "memory_growth_rate",
    "disk_write_rate",
    "network_bandwidth_spike",
    "process_count_delta",
    "file_descriptor_leak_score",
    "entropy_cpu_usage",
    "io_wait_ratio",
    "swap_usage_delta",
    "oom_kill_rate",
]


class FeatureExtractor:
    """Extract exactly 42 Kubernetes security features."""

    def __init__(self) -> None:
        """Initialize the extractor and validate the feature contract."""
        if len(FEATURE_NAMES) != 42:
            raise ValueError("KubeGuard-ML requires exactly 42 features")

    def extract(self, events: Dict[str, Sequence[Dict[str, object]]]) -> np.ndarray:
        """Extract a 42-element feature vector from event groups."""
        syscalls = list(events.get("syscalls", []))
        audit = list(events.get("audit", []))
        flows = list(events.get("flows", []))
        resources = list(events.get("resources", []))
        behavioral = self._behavioral(syscalls, audit, flows)
        temporal = self._temporal(audit + syscalls)
        network = self._network(flows)
        resource = self._resource(resources)
        vector = np.array(behavioral + temporal + network + resource, dtype=float)
        if vector.shape[0] != 42:
            raise ValueError(f"expected 42 features, got {vector.shape[0]}")
        return np.nan_to_num(vector, nan=0.0, posinf=1e6, neginf=0.0)

    def feature_dict(self, vector: Iterable[float]) -> Dict[str, float]:
        """Map a feature vector to named values."""
        values = list(vector)
        if len(values) != 42:
            raise ValueError("feature vector must contain exactly 42 values")
        return dict(zip(FEATURE_NAMES, [float(v) for v in values]))

    def _behavioral(
        self,
        syscalls: Sequence[Dict[str, object]],
        audit: Sequence[Dict[str, object]],
        flows: Sequence[Dict[str, object]],
    ) -> List[float]:
        """Extract 12 behavioral security features."""
        syscall_names = [str(e.get("syscall", "")) for e in syscalls]
        audit_resources = [str(e.get("resource", "")) for e in audit]
        audit_verbs = [str(e.get("verb", "")) for e in audit]
        total = max(len(syscalls), 1)
        bytes_sent = sum(float(f.get("bytes_sent", 0)) for f in flows)
        bytes_recv = sum(float(f.get("bytes_received", 0)) for f in flows)
        return [
            len(syscalls),
            len(set(syscall_names)),
            syscall_names.count("execve") / total,
            syscall_names.count("open") / total,
            syscall_names.count("connect") / total,
            sum(1 for e in audit if "impersonate" in str(e.get("user_agent", "")).lower()),
            audit_resources.count("secrets"),
            sum(1 for r in audit_resources if "role" in r) / max(len(audit), 1),
            len({str(f.get("dest_ip", "")) for f in flows}) / 255.0,
            bytes_sent / max(bytes_recv, 1.0),
            sum(1 for e in syscalls if str(e.get("args", "")).find("/proc/1/root") >= 0),
            sum(1 for a in audit if "curl" in str(a.get("user_agent", "")).lower()),
        ]

    def _temporal(self, events: Sequence[Dict[str, object]]) -> List[float]:
        """Extract 10 temporal features over a 60-second window."""
        times = sorted(float(e.get("timestamp", 0.0)) for e in events)
        if len(times) < 2:
            gaps = [60.0]
        else:
            gaps = [b - a for a, b in zip(times, times[1:]) if b >= a]
        duration = max((times[-1] - times[0]) if times else 60.0, 1.0)
        mean_gap = statistics.fmean(gaps)
        std_gap = statistics.pstdev(gaps) if len(gaps) > 1 else 0.0
        hour = int((times[-1] if times else 0) // 3600 % 24)
        return [
            len(events) / 60.0,
            len(events) / duration,
            1.0 if hour < 6 or hour > 20 else 0.0,
            abs((int((times[-1] if times else 0) // 86400) % 7) - 2) / 6.0,
            3600.0,
            mean_gap,
            std_gap,
            1.0 / max(std_gap + 1.0, 1.0),
            len(events) / max(mean_gap, 1.0),
            sum(1 for g in gaps if g > 30.0) / max(len(gaps), 1),
        ]

    def _network(self, flows: Sequence[Dict[str, object]]) -> List[float]:
        """Extract 10 network features."""
        total = max(len(flows), 1)
        sent = sum(float(f.get("bytes_sent", 0)) for f in flows)
        recv = sum(float(f.get("bytes_received", 0)) for f in flows)
        durations = [float(f.get("duration_ms", 0)) for f in flows]
        protocols = {str(f.get("protocol", "")) for f in flows}
        external = sum(1 for f in flows if not str(f.get("dest_ip", "")).startswith(("10.", "172.16.", "192.168.")))
        return [
            len({str(f.get("dest_ip", "")) for f in flows}),
            len({int(f.get("dest_port", 0)) for f in flows}),
            sent / max(recv, 1.0),
            sum(1 for f in flows if int(f.get("dest_port", 0)) == 53) / total,
            external / total,
            1.0 - external / total,
            statistics.fmean(durations) if durations else 0.0,
            sum(1 for f in flows if not bool(f.get("success", True))) / total,
            total / 60.0,
            len(protocols),
        ]

    def _resource(self, resources: Sequence[Dict[str, object]]) -> List[float]:
        """Extract 10 resource features."""
        if not resources:
            return [0.0] * 10
        first, last = resources[0], resources[-1]
        cpus = [float(r.get("cpu_percent", 0.0)) for r in resources]
        entropy = self._entropy(cpus)
        return [
            float(last.get("cpu_percent", 0)) - float(first.get("cpu_percent", 0)),
            float(last.get("memory_percent", 0)) - float(first.get("memory_percent", 0)),
            float(last.get("disk_write_bytes", 0)) - float(first.get("disk_write_bytes", 0)),
            float(last.get("network_bytes_sent", 0)) - float(first.get("network_bytes_sent", 0)),
            float(last.get("process_count", 0)) - float(first.get("process_count", 0)),
            max(float(last.get("process_count", 0)) - 500.0, 0.0) / 500.0,
            entropy,
            float(last.get("io_wait_percent", 0)) / 100.0,
            float(last.get("swap_percent", 0)) - float(first.get("swap_percent", 0)),
            float(last.get("oom_kill_rate", 0.0)),
        ]

    @staticmethod
    def _entropy(values: Sequence[float]) -> float:
        """Compute entropy for a sequence of resource values."""
        total = sum(abs(v) for v in values)
        if total <= 0:
            return 0.0
        probs = [abs(v) / total for v in values if v]
        return -sum(p * math.log2(p) for p in probs)
