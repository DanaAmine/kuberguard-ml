"""Kubernetes API server audit log collector for KubeGuard-ML."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Iterator, Optional

try:
    import redis
except ImportError:  # pragma: no cover
    redis = None


SECURITY_VERBS = {"create", "update", "patch", "delete", "get", "list"}
SECURITY_RESOURCES = {
    "pods/exec",
    "pods/portforward",
    "secrets",
    "roles",
    "rolebindings",
    "clusterroles",
    "clusterrolebindings",
}


@dataclass
class AuditEvent:
    """Normalized Kubernetes audit event."""

    timestamp: float
    verb: str
    resource: str
    namespace: str
    user: str
    source_ip: str
    response_code: int
    user_agent: str

    def to_stream_record(self) -> Dict[str, str]:
        """Return a Redis stream compatible mapping."""
        return {
            "timestamp": str(self.timestamp),
            "verb": self.verb,
            "resource": self.resource,
            "namespace": self.namespace,
            "user": self.user,
            "source_ip": self.source_ip,
            "response_code": str(self.response_code),
            "user_agent": self.user_agent,
        }


class AuditLogCollector:
    """Parse Kubernetes audit logs and publish security-relevant events."""

    def __init__(
        self,
        audit_log_path: str = "/var/log/kubernetes/audit.log",
        redis_url: str = "redis://localhost:6379/0",
        stream_name: str = "kuberguard:audit",
    ) -> None:
        """Create a collector for an audit log path and Redis stream."""
        self.audit_log_path = Path(audit_log_path)
        self.stream_name = stream_name
        self.redis_client = redis.Redis.from_url(redis_url, decode_responses=True) if redis else None

    def parse_event(self, raw: str) -> Optional[AuditEvent]:
        """Parse one JSON audit log line into an AuditEvent."""
        try:
            event = json.loads(raw)
        except json.JSONDecodeError:
            return None
        obj_ref = event.get("objectRef", {}) or {}
        resource = obj_ref.get("resource", "")
        subresource = obj_ref.get("subresource")
        if subresource:
            resource = f"{resource}/{subresource}"
        source_ips = event.get("sourceIPs") or [""]
        response = event.get("responseStatus", {}) or {}
        ts = event.get("requestReceivedTimestamp") or event.get("stageTimestamp")
        return AuditEvent(
            timestamp=self._parse_timestamp(ts),
            verb=str(event.get("verb", "")).lower(),
            resource=resource,
            namespace=obj_ref.get("namespace", "cluster"),
            user=(event.get("user", {}) or {}).get("username", "unknown"),
            source_ip=source_ips[0],
            response_code=int(response.get("code", 0) or 0),
            user_agent=event.get("userAgent", ""),
        )

    def is_security_relevant(self, event: AuditEvent) -> bool:
        """Return True when an audit event is relevant to security detection."""
        return event.verb in SECURITY_VERBS and event.resource in SECURITY_RESOURCES

    def iter_events(self) -> Iterator[AuditEvent]:
        """Yield normalized events from an existing audit log file."""
        if not self.audit_log_path.exists():
            return
        with self.audit_log_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                event = self.parse_event(line)
                if event and self.is_security_relevant(event):
                    yield event

    def publish(self, event: AuditEvent) -> str:
        """Publish an event to Redis or return a local dry-run identifier."""
        record = event.to_stream_record()
        if self.redis_client is None:
            return f"dry-run:{record['timestamp']}"
        return str(self.redis_client.xadd(self.stream_name, record))

    def collect_once(self) -> int:
        """Collect all currently available audit events once."""
        count = 0
        for event in self.iter_events():
            self.publish(event)
            count += 1
        return count

    def follow(self, poll_seconds: float = 1.0) -> Iterable[AuditEvent]:
        """Continuously follow the audit log and publish new events."""
        while True:
            for event in self.iter_events():
                self.publish(event)
                yield event
            time.sleep(poll_seconds)

    @staticmethod
    def _parse_timestamp(value: Optional[str]) -> float:
        """Parse an RFC3339 timestamp into epoch seconds."""
        if not value:
            return time.time()
        try:
            from datetime import datetime

            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return time.time()


def main() -> None:
    """Run a one-shot audit collection pass."""
    collector = AuditLogCollector()
    print(f"published_events={collector.collect_once()}")


if __name__ == "__main__":
    main()
