"""Collector tests for KubeGuard-ML."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "collector"))

from audit_log_collector import AuditLogCollector


def test_audit_parser_security_event() -> None:
    """Verify audit parser recognizes pod exec events."""
    raw = (
        '{"verb":"create","objectRef":{"resource":"pods","subresource":"exec",'
        '"namespace":"default"},"user":{"username":"alice"},"sourceIPs":["10.0.0.1"],'
        '"responseStatus":{"code":201},"userAgent":"kubectl"}'
    )
    collector = AuditLogCollector()
    event = collector.parse_event(raw)
    assert event is not None
    assert event.resource == "pods/exec"
    assert collector.is_security_relevant(event)
