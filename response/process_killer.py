"""Kubernetes exec response action for killing malicious processes."""

from __future__ import annotations

from typing import Dict

try:
    from kubernetes import client, config
    from kubernetes.stream import stream
except ImportError:  # pragma: no cover
    client = None
    config = None
    stream = None


class ProcessKiller:
    """Execute a constrained kill command inside a pod."""

    def __init__(self, dry_run: bool = True) -> None:
        """Initialize Kubernetes CoreV1 API access."""
        self.dry_run = dry_run or client is None
        self.api = None
        if not self.dry_run and config is not None:
            config.load_incluster_config()
            self.api = client.CoreV1Api()

    def kill(self, pod_name: str, namespace: str, pid: int) -> Dict[str, object]:
        """Kill a process inside a pod by PID."""
        command = ["/bin/sh", "-c", f"kill -TERM {int(pid)}"]
        if self.dry_run or self.api is None or stream is None:
            return {"pod_name": pod_name, "namespace": namespace, "pid": int(pid), "dryRun": True}
        output = stream(
            self.api.connect_get_namespaced_pod_exec,
            pod_name,
            namespace,
            command=command,
            stderr=True,
            stdin=False,
            stdout=True,
            tty=False,
        )
        return {"pod_name": pod_name, "namespace": namespace, "pid": int(pid), "output": output}
