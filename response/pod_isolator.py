"""Kubernetes NetworkPolicy response action for pod isolation."""

from __future__ import annotations

from typing import Dict

try:
    from kubernetes import client, config
except ImportError:  # pragma: no cover
    client = None
    config = None


class PodIsolator:
    """Apply deny-all NetworkPolicy objects to isolate suspicious pods."""

    def __init__(self, dry_run: bool = True) -> None:
        """Initialize the Kubernetes networking API client."""
        self.dry_run = dry_run or client is None
        self.api = None
        if not self.dry_run and config is not None:
            config.load_incluster_config()
            self.api = client.NetworkingV1Api()

    def build_policy(self, pod_name: str, namespace: str) -> Dict[str, object]:
        """Build a least-disruptive deny-all NetworkPolicy for one pod."""
        return {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": f"kuberguard-isolate-{pod_name}", "namespace": namespace},
            "spec": {
                "podSelector": {"matchLabels": {"kuberguard.io/pod-name": pod_name}},
                "policyTypes": ["Ingress", "Egress"],
            },
        }

    def isolate(self, pod_name: str, namespace: str = "default") -> Dict[str, object]:
        """Apply or return an isolation NetworkPolicy."""
        policy = self.build_policy(pod_name, namespace)
        if self.dry_run or self.api is None:
            policy["dryRun"] = True
            return policy
        return self.api.create_namespaced_network_policy(namespace=namespace, body=policy).to_dict()
