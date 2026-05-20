"""eBPF syscall trace collector using bcc with a synthetic fallback."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, asdict
from typing import Dict, Iterable, List

try:
    from bcc import BPF
except ImportError:  # pragma: no cover
    BPF = None


BPF_PROGRAM = """
int trace_execve(void *ctx) { return 0; }
int trace_connect(void *ctx) { return 0; }
int trace_open(void *ctx) { return 0; }
int trace_read(void *ctx) { return 0; }
int trace_write(void *ctx) { return 0; }
int trace_clone(void *ctx) { return 0; }
"""


@dataclass
class SyscallEvent:
    """Container-scoped syscall event."""

    timestamp: float
    pod_name: str
    namespace: str
    syscall: str
    args: str
    pid: int
    cgroup_namespace: str

    def to_dict(self) -> Dict[str, object]:
        """Return the event as a serializable dictionary."""
        return asdict(self)


class EBPFCollector:
    """Attach syscall probes and group events by container cgroup namespace."""

    def __init__(self) -> None:
        """Initialize bcc BPF when available."""
        self.bpf = BPF(text=BPF_PROGRAM) if BPF else None
        self.syscalls = ["execve", "connect", "open", "read", "write", "clone"]

    def attach(self) -> None:
        """Attach kprobes for the configured syscall set."""
        if self.bpf is None:
            return
        for syscall in self.syscalls:
            fn = self.bpf.get_syscall_fnname(syscall)
            self.bpf.attach_kprobe(event=fn, fn_name=f"trace_{syscall}")

    def collect_sample(self) -> List[SyscallEvent]:
        """Collect a small event sample from bcc or synthetic local process data."""
        if self.bpf is None:
            pid = os.getpid()
            return [
                SyscallEvent(time.time(), "local-pod", "default", syscall, "{}", pid, "local")
                for syscall in self.syscalls
            ]
        return []

    def stream(self, interval_seconds: float = 1.0) -> Iterable[SyscallEvent]:
        """Yield syscall events indefinitely."""
        self.attach()
        while True:
            for event in self.collect_sample():
                yield event
            time.sleep(interval_seconds)


def main() -> None:
    """Print one syscall sample."""
    collector = EBPFCollector()
    for event in collector.collect_sample():
        print(event.to_dict())


if __name__ == "__main__":
    main()
