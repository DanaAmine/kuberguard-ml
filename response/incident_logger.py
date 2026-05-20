"""Structured JSON incident logging."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict


class IncidentLogger:
    """Append structured incident reports to JSON Lines."""

    def __init__(self, output_path: str = "results/incidents.jsonl") -> None:
        """Create an incident logger."""
        self.output_path = Path(output_path)
        self.output_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, incident: Dict[str, object]) -> Path:
        """Append an incident dictionary to disk."""
        with self.output_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(incident, sort_keys=True) + "\n")
        return self.output_path
