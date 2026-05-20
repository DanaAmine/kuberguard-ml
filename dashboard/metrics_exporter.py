"""Prometheus metrics exporter for KubeGuard-ML evaluation results."""

from __future__ import annotations

import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


RESULTS_PATH = Path(__file__).resolve().parents[1] / "results" / "evaluation_results.json"
HOST = "0.0.0.0"
PORT = 8080


def _metric_name(name: str) -> str:
    return name.replace("-", "_").replace(" ", "_").lower()


def _load_results() -> dict[str, Any]:
    if not RESULTS_PATH.exists():
        return {}
    with RESULTS_PATH.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _format_metrics(results: dict[str, Any]) -> str:
    lines = [
        "# HELP kuberguard_result_info KubeGuard-ML exported evaluation metadata.",
        "# TYPE kuberguard_result_info gauge",
    ]
    model = str(results.get("model", "unknown")).replace("\\", "\\\\").replace('"', '\\"')
    lines.append(f'kuberguard_result_info{{model="{model}"}} 1')

    overall = results.get("overall", {})
    for key, value in overall.items():
        if isinstance(value, (int, float)):
            metric = f"kuberguard_{_metric_name(key)}"
            lines.append(f"# TYPE {metric} gauge")
            lines.append(f"{metric} {value}")

    per_attack = results.get("per_attack_type", {})
    for attack, metrics in per_attack.items():
        attack_label = str(attack).replace("\\", "\\\\").replace('"', '\\"')
        for key, value in metrics.items():
            if isinstance(value, (int, float)):
                metric = f"kuberguard_attack_{_metric_name(key)}"
                lines.append(f"# TYPE {metric} gauge")
                lines.append(f'{metric}{{attack_type="{attack_label}"}} {value}')

    f1_score = float(overall.get("f1_score", 0.0))
    anomaly_score = max(0.0, min(1.0, 1.0 - f1_score))
    lines.extend(
        [
            "# TYPE kuberguard_anomaly_score gauge",
            f'kuberguard_anomaly_score{{namespace="evaluation",pod="dbta-benchmark"}} {anomaly_score}',
            "# TYPE kuberguard_alert_total gauge",
            f'kuberguard_alert_total{{severity="normal"}} {int(f1_score >= 0.9)}',
            f'kuberguard_alert_total{{severity="high"}} {int(f1_score < 0.9)}',
        ]
    )

    for attack, metrics in per_attack.items():
        attack_label = str(attack).replace("\\", "\\\\").replace('"', '\\"')
        error = max(0.0, min(1.0, 1.0 - float(metrics.get("f1_score", 0.0))))
        lines.append(f'kuberguard_feature_error{{feature="{attack_label}"}} {error}')

    lines.append(f"kuberguard_results_last_loaded_seconds {int(time.time())}")
    return "\n".join(lines) + "\n"


class MetricsHandler(BaseHTTPRequestHandler):
    """Serve Prometheus metrics from the latest results JSON."""

    def do_GET(self) -> None:
        if self.path not in {"/", "/metrics"}:
            self.send_response(404)
            self.end_headers()
            return
        body = _format_metrics(_load_results()).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), MetricsHandler)
    print(f"KubeGuard-ML metrics exporter serving {RESULTS_PATH} on :{PORT}/metrics", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
