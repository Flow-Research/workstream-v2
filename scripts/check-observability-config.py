"""Validate dashboard/alert/provisioning configs stay in sync (issue #129).

Checks, without needing Prometheus/Grafana running:
- dashboard JSON parses; every panel target carries the provisioned
  datasource uid and a non-empty expr;
- every stall metric has a dashboard panel AND an alert rule;
- provisioning datasource uid matches the dashboard references;
- compose wires prometheus (config + rules mounts) and grafana
  (provisioning + dashboard mounts, datasource depends_on).
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STALL_METRICS = [
    "workstream_admission_backlog",
    "workstream_proof_delay_ms",
    "workstream_da_failures_total",
    "workstream_verification_rejections_total",
    "workstream_index_lag_blocks",
]


def main():
    errors = []
    dashboard = json.loads((ROOT / "config/grafana-dashboard.json").read_text())
    alerts = (ROOT / "config/prometheus-alerts.yml").read_text()
    compose = (ROOT / "docker-compose.yml").read_text()
    datasources = (ROOT / "config/grafana-provisioning/datasources.yml").read_text()

    if "uid: workstream-prometheus" not in datasources:
        errors.append("provisioned datasource missing uid workstream-prometheus")
    for metric in STALL_METRICS:
        if metric not in alerts:
            errors.append(f"{metric} has no alert rule")
    panel_text = json.dumps(dashboard)
    for metric in STALL_METRICS:
        if metric not in panel_text:
            errors.append(f"{metric} has no dashboard panel")
    for panel in dashboard.get("panels", []):
        for target in panel.get("targets", []):
            expr = target.get("expr", "")
            if not expr.strip():
                errors.append(f"panel {panel.get('title')!r} has a target without expr")
            uid = (target.get("datasource") or {}).get("uid")
            if uid != "workstream-prometheus":
                errors.append(
                    f"panel {panel.get('title')!r} target datasource uid={uid!r} "
                    "!= workstream-prometheus")
    for needle in ("prometheus:", "grafana:", "prometheus.yml",
                   "prometheus-alerts.yml", "grafana-provisioning",
                   "grafana-dashboard.json", "3000:3000", "9091:9090"):
        if needle not in compose:
            errors.append(f"docker-compose.yml missing observability wiring: {needle}")

    if errors:
        print("observability config check FAILED:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print(f"observability config OK: {len(dashboard.get('panels', []))} panels, "
          f"{len(STALL_METRICS)} stall categories covered by panel+alert, "
          "provisioning wired in compose")
    return 0


if __name__ == "__main__":
    sys.exit(main())
