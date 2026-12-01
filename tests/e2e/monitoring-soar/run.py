"""Module 03: verify real CS2 monitoring and available SOAR evidence."""
import hashlib
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.auth import EvidenceError
from common.validation import Management, Mismatch, Missing, ROOT, aws_hosts, execute, step, wait_for

MON = (
    ("Infrastructure discovery", "Live CS2 Monitoring and SOAR instances and services are reachable."),
    ("Windows Alloy", "The bound Windows guest has a running Alloy service and the deployed configuration matches."),
    ("Linux Alloy", "The bound Linux guest has a running Alloy service and the deployed configuration matches."),
    ("Windows metrics", "Fresh Windows metrics match the validated guest hostname."),
    ("Linux metrics", "Fresh Linux metrics match the configured Ansible inventory label."),
    ("Windows logs", "A validation event from the Windows guest reaches Loki."),
    ("Linux logs", "A validation event from the Linux guest reaches Loki."),
    ("Grafana visualization", "Provisioned data sources return guest data and the dashboard renders."),
)
SOAR = (
    ("Controlled event", "A dedicated benign event traverses the actual monitoring entry."),
    ("Alert detection", "The alert has a unique correlation to the test event."),
    ("Alert delivery", "The corresponding alert reaches Shuffle."),
    ("Workflow execution", "A verified execution ID and action results match the alert."),
    ("Notification", "Notification action and provider acceptance are verified separately from receipt."),
    ("Incident recording", "An incident record is linked to the same event."),
    ("Monitoring and SOAR assessment", "All required observations and correlated checks pass."),
)
CASES = [(f"TC-{prefix}-{i:02}", name, expected) for prefix, rows in (("MON", MON), ("SOAR", SOAR))
         for i, (name, expected) in enumerate(rows, 1)]
FILES = ("vm-status.json", "infrastructure.json", "alloy.json", "metrics.json", "loki.json", "grafana.json",
         "alerts.json", "shuffle.json", "notifications.json", "incidents.json", "timeline.json")


def prom(mgmt, expression, path="/api/v1/query"):
    payload = mgmt.http("monitoring", 9090 if path == "/api/v1/query" else 3000, path, {"query": expression})
    if payload.get("status") != "success" or payload.get("data", {}).get("resultType") != "vector":
        raise Missing("Metrics API did not return a successful vector.")
    return payload["data"]["result"]


def expected_alloy_digests(role):
    directory = ROOT / "monitoring/alloy" / role
    if role == "windows":
        candidates = [(directory / "config.alloy").read_text(encoding="utf-8")]
    else:
        template = (directory / "config.alloy.j2").read_text(encoding="utf-8")
        candidates = [template.replace("{{ inventory_hostname }}", "linux-vm")
                      .replace("{{ cs2_monitoring_target }}", target)
                      for target in ("10.72.10.10", "monitoring.cs2.internal")]
    return {hashlib.sha256(text.replace("\n", ending).encode("utf-8")).hexdigest()
            for text in candidates for ending in ("\n", "\r\n")}


def fresh_metrics(mgmt, run, role, hostname, grafana=False):
    family = {"windows": "windows_cpu_time_total", "linux": "node_cpu_seconds_total"}[role]
    query = f'max(timestamp({family}{{job="cs2_alloy",instance={json.dumps(hostname)}}}))'
    path = "/api/datasources/proxy/uid/cs2-prom/api/v1/query" if grafana else "/api/v1/query"

    def observed():
        rows = prom(mgmt, query, path)
        if len(rows) == 1:
            sample = float(rows[0]["value"][1])
            age = time.time() - sample
            if -5 <= age <= 120:
                return {"role": role, "metric": family, "instance": hostname,
                        "sample_epoch": sample, "sample_age_seconds": round(age)}
        return None

    return wait_for(observed, 0 if grafana else 65, run)


def recent_logs(mgmt, run, role, host):
    label = {"windows": "windows_security", "linux": "linux_ssh"}[role]
    query = {"query": f'{{source="{label}",host={json.dumps(host)}}}',
             "start": str(int((time.time() - 300) * 1_000_000_000)), "limit": "10", "direction": "backward"}
    reply = mgmt.http("monitoring", 3100, "/loki/api/v1/query_range", query)
    if reply.get("status") != "success":
        raise Missing("Loki result was unavailable.")
    records = [{"role": role, "source": label, "host": host, "timestamp_ns": value[0]}
               for stream in reply["data"].get("result", [])
               if stream.get("stream", {}).get("host") == host and stream.get("stream", {}).get("source") == label
               for value in stream.get("values", []) if re.fullmatch(r"[0-9]+", value[0])]
    old = run.evidence["loki.json"]["records"]
    run.save("loki.json", old + records, "Recent guest records only. No test-generated event was submitted.")
    raise Missing(f"Loki returned {len(records)} recent records for the verified guest. No run-correlated event was generated.")


def dashboards(mgmt, run, names):
    health = mgmt.http("monitoring", 3000, "/api/health")
    if health.get("database") != "ok":
        raise Mismatch("Grafana did not report a healthy database.")
    evidence = {"database": health["database"]}
    run.save("grafana.json", [evidence], "Health is independent of Grafana proxy and rendering.")
    for datasource, kind in (("cs2-prom", "prometheus"), ("cs2-loki", "loki")):
        source = mgmt.http("monitoring", 3000, f"/api/datasources/uid/{datasource}")
        if source.get("uid") != datasource or source.get("type") != kind:
            raise Mismatch(f"Live Grafana data source {datasource} does not match provisioning.")
    dashboard = json.loads((ROOT / "monitoring/grafana/dashboards/security.json").read_text(encoding="utf-8-sig"))
    uid = dashboard["uid"]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", uid):
        raise Missing("Dashboard UID is invalid.")
    actual = mgmt.http("monitoring", 3000, f"/api/dashboards/uid/{uid}")
    if not actual.get("dashboard", {}).get("panels"):
        raise Missing("The provisioned dashboard has no visible panel definitions.")
    if set(names) != {"linux", "windows"}:
        raise Missing("Both guest identities are required for live Grafana data queries.")
    evidence.update({"dashboard_uid": uid, "proxy_queries": [
        fresh_metrics(mgmt, run, role, hostname, grafana=True) for role, hostname in names.items()
    ]})
    run.save("grafana.json", [evidence], "Both query results were verified. Browser rendering is outside this CLI.")
    raise Missing("Live Grafana queries succeeded. Dashboard UI rendering was not observed.")


def collect(run, settings, guests, aws):
    if not aws:
        return
    hosts = aws_hosts(aws)
    run.save("infrastructure.json", [{role: {"id": host["InstanceId"], "private_ip": host["PrivateIpAddress"]}
                                    for role, host in hosts.items()}])
    if guests["management"]["state"].lower() != "running":
        raise Missing("The bound Management VM must be running to test private services.")
    mgmt = Management(settings)

    def endpoints():
        mgmt.http("monitoring", 9090, "/-/ready", decode=False)
        mgmt.http("monitoring", 3100, "/ready", decode=False)
        mgmt.http("soar", 3001, "/api/v1/checkusers", decode=False)
        return "Live AWS identities and private readiness endpoints were verified.", {"vpn_route_verified": True}

    step(run, 1, endpoints, "infrastructure.json")
    names = {}
    for index, role in ((2, "windows"), (3, "linux")):
        def verify_alloy():
            if guests[role]["state"].lower() != "running":
                raise Missing(f"The bound {role} guest must be running.")
            facts = mgmt.guest(role)
            if not facts["host"] or facts["system"] not in ({"Windows", "Win32NT"} if role == "windows" else {"Linux"}):
                raise Missing(f"The {role} guest hostname and operating system were not verified.")
            names[role] = facts["host"] if role == "windows" else "linux-vm"
            status = mgmt.guest(role, alloy=True)
            if status["status"] != ("Running" if role == "windows" else "active"):
                raise Mismatch(f"Alloy is not running on the {role} guest.")
            existing = run.evidence["alloy.json"]["records"]
            run.save("alloy.json", [*existing, {"role": role, **facts, **status}],
                     "Service status was observed independently of the configuration digest.")
            digest = mgmt.guest(role, alloy_config=True)
            if digest not in expected_alloy_digests(role):
                raise Mismatch(f"Deployed Alloy configuration on {role} differs from the repository configuration.")
            return f"Alloy is running and the configuration digest matches on {role}.", {
                "role": role, "configuration_sha256": digest}
        step(run, index, verify_alloy, "alloy.json")
    for index, role in ((4, "windows"), (5, "linux")):
        def verify_metrics():
            if role not in names:
                raise Missing("The corresponding guest identity was not verified.")
            evidence = fresh_metrics(mgmt, run, role, names[role])
            return "Prometheus contains a fresh sample with the required CS2 instance label.", evidence
        step(run, index, verify_metrics, "metrics.json")
    for index, role in ((6, "windows"), (7, "linux")):
        def verify_logs():
            if role not in names:
                raise Missing("The corresponding guest identity was not verified.")
            return recent_logs(mgmt, run, role, names[role])
        step(run, index, verify_logs, "loki.json")
    step(run, 8, lambda: dashboards(mgmt, run, names), "grafana.json")

    def operational_evidence(name, expression, reason):
        try:
            rows = prom(mgmt, expression)
        except (Missing, EvidenceError) as exc:
            run.save(name, [], str(exc))
        else:
            rows = [{"labels": {key: row.get("metric", {}).get(key) for key in ("status", "alertname", "alertstate")},
                     "sample": row.get("value")} for row in rows]
            run.save(name, rows, reason)

    operational_evidence("alerts.json", 'GRAFANA_ALERTS{route="shuffle"}', "Current alert observations are not linked to this run.")
    operational_evidence("shuffle.json", '{__name__=~"cs2_shuffle_execution_api_up|cs2_shuffle_recent_executions"}',
                         "Responder API integration observations and aggregate counts do not identify a run.")
    operational_evidence("incidents.json", "cs2_soar_incidents", "Aggregate responder counts do not identify an incident.")
    run.save("notifications.json", [], "No incident-specific SMTP acceptance or recipient evidence was obtained.")
    run.save("timeline.json", [{"step": row["id"], "status": row["status"], "duration_seconds": row["duration_seconds"],
                                "observed_utc": row.get("observed_utc")}
              for row in run.results], "Observed check sequence only. No uniquely correlated security event.")
    run.result(15, "NOT VERIFIED", "The deployed security filters lack an isolated run-correlated validation input.",
               time.monotonic())


if __name__ == "__main__":
    sys.exit(execute("monitoring-soar-e2e", "03 / Monitoring & SOAR Validation", CASES, FILES, collect))
