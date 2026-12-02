"""Module 03: verify real CS2 monitoring and available SOAR evidence."""
import hashlib
import http.client
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from uuid import UUID, uuid4
import webbrowser

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.auth import EvidenceError
from common.validation import CLIENT_IPS, Management, Mismatch, Missing, ROOT, aws_hosts, execute, step, wait_for

MON = (
    ("Infrastructure discovery", "Live CS2 Monitoring and SOAR instances and services are reachable."),
    ("Client 1 Alloy", "The bound Ubuntu guest has a running Alloy service and the deployed configuration matches."),
    ("Client 2 Alloy", "The bound Ubuntu guest has a running Alloy service and the deployed configuration matches."),
    ("Client 1 metrics", "Fresh Linux metrics match the configured Ansible inventory label."),
    ("Client 2 metrics", "Fresh Linux metrics match the configured Ansible inventory label."),
    ("Client 1 logs", "A validation event from Client 1 reaches Loki."),
    ("Client 2 logs", "A validation event from Client 2 reaches Loki."),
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
    grafana = path != "/api/v1/query"
    payload = mgmt.http("monitoring", 3000 if grafana else 9090, path, {"query": expression},
                        **({"authenticated": True} if grafana else {}))
    if payload.get("status") != "success" or payload.get("data", {}).get("resultType") != "vector":
        raise Missing("Metrics API did not return a successful vector.")
    return payload["data"]["result"]


def expected_alloy_digests(role):
    template = (ROOT / "monitoring/alloy/linux/config.alloy.j2").read_text(encoding="utf-8")
    candidates = [template.replace("{{ inventory_hostname }}", role).replace("{{ cs2_monitoring_target }}", target)
                  for target in ("10.72.10.10", "monitoring.cs2.internal")]
    return {hashlib.sha256(text.replace("\n", ending).encode("utf-8")).hexdigest()
            for text in candidates for ending in ("\n", "\r\n")}


def fresh_metrics(mgmt, run, role, hostname, grafana=False):
    family = "node_cpu_seconds_total"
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
    label = "linux_ssh"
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


def observe_dashboard(mgmt, run, uid):
    if not sys.stdin.isatty():
        raise Missing("Grafana UI observation requires an interactive run.")
    if mgmt.route("10.72.10.10").get("dev") != "wg0":
        raise Mismatch("The dashboard browser tunnel must use Management WireGuard.")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    split = mgmt.args.index("--")
    args = [*mgmt.args[:split], "-N", "-o", "ExitOnForwardFailure=yes",
            "-L", f"127.0.0.1:{port}:10.72.10.10:3000", *mgmt.args[split:]]
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as tunnel:
        try:
            def available():
                if tunnel.poll() is not None:
                    raise Missing("The pinned Management SSH dashboard tunnel could not start.")
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    conn.request("GET", "/api/health")
                    response = conn.getresponse()
                    return True if response.status == 200 and json.load(response).get("database") == "ok" else None
                except (OSError, ValueError):
                    return None
                finally:
                    conn.close()
            wait_for(available, 15, run)
            url = f"http://127.0.0.1:{port}/d/{uid}"
            webbrowser.open(url)
            print(f"Sign in to {url} and confirm the CS2 dashboard and its panels render.", flush=True)
            marker = f"RENDERED {run.run_id}"
            try:
                confirmed = input(f"Enter {marker} only after observing the rendered dashboard: ").strip()
            except EOFError as exc:
                raise Missing("No live dashboard observation was recorded.") from exc
            if confirmed != marker or tunnel.poll() is not None:
                raise Missing("Live dashboard rendering was not confirmed.")
            return {"observation": "operator confirmed actual browser rendering", "run_id": run.run_id}
        finally:
            if tunnel.poll() is None:
                tunnel.terminate()


def dashboards(mgmt, run, names, browser_observation=False):
    health = mgmt.http("monitoring", 3000, "/api/health")
    if health.get("database") != "ok":
        raise Mismatch("Grafana did not report a healthy database.")
    evidence = {"database": health["database"]}
    run.save("grafana.json", [evidence], "Health is independent of Grafana proxy and rendering.")
    for datasource, kind in (("cs2-prom", "prometheus"), ("cs2-loki", "loki")):
        source = mgmt.http("monitoring", 3000, f"/api/datasources/uid/{datasource}", authenticated=True)
        if source.get("uid") != datasource or source.get("type") != kind:
            raise Mismatch(f"Live Grafana data source {datasource} does not match provisioning.")
    dashboard = json.loads((ROOT / "monitoring/grafana/dashboards/security.json").read_text(encoding="utf-8-sig"))
    uid = dashboard["uid"]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", uid):
        raise Missing("Dashboard UID is invalid.")
    def provisioned_panels():
        try:
            actual = mgmt.http("monitoring", 3000, f"/api/dashboards/uid/{uid}", authenticated=True)
        except EvidenceError:
            return None
        return actual.get("dashboard", {}).get("panels") or None

    wait_for(provisioned_panels, 45, run)
    if names.keys() != CLIENT_IPS.keys():
        raise Missing("Both guest identities are required for live Grafana data queries.")
    evidence.update({"dashboard_uid": uid, "proxy_queries": [
        fresh_metrics(mgmt, run, role, hostname, grafana=True) for role, hostname in names.items()
    ]})
    run.save("grafana.json", [evidence], "Both query results were verified.")
    if not browser_observation:
        raise Missing("Live Grafana queries succeeded. Run with --observe-dashboard for live UI observation.")
    observation = observe_dashboard(mgmt, run, uid)
    return "Grafana data queries passed and browser rendering was observed.", {**evidence, **observation}


def validation_logs(mgmt, run, marker, count, started):
    query = {"query": f'{{source="linux_ssh",host={json.dumps(marker)}}} |= {json.dumps(marker)}',
             "start": str(int(started * 1_000_000_000)), "limit": "10", "direction": "forward"}

    def observe():
        reply = mgmt.http("monitoring", 3100, "/loki/api/v1/query_range", query)
        if reply.get("status") != "success":
            raise Missing("Loki did not return a successful controlled-event query.")
        expected = set(range(1, count + 1))
        observed = {}
        for stream in reply["data"].get("result", []):
            if stream.get("stream", {}).get("host") != marker:
                continue
            for timestamp, line in stream["values"]:
                match = re.fullmatch(rf"{marker} #([1-5]) (?:Failed password for cs2-validation|journal ingestion)", line)
                if match and timestamp.isdecimal():
                    observed[int(match[1])] = timestamp
        if observed.keys() == expected:
            return {"marker": marker, "timestamps_ns": observed}
        return None

    return wait_for(observe, 75, run)


def json_object(value):
    try:
        value = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def shuffle_execution(mgmt, workflow, marker, *, complete):
    payload = mgmt.http("soar", 3001, f"/api/v1/workflows/{workflow}/executions", {"top": 100}, authenticated=True)
    rows = payload if isinstance(payload, list) else payload.get("executions")
    if not isinstance(rows, list):
        raise Missing("Shuffle did not return execution records for the configured workflow.")
    for row in rows:
        if row.get("workflow_id") != workflow:
            continue
        argument = json_object(row.get("execution_argument"))
        alerts = argument.get("alerts", [])
        for alert in alerts:
            labels = alert.get("labels", {})
            if (labels.get("host"), labels.get("event_type"), labels.get("source"), labels.get("severity"),
                    alert.get("status")) != (marker, "ssh_failed_login", "linux_ssh", "high", "firing"):
                continue
            execution = str(UUID(row["execution_id"]))
            started = datetime.fromisoformat(alert["startsAt"].replace("Z", "+00:00"))
            if started.tzinfo is None:
                raise Mismatch("The linked Shuffle alert has no event timezone.")
            started = started.astimezone(timezone.utc).isoformat()
            incident = hashlib.sha256(f"ssh_failed_login|linux_ssh|{marker}|{started}".encode()).hexdigest()
            proof = {"execution_id": execution, "incident_id": incident, "marker": marker, "starts_at": started}
            if not complete:
                return proof
            if row.get("status") not in {"FINISHED", "SUCCESS"}:
                continue
            for result in row.get("results") or []:
                action = result.get("action", {})
                if action.get("label") != "Create incident and notify" or result.get("status") != "SUCCESS":
                    continue
                reply = json_object(result.get("result"))
                if str(reply.get("status")) == "200":
                    response = json_object(reply.get("body"))
                    status = response.get("incidents", {}).get(incident)
                    message_id = response.get("sns_message_ids", {}).get(incident)
                    if status == "sent" and message_id:
                        try:
                            message_id = str(UUID(message_id))
                        except (ValueError, TypeError, AttributeError) as exc:
                            raise Mismatch("The responder returned an invalid SNS MessageId.") from exc
                        return {**proof, "response_status": 200, "sns_message_id": message_id}
    return None


def verify_controlled_alert(run, mgmt, cfg, names):
    if (names.keys() != CLIENT_IPS.keys() or any(run.results[index]["status"] != "PASS" for index in (0, 1, 2))):
        raise Missing("Both live Alloy clients and private services are required before emitting a controlled event.")
    try:
        workflow_value = cfg.get("shuffle_workflow_id") or mgmt.execution(
            "python3 -c " + __import__("shlex").quote("from pathlib import Path; p=Path.home()/'.config/innovatech-cs2/shuffle.env'; print(next(line.split('=',1)[1].strip().strip(chr(39)+chr(34)) for line in p.read_text().splitlines() if line.startswith('SHUFFLE_WORKFLOW_ID=')))"))
        workflow = str(UUID(workflow_value))
    except (KeyError, ValueError, TypeError) as exc:
        raise Missing("Configure the authorized Shuffle workflow UUID before emitting a controlled alert.") from exc
    mgmt.http("soar", 3001, f"/api/v1/workflows/{workflow}", authenticated=True)
    mgmt.http("monitoring", 3000, "/api/datasources/uid/cs2-loki", authenticated=True)
    started = time.time()
    markers = {role: "cs2-validation-" + uuid4().hex for role in names}
    for case, role in enumerate(CLIENT_IPS, 6):
        marker = markers[role]
        count = 5 if case == 6 else 1
        for sequence in range(1, count + 1):
            mgmt.validation_log(role, marker, sequence, alert=case == 6)
        step(run, case, lambda: ("Loki returned the exact guest-generated journal events.",
                                 validation_logs(mgmt, run, marker, count, started)), "loki.json")

    marker = markers["client-1"]
    if run.results[5]["status"] == "PASS":
        run.result(9, "PASS", "Five distinct controlled journal events reached Loki.", time.monotonic())
    query = f'GRAFANA_ALERTS{{alertstate=~"firing|alerting",route="shuffle",event_type="ssh_failed_login",host={json.dumps(marker)}}}'
    def firing():
        samples = prom(mgmt, query)
        return {"marker": marker, "state": "firing"} if any(
            row.get("metric", {}).get("host") == marker and float(row["value"][1]) == 1 for row in samples
        ) else None
    step(run, 10, lambda: ("Grafana recorded the matching firing alert.", wait_for(firing, 105, run)), "alerts.json")
    step(run, 11, lambda: ("Shuffle received the same firing alert.", wait_for(
        lambda: shuffle_execution(mgmt, workflow, marker, complete=False), 105, run)), "shuffle.json")
    clock = time.monotonic()
    try:
        proof = wait_for(lambda: shuffle_execution(mgmt, workflow, marker, complete=True), 120, run)
    except Missing as exc:
        run.result(12, "NOT VERIFIED", str(exc), clock)
    else:
        run.save("shuffle.json", [*run.evidence["shuffle.json"]["records"], proof])
        run.save("notifications.json", [{"incident_id": proof["incident_id"],
                                         "sns_message_id": proof["sns_message_id"], "provider_accepted": True}])
        run.save("incidents.json", [{"incident_id": proof["incident_id"], "execution_id": proof["execution_id"]}])
        run.result(12, "PASS", "Shuffle's matching responder action completed.", clock)
        run.result(13, "PASS", "The responder recorded an SNS MessageId for the matched incident.", clock)
        run.result(14, "PASS", "The persisted incident ID matched the alert and execution.", clock)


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
    for index, role in enumerate(CLIENT_IPS, 2):
        def verify_alloy():
            if guests[role]["state"].lower() != "running":
                raise Missing(f"The bound {role} guest must be running.")
            facts = mgmt.guest(role)
            expected_host = settings.get("vms", {}).get(role, {}).get("hostname") or f"cs2-{role}"
            if facts["host"] != expected_host or facts["system"] != "Linux" or facts["distribution"] != "Ubuntu":
                raise Missing(f"The {role} guest hostname and operating system were not verified.")
            names[role] = role
            status = mgmt.guest(role, alloy=True)
            if status["status"] != "active":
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
    for index, role in enumerate(CLIENT_IPS, 4):
        def verify_metrics():
            if role not in names:
                raise Missing("The corresponding guest identity was not verified.")
            evidence = fresh_metrics(mgmt, run, role, names[role])
            return "Prometheus contains a fresh sample with the required CS2 instance label.", evidence
        step(run, index, verify_metrics, "metrics.json")
    cfg = settings.get("management", {})
    if cfg.get("controlled_alert") is True:
        try:
            verify_controlled_alert(run, mgmt, cfg, names)
        except EvidenceError as exc:
            run.log(f"Controlled alert evidence incomplete | {exc}", "NOT VERIFIED")
    else:
        for index, role in enumerate(CLIENT_IPS, 6):
            def verify_logs():
                if role not in names:
                    raise Missing("The corresponding guest identity was not verified.")
                return recent_logs(mgmt, run, role, names[role])
            step(run, index, verify_logs, "loki.json")
    step(run, 8, lambda: dashboards(mgmt, run, names, cfg.get("observe_dashboard") is True), "grafana.json")

    def operational_evidence(name, expression, reason):
        try:
            rows = prom(mgmt, expression)
        except (Missing, EvidenceError) as exc:
            run.save(name, [], str(exc))
        else:
            rows = [{"labels": {key: row.get("metric", {}).get(key) for key in ("status", "alertname", "alertstate")},
                     "sample": row.get("value")} for row in rows]
            run.save(name, rows, reason)

    if cfg.get("controlled_alert") is not True:
        operational_evidence("alerts.json", 'GRAFANA_ALERTS{route="shuffle"}', "Current alert observations are not linked to this run.")
        operational_evidence("shuffle.json", '{__name__=~"cs2_shuffle_execution_api_up|cs2_shuffle_recent_executions"}',
                             "Responder API integration observations and aggregate counts do not identify a run.")
        operational_evidence("incidents.json", "cs2_soar_incidents", "Aggregate responder counts do not identify an incident.")
        run.save("notifications.json", [], "No incident-specific SNS acceptance or recipient evidence was obtained.")
    run.save("timeline.json", [{"step": row["id"], "status": row["status"], "duration_seconds": row["duration_seconds"],
                                "observed_utc": row.get("observed_utc")} for row in run.results[:-1]])
    if all(row["status"] == "PASS" for row in run.results[:-1]):
        run.result(15, "PASS", "All required observations and correlated checks passed.", time.monotonic())


if __name__ == "__main__":
    sys.exit(execute("monitoring-soar-e2e", "03 / Monitoring & SOAR Validation", CASES, FILES, collect,
                     manage_vms=True))
