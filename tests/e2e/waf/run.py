"""Run CS2 WAF end-to-end validation against the verified Sandbox endpoint."""
import argparse
from datetime import datetime, timedelta, timezone
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.auth import (ACCOUNT, REGION, TEMP_CREDENTIALS, Aws, AwsRequestError, EvidenceError,
                         authenticate as authenticate_with, aws_cli_diagnostic, read_credentials)
from common.report import Run as EvidenceRun

ROOT = Path(__file__).resolve().parents[3]
PREFIX = "innovatech-cs2"
POLL_INTERVAL = 5
LOG_TIMEOUT = 60
BLOCK_TIMEOUT = 90
UNBLOCK_GRACE = 240
RECOVERY_WINDOW = 180
INDEPENDENT_CLIENT_CASE = 7
INDEPENDENT_CLIENT_SKIP = "AWS Sandbox IAM restrictions prevent provisioning or attaching the independent client's SSM instance profile."
AUDIT_GROUPS = {
    "event-processor": {"event-published"},
    "block-ip": {"event-handled", "ip-blocked", "ip-expired"},
    "unblock-ip": {"expiry-forwarded"},
}
AUDIT_FIELDS = {"stage", "waf_log_id", "event_id", "lease_id", "schedule_name", "expires_at", "removed",
                "outcome", "lease_event_id", "lease_waf_log_id"}
FILES = (
    "http-responses.json", "waf-events.json", "lambda-events.json",
    "eventbridge-evidence.json", "ipset-transitions.json", "scheduler-evidence.json",
)
CASES = (
    ("Baseline", "The CS2 health endpoint responds with its expected identity."),
    ("SQL injection detection", "The selected WAF request has a matching SQLi detection."),
    ("CloudWatch logging", "The selected request has a matching WAF log record."),
    ("Event Processor", "A Lambda publication is correlated to the WAF event ID."),
    ("EventBridge routing", "Actual target delivery is correlated to the WAF event ID."),
    ("Automated IP block", "A blocked request is attributable to the dynamic IP rule and the selected incident."),
    ("Independent client", "A separate public source remains unaffected during the block."),
    ("Scheduler", "An enabled one-shot schedule matches the selected IPv4 and CS2 expiry callback."),
    ("Automated IP unblock", "A correlated callback removes the same address from the IP set."),
    ("Service recovery", "A request from the original client succeeds after a verified unblock."),
)
LIMITATIONS = {
    2: "Select an existing, recorded request to review.",
    3: "Select an existing request ID and time window.",
    4: "Lambda publication logs do not include the WAF event ID.",
    5: "Target configuration does not prove a specific event was delivered.",
    6: "A single IP Set snapshot does not establish an incident-specific block transition.",
    8: "No incident-correlated scheduler invocation or lease was established.",
    9: "A single IP Set snapshot does not establish automatic unblocking.",
    10: "A health response alone does not establish recovery from an earlier block.",
}


def now():
    return datetime.now(timezone.utc)


def utc(value):
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError
        return stamp.astimezone(timezone.utc)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use an ISO 8601 timestamp with an explicit UTC offset.") from exc


class Run(EvidenceRun):
    def __init__(self, root=ROOT):
        super().__init__(root, "waf-e2e", "01 / WAF Security Validation",
                         [(f"TC-{index:02}", name, expected) for index, (name, expected) in enumerate(CASES, 1)],
                         FILES, LIMITATIONS, scope="AWS WAF / API Gateway to CloudWatch, Lambda, EventBridge and Scheduler.",
                         method="User-supplied test request, benign health probes and AWS evidence.")
        self.context["mode"] = "CS2 validation"
        self.result(INDEPENDENT_CLIENT_CASE, "SKIPPED", INDEPENDENT_CLIENT_SKIP, time.monotonic())


def authenticate():
    return authenticate_with(Aws)

# PASTE THE COMPLETE AWS TEST EXAMPLE BETWEEN THE TRIPLE QUOTES BELOW.
# This is text, not executable shell code. The URL is supplied by discover().
OFFICIAL_TEST_EXAMPLE = r"""
read -r -p "API Invoke URL: " API_URL

curl -i -G "$API_URL" \
  --data-urlencode "user='AND 1=1;"
"""


def parse_official_example(example):
    """Accept only the documented single GET example shape, not arbitrary shell."""
    lines = [line.strip() for line in example.strip().splitlines() if line.strip()]
    if lines and lines[0].startswith("read "):
        if lines[0] != 'read -r -p "API Invoke URL: " API_URL':
            raise EvidenceError("Unexpected input prompt in the test example.")
        lines.pop(0)
    if not lines:
        raise EvidenceError("The official test example is empty.")
    command = " ".join(line[:-1].rstrip() if line.endswith("\\") else line for line in lines)
    try:
        parts = shlex.split(command, posix=True)
    except ValueError as exc:
        # The supplied excerpt may omit its final double quote. Treat that
        # narrowly defined case as text, never as a shell command.
        try:
            if not re.fullmatch(r'curl -i -G "\$API_URL" --data-urlencode "[^"\r\n]+', command):
                raise ValueError("unsupported quoting")
            parts = shlex.split(command + '"', posix=True)
        except ValueError:
            raise EvidenceError("The pasted example has unsupported quoting.") from exc
    if (len(parts) != 6 or parts[:4] != ["curl", "-i", "-G", "$API_URL"]
            or parts[4] != "--data-urlencode" or "=" not in parts[5]):
        raise EvidenceError("Expected the single curl GET example with one URL-encoded parameter.")
    name, value = parts[5].split("=", 1)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or not value or len(value) > 1024:
        raise EvidenceError("Invalid query parameter in the pasted example.")
    return name, value


def discover(aws, state_path=None):
    output_url = None
    if state_path:
        try:
            output_url = json.loads(state_path.read_text(encoding="utf-8-sig"))["outputs"]["test_api_url"]["value"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise EvidenceError("The selected Terraform State does not contain test_api_url.") from exc
        pattern = rf"https://([a-z0-9]+)\.execute-api\.{re.escape(REGION)}\.amazonaws\.com/cs2/?"
        match = re.fullmatch(pattern, output_url) if isinstance(output_url, str) else None
        if not match:
            raise EvidenceError("Terraform State does not identify a regional CS2 endpoint.")
        expected_api_id = match.group(1)
        api = aws("apigateway", "get-rest-api", "--rest-api-id", expected_api_id)
        if api.get("id") != expected_api_id:
            raise EvidenceError("The live API does not match the Terraform output.")
        apis = [api]
    else:
        apis = aws("apigateway", "get-rest-apis").get("items", [])
    candidates = [api for api in apis
                  if api.get("name") == PREFIX + "-mock"
                  and api.get("tags", {}).get("Project") == PREFIX
                  and api.get("endpointConfiguration", {}).get("types") == ["REGIONAL"]]
    if len(candidates) != 1 or not re.fullmatch(r"[a-z0-9]+", candidates[0].get("id", "")):
        raise EvidenceError("Could not uniquely verify the regional CS2 REST API.")
    api = candidates[0]["id"]
    stage = aws("apigateway", "get-stage", "--rest-api-id", api, "--stage-name", "cs2")
    if stage.get("stageName") != "cs2" or stage.get("tags", {}).get("Project") != PREFIX:
        raise EvidenceError("The CS2 Stage could not be verified.")
    stage_arn = f"arn:aws:apigateway:{REGION}::/restapis/{api}/stages/cs2"
    acl = aws("wafv2", "get-web-acl-for-resource", "--resource-arn", stage_arn).get("WebACL", {})
    acl_prefix = f"arn:aws:wafv2:{REGION}:{ACCOUNT}:regional/webacl/{PREFIX}-mock/"
    if not re.fullmatch(re.escape(acl_prefix) + r"[0-9a-f-]{36}", acl.get("ARN", "")):
        raise EvidenceError("The CS2 regional WebACL could not be verified.")
    return f"https://{api}.execute-api.{REGION}.amazonaws.com/cs2/", acl


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def probe(endpoint, run_id, *, query=None):
    url = endpoint if query is None else endpoint + "?" + query[0] + "=" + quote(query[1], safe="")
    request = Request(url, headers={"X-CS2-Validation-Run": run_id, "Accept": "application/json"})
    try:
        reply = build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=12)
    except HTTPError as exc:
        reply = exc
    with reply:
        request_ids = [value for name in ("x-amzn-RequestId", "x-amz-apigw-id")
                       if re.fullmatch(r"[A-Za-z0-9_+=/.-]{1,128}", value := reply.headers.get(name, ""))]
        try:
            matches = json.loads(reply.read(8192)) == {"service": PREFIX, "status": "ok"}
        except (ValueError, UnicodeError):
            matches = False
        return {"observed_utc": now().isoformat(), "method": "GET", "endpoint": endpoint,
                "status": reply.code, "identity_matched": matches,
                "request_id": request_ids[0] if request_ids else None, "request_ids": request_ids}


def detection(row, acl):
    # Reuse the deployed parser without importing boto3 or invoking its handler.
    spec = importlib.util.spec_from_file_location("cs2_detector", ROOT / "lambda/event-processor/handler.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.detection(row, acl)


def waf_records(aws, acl, request_id, start, end, *, client_ip=None):
    group = f"aws-waf-logs-{PREFIX}"
    field, value = ("clientIp", client_ip) if client_ip else ("requestId", request_id)
    args = ("logs", "filter-log-events", "--log-group-name", group, "--start-time", str(int(start.timestamp() * 1000)),
            "--end-time", str(int(end.timestamp() * 1000)), "--filter-pattern",
            '{ $.httpRequest.' + field + ' = "' + value + '" }', "--max-items", "100")
    response = aws(*args)
    for event in response.get("events", []):
        try:
            row = json.loads(event["message"])
            request = row.get("httpRequest", {})
            stamp = datetime.fromtimestamp(row["timestamp"] / 1000, timezone.utc)
            if row.get("webaclId") != acl or request.get(field) != value or not start <= stamp <= end:
                continue
            match = detection(row, acl)
            yield {
                "observed_utc": stamp.isoformat(), "log_event_id": event.get("eventId"),
                "request_id": request.get("requestId"), "client_ip": str(ipaddress.ip_address(request["clientIp"])),
                "source_type": row.get("httpSourceName"), "source_id": row.get("httpSourceId"),
                "action": row.get("action"), "terminating_rule": row.get("terminatingRuleId"),
                "sqli_rules": match["rules"] if match else [],
            }
        except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
            continue


def wait_for(check, seconds):
    deadline = time.monotonic() + seconds
    while True:
        result = check()
        if result is not None or time.monotonic() >= deadline:
            return result
        time.sleep(min(POLL_INTERVAL, max(0, deadline - time.monotonic())))


def match_probe(aws, acl_arn, response, sent_at, *, timeout=LOG_TIMEOUT):
    ids = response["request_ids"]
    if not ids:
        return None

    def find():
        end = now()
        matching = {}
        for request_id in ids:
            for record in waf_records(aws, acl_arn, request_id, sent_at - timedelta(seconds=2), end):
                matching[record["request_id"]] = record
        if len(matching) > 1:
            raise EvidenceError("The health request matched multiple distinct WAF requests.")
        return next(iter(matching.values()), None)

    return wait_for(find, timeout)


def sample_ipset(run, aws, acl, address):
    rule = next((rule for rule in acl.get("Rules", []) if rule.get("Name") == "TemporaryIPv4Block"), {})
    arn = rule.get("Statement", {}).get("IPSetReferenceStatement", {}).get("ARN", "")
    prefix = f"arn:aws:wafv2:{REGION}:{ACCOUNT}:regional/ipset/{PREFIX}-blocked-ipv4/"
    if not re.fullmatch(re.escape(prefix) + r"[0-9a-f-]{36}", arn):
        raise EvidenceError("The CS2 IP Set reference could not be verified.")
    ipset = aws("wafv2", "get-ip-set", "--name", f"{PREFIX}-blocked-ipv4", "--scope", "REGIONAL",
                "--id", arn.rsplit("/", 1)[1])["IPSet"]
    if ipset.get("ARN") != arn or ipset.get("IPAddressVersion") != "IPV4":
        raise EvidenceError("The returned IP Set identity or address family did not match.")
    ip = ipaddress.IPv4Address(address)
    prefixes = [ipaddress.IPv4Network(cidr) for cidr in ipset["Addresses"]]
    snapshot = {"observed_utc": now().isoformat(), "client_ip": address,
                "present": any(ip in prefix for prefix in prefixes),
                "exact_32": ipaddress.IPv4Network(f"{ip}/32") in prefixes}
    old = run.evidence["ipset-transitions.json"]["records"]
    if not old or old[-1]["present"] != snapshot["present"] or old[-1]["exact_32"] != snapshot["exact_32"]:
        run.log(f"IP Set observation | {address} | present={snapshot['present']} | /32={snapshot['exact_32']}")
    run.save("ipset-transitions.json", old + [snapshot])
    return snapshot


def read_lease(aws, ip):
    try:
        return aws("scheduler", "get-schedule", "--group-name", f"{PREFIX}-a1", "--name", "ip-" + ip.replace(".", "-"))
    except EvidenceError as exc:
        if "ResourceNotFoundException" not in str(exc):
            raise
        return None


def lease_expiration(schedule, ip, detected_at):
    target = schedule.get("Target", {})
    try:
        payload = json.loads(target["Input"])
        if type(payload["expires_at"]) is not int:
            return None
        expiry = datetime.fromtimestamp(payload["expires_at"], timezone.utc)
    except (ValueError, KeyError, TypeError, OverflowError, OSError):
        return None
    if (payload.get("operation") == "expire" and payload.get("ip") == ip
            and schedule.get("State") == "ENABLED" and schedule.get("ActionAfterCompletion") == "DELETE"
            and schedule.get("FlexibleTimeWindow", {}).get("Mode") == "OFF"
            and schedule.get("ScheduleExpression") == expiry.strftime("at(%Y-%m-%dT%H:%M:%S)")
            and schedule.get("ScheduleExpressionTimezone") == "UTC"
            and target.get("Arn") == f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{PREFIX}-unblock-ip"
            and target.get("RoleArn") == f"arn:aws:iam::{ACCOUNT}:role/{PREFIX}-scheduler"
            and 299 <= (expiry - detected_at).total_seconds() <= 420):
        return expiry
    return None


def live_probe(run, aws, endpoint, acl, phase, *, query=None, timeout=LOG_TIMEOUT):
    sent_at = now()
    evidence = probe(endpoint, run.run_id, query=query)
    old = run.evidence["http-responses.json"]["records"]
    run.save("http-responses.json", old + [dict(evidence, phase=phase)])
    matched = match_probe(aws, acl["ARN"], evidence, sent_at, timeout=timeout)
    if matched:
        old = run.evidence["waf-events.json"]["records"]
        run.save("waf-events.json", old + [dict(matched, phase=phase)])
    return evidence, matched


def same_source(first, second):
    return second and all(first.get(key) and first[key] == second.get(key)
                          for key in ("client_ip", "source_type", "source_id"))


def read_audit(aws, waf_id, start, end):
    records, errors = [], []
    for component, stages in AUDIT_GROUPS.items():
        try:
            data = aws("logs", "filter-log-events", "--log-group-name", f"/aws/lambda/{PREFIX}-{component}",
                       "--start-time", str(int(start.timestamp() * 1000)),
                       "--end-time", str(int(end.timestamp() * 1000)), "--filter-pattern", "CS2_AUDIT")
        except EvidenceError as exc:
            errors.append(str(exc))
            continue
        for event in data.get("events", []):
            _, marker, payload = event.get("message", "").partition("CS2_AUDIT ")
            if not marker:
                continue
            try:
                row = json.loads(payload)
            except ValueError:
                continue
            if (isinstance(row, dict) and isinstance(row.get("stage"), str) and row["stage"] in stages
                    and row.get("waf_log_id") == waf_id and type(event.get("timestamp")) is int
                    and all(type(row.get(key)) in (str, int, bool, type(None)) for key in AUDIT_FIELDS)):
                records.append({**{key: row[key] for key in AUDIT_FIELDS & row.keys()},
                                "component": component, "observed_utc": datetime.fromtimestamp(
                                    event["timestamp"] / 1000, timezone.utc).isoformat()})
    return records, errors


def match_audit(records, waf_id):

    def stage(name):
        return [row for row in records if row["stage"] == name]

    published = {row["event_id"] for row in stage("event-published")
                 if isinstance(row.get("event_id"), str) and row["event_id"]}
    delivered = [row for row in stage("event-handled") if row.get("event_id") in published
                 and row.get("outcome") in {"blocked", "already-blocked", "expired-event", "capacity", "expired-lease"}]
    blocked_ids = {row["event_id"] for row in delivered if row["outcome"] == "blocked"}
    leases = {(row["event_id"], row["lease_id"], row["expires_at"], row["schedule_name"])
              for row in stage("ip-blocked") if row.get("event_id") in blocked_ids and row.get("lease_id")
              and type(row.get("expires_at")) is int and row.get("schedule_name")
              and row.get("lease_event_id") == row["event_id"] and row.get("lease_waf_log_id") == waf_id}
    forwarded = {(row.get("event_id"), row.get("lease_id"), row.get("expires_at"))
                 for row in stage("expiry-forwarded")}
    expired = [row for row in stage("ip-expired") if row.get("removed") is True
               and (row.get("event_id"), row.get("lease_id"), row.get("expires_at"), row.get("schedule_name")) in leases
               and (row.get("event_id"), row.get("lease_id"), row.get("expires_at")) in forwarded]
    return published, delivered, expired


def review_audit(run, aws, incident, start, end, *, removed=None):
    """Verify recorded defensive actions for an existing incident."""
    clock = time.monotonic()
    waf_id = incident["log_event_id"]
    if not waf_id or not incident["sqli_rules"]:
        return

    deadline = clock + LOG_TIMEOUT
    while True:
        records, errors = read_audit(aws, waf_id, start, end)
        published, delivered, expired = match_audit(records, waf_id)
        remaining = deadline - time.monotonic()
        if (removed is None or errors or remaining <= 0
                or (published and delivered and (expired or not removed))):
            break
        time.sleep(min(POLL_INTERVAL, remaining))
        end = now()

    existing = run.evidence["lambda-events.json"]["records"]
    run.save("lambda-events.json", existing + records, " ".join(errors) or None)
    if delivered:
        targets = run.evidence["eventbridge-evidence.json"]["records"]
        run.save("eventbridge-evidence.json", targets + delivered, "Matched target execution by both event IDs.")
    if expired:
        history = run.evidence["scheduler-evidence.json"]["records"]
        matched = {(row["event_id"], row["lease_id"], row["expires_at"]) for row in expired}
        callbacks = [row for row in records if row["stage"] == "expiry-forwarded"
                     and (row.get("event_id"), row.get("lease_id"), row.get("expires_at")) in matched]
        run.save("scheduler-evidence.json", history + callbacks + expired,
                 "Successful removal matched the recorded lease and expiry callback.")
    for number, matched, yes, no in (
        (4, published, "Exact WAF log ID matched a successful EventBridge publication.", "No matching publication audit record."),
        (5, delivered, "The target handled the same WAF and EventBridge IDs.", "No paired target execution audit record."),
        (9, expired, "The matching expiry callback removed the entry.", "No matching lease callback and removal audit records."),
    ):
        if number == 9 and (removed is False or run.results[number - 1]["status"] in {"FAIL", "ERROR"}):
            continue
        run.result(number, "PASS" if matched else "NOT VERIFIED", yes if matched else
                   " ".join([no, *errors]), clock)


def verify_recovered_health(run, aws, endpoint, acl, baseline):
    deadline = time.monotonic() + RECOVERY_WINDOW
    delay = 2
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        try:
            recovered, row = live_probe(run, aws, endpoint, acl, "recovery", timeout=min(20, remaining))
        except (URLError, TimeoutError):
            recovered, row = {}, None
        if (time.monotonic() <= deadline and recovered.get("status") == 200 and recovered.get("identity_matched")
                and same_source(baseline, row) and row["action"] == "ALLOW"):
            return True
        time.sleep(min(delay, max(0, deadline - time.monotonic())))
        delay = min(delay * 2, 15)
    return False


def live_context_checks(run, aws, incident, start, end):
    """Read available evidence; aggregate counters are not incident proof."""
    clock = time.monotonic()
    collect_context(run, aws, {}, None, start, end)
    logs = run.evidence["lambda-events.json"]["records"]
    published = any(row.get("component") == "event-processor" for row in logs)
    targets = run.evidence["eventbridge-evidence.json"]["records"]
    run.result(4, "NOT VERIFIED", (
        "Publication log found, but it contains no originating WAF event ID." if published else
        "No matching publication observation was found; incident attribution unavailable."), clock)
    run.result(5, "NOT VERIFIED", (
        "Expected target configured; no incident-correlated delivery evidence." if targets else
        "Expected target was not established; no incident-correlated delivery evidence."), clock)


def observe(run, aws, endpoint, acl, detection_timeout, query=None):
    """Run the live sequence; explicitly report checks with missing prerequisites."""
    run.context["mode"] = "pasted single request E2E" if query is not None else "external detection observation"
    start = now()
    completed = {INDEPENDENT_CLIENT_CASE}
    original_result = run.result

    def record(number, status, message, clock):
        original_result(number, status, message, clock)
        completed.add(number)

    # Keep report API and the existing evidence files; do not silently mark skipped tests PASS/FAIL.
    run.result = record
    baseline = incident = None
    ip = None
    initial_clean = False
    removed = False
    try:
        clock = time.monotonic()
        try:
            evidence, baseline = live_probe(run, aws, endpoint, acl, "baseline")
            if evidence["status"] != 200 or not evidence["identity_matched"]:
                record(1, "FAIL", "Baseline health response did not match.", clock)
            elif not baseline or baseline["source_type"] != "APIGW" or not baseline["source_id"] or baseline["action"] != "ALLOW":
                record(1, "NOT VERIFIED", "No correlated API Gateway WAF ALLOW record.", clock)
            else:
                ip = str(ipaddress.IPv4Address(baseline["client_ip"]))
                initial_clean = not sample_ipset(run, aws, acl, ip)["present"] and not read_lease(aws, ip)
                record(1, "PASS" if initial_clean else "NOT VERIFIED", "Baseline clean." if initial_clean else "Pre-existing block or lease.", clock)
        except (EvidenceError, OSError, ValueError) as exc:
            record(1, "ERROR", str(exc), clock)

        clock = time.monotonic()
        if query is not None and initial_clean:
            try:
                run.log("Sending the supplied example once to the verified CS2 endpoint.")
                response, incident = live_probe(run, aws, endpoint, acl, "detection", query=query, timeout=detection_timeout)
                if incident and (not same_source(baseline, incident) or not incident.get("log_event_id")):
                    incident = None
                if incident:
                    record(3, "PASS", "Exact HTTP request ID matched the WAF log.", clock)
                    detected = bool(incident["sqli_rules"])
                    count_ok = detected and incident["action"] == "ALLOW"
                    record(2, "PASS" if count_ok else "FAIL",
                           "SQLi match on an allowed request, consistent with Count." if count_ok else
                           "SQLi matched but the request was not allowed." if detected else
                           "No SQLi match in the correlated WAF log.", clock)
                    if not detected:
                        incident = None
                else:
                    record(3, "NOT VERIFIED", "No correlated WAF log from the same source.", clock)
                    record(2, "NOT VERIFIED", "Cannot determine SQLi detection without the matching WAF log.", clock)
            except (EvidenceError, OSError, ValueError) as exc:
                record(2, "ERROR", str(exc), clock)
        elif query is None and initial_clean:
            # Preserve the original --observe mode without a pasted example.
            observed_start = now()
            def find_detection():
                rows = [r for r in waf_records(aws, acl["ARN"], None, observed_start, now(), client_ip=ip)
                        if r.get("request_id") and r.get("log_event_id") and r["sqli_rules"] and same_source(baseline, r)]
                if len(rows) > 1:
                    run.save("waf-events.json", run.evidence["waf-events.json"]["records"] + rows)
                    raise EvidenceError("Ambiguous multiple detections.")
                return rows[0] if rows else None
            try:
                incident = wait_for(find_detection, detection_timeout)
                if incident:
                    run.save("waf-events.json", run.evidence["waf-events.json"]["records"] + [dict(incident, phase="detection")])
                    record(2, "PASS" if incident["action"] == "ALLOW" else "FAIL",
                           "Observed SQLi rule match; WAF action=" + str(incident["action"]), clock)
                    record(3, "PASS", "Observed correlated WAF log.", clock)
                else:
                    record(2, "NOT VERIFIED", "No new detection before the deadline.", clock)
            except (EvidenceError, OSError, ValueError) as exc:
                record(2, "ERROR", str(exc), clock)

        if incident and initial_clean:
            try:
                removed = observe_response(run, aws, endpoint, acl, baseline, incident, ip)
            except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
                run.log("Incident response checks interrupted: " + type(exc).__name__)
        else:
            run.log("No verified new incident; incident-dependent checks cannot establish causation.")
            # Still measure current health, without claiming recovery from an unverified block.
            clock = time.monotonic()
            try:
                live_probe(run, aws, endpoint, acl, "final-health")
                record(10, "NOT VERIFIED", "Final health checked; no verified earlier block/unblock.", clock)
            except (EvidenceError, OSError, ValueError) as exc:
                record(10, "ERROR", str(exc), clock)
        # Always query Lambda and EventBridge evidence, even when detection or blocking failed.
        end = now()
        live_context_checks(run, aws, incident, start, end)
        if incident:
            review_audit(run, aws, incident, start, end, removed=removed)
    finally:
        for number in range(1, len(CASES) + 1):
            if number not in completed:
                record(number, "NOT VERIFIED", "Required earlier observation or independent test capability was unavailable.", time.monotonic())
        run.result = original_result


def observe_response(run, aws, endpoint, acl, baseline, incident, ip):
    clock = time.monotonic()
    blocked = False
    try:
        blocked = bool(wait_for(lambda: sample_ipset(run, aws, acl, ip)["exact_32"] or None, BLOCK_TIMEOUT))
    except (EvidenceError, OSError, ValueError) as exc:
        run.result(6, "ERROR", str(exc), clock)
    else:
        if not blocked:
            run.result(6, "FAIL", "No /32 block observed before the deadline.", clock)
    expiry = None
    try:
        lease = read_lease(aws, ip)
        expiry = lease_expiration(lease, ip, utc(incident["observed_utc"])) if lease else None
        if expiry:
            run.save("scheduler-evidence.json", [{"observed_utc": now().isoformat(), "client_ip": ip,
                     "scheduled_for_utc": expiry.isoformat(), "target": lease["Target"]["Arn"]}],
                     "Verified lease settings; no originating WAF event ID.")
            run.result(8, "PASS", "New lease matches IP, callback and expiry.", clock)
        else:
            run.result(8, "NOT VERIFIED", "Expected lease could not be established.", clock)
    except (EvidenceError, OSError, ValueError) as exc:
        run.result(8, "ERROR", str(exc), clock)

    if blocked:
        try:
            deadline = time.monotonic() + BLOCK_TIMEOUT
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    run.result(6, "NOT VERIFIED", "No same-source HTTP 403 matched the dynamic WAF rule before the deadline.", clock)
                    break
                try:
                    evidence, row = live_probe(run, aws, endpoint, acl, "block", timeout=min(20, remaining))
                except (URLError, TimeoutError):
                    evidence, row = {}, None
                if (evidence.get("status") == 403 and same_source(baseline, row)
                        and row["action"] == "BLOCK" and row["terminating_rule"] == "TemporaryIPv4Block"):
                    run.result(6, "PASS", "Observed /32 addition and matched same-source HTTP 403 to TemporaryIPv4Block.", clock)
                    break
                time.sleep(min(POLL_INTERVAL, max(0, deadline - time.monotonic())))
        except (EvidenceError, OSError, ValueError) as exc:
            run.result(6, "ERROR", str(exc), clock)

    clock = time.monotonic()
    removed = False
    if blocked:
        try:
            budget = max(0, (expiry - now()).total_seconds()) + UNBLOCK_GRACE if expiry else 300 + UNBLOCK_GRACE
            removed = bool(wait_for(lambda: (not sample_ipset(run, aws, acl, ip)["present"]) or None, budget))
            run.result(9, "NOT VERIFIED" if removed else "FAIL", "Removal observed, but callback attribution is unavailable." if removed else "IP remained blocked through the deadline.", clock)
        except (EvidenceError, OSError, ValueError) as exc:
            run.result(9, "ERROR", str(exc), clock)
    else:
        run.result(9, "NOT VERIFIED", "No verified prior block to establish an unblock transition.", clock)
    try:
        passed = removed and verify_recovered_health(run, aws, endpoint, acl, baseline)
        run.result(10, ("PASS" if passed else "FAIL") if removed else "NOT VERIFIED",
                   ("Same-source HTTP 200 and WAF ALLOW after removal." if passed else
                    "Verified recovery did not arrive within the polling window." if removed else
                    "No verified unblock transition."), clock)
    except (EvidenceError, OSError, ValueError) as exc:
        run.result(10, "ERROR", str(exc), clock)
    return removed


def collect(run, args, aws):
    run.log("Discovering the CS2 Sandbox target.")
    endpoint, acl = discover(aws, getattr(args, "state", None))
    run.context.update(endpoint=endpoint, web_acl=acl["ARN"])
    run.log(f"Verified target: {endpoint}")
    if not args.request_id and not args.health_only and (OFFICIAL_TEST_EXAMPLE.strip() or args.observe):
        query = parse_official_example(OFFICIAL_TEST_EXAMPLE) if OFFICIAL_TEST_EXAMPLE.strip() else None
        observe(run, aws, endpoint, acl, args.detection_timeout, query=query)
        return
    if not args.request_id and not args.health_only:
        raise EvidenceError("Paste the complete example into OFFICIAL_TEST_EXAMPLE before running full validation.")
    clock = time.monotonic()
    try:
        evidence = probe(endpoint, run.run_id)
        run.save("http-responses.json", [evidence])
        healthy = evidence["status"] == 200 and evidence["identity_matched"]
        run.result(1, "PASS" if healthy else "FAIL", f"HTTP {evidence['status']}; CS2 identity matched: {evidence['identity_matched']}.", clock)
    except (OSError, URLError):
        run.save("http-responses.json", [], "The benign health request did not return HTTP evidence.")
        run.result(1, "ERROR", "The benign health request failed or timed out.", clock)

    observed = None
    if args.request_id:
        clock = time.monotonic()
        try:
            records = list(waf_records(aws, acl["ARN"], args.request_id, args.start, args.end))
            run.save("waf-events.json", records, None if records else "No exact request ID match in the selected window.")
            if len(records) == 1:
                observed = records[0]
                run.result(3, "PASS", "One log matched the requested ID, WebACL and time window.", clock)
                run.result(2, "PASS" if observed["sqli_rules"] else "FAIL",
                           "Recorded managed SQLi match." if observed["sqli_rules"] else "No SQLi match in the selected record.", clock)
            else:
                run.result(3, "NOT VERIFIED", f"Expected one matching log; observed {len(records)}.", clock)
        except EvidenceError as exc:
            run.save("waf-events.json", [], str(exc))
            run.result(3, "NOT VERIFIED", str(exc), clock)

    collect_context(run, aws, acl, observed, args.start, args.end)
    if observed:
        review_audit(run, aws, observed, args.start, args.end)


def collect_context(run, aws, acl, record, start, end):
    observed_logs = []
    read_errors = []
    if start and end:
        for component, pattern in (
            ("event-processor", r"Published \d+ SQLi detections"),
            ("block-ip", r"CS2 response outcome=[a-z-]+"),
            ("unblock-ip", r"Queued scheduler operation=(?:expire|reconcile)"),
        ):
            try:
                data = aws("logs", "filter-log-events", "--log-group-name", f"/aws/lambda/{PREFIX}-{component}",
                           "--start-time", str(int(start.timestamp() * 1000)),
                           "--end-time", str(int(end.timestamp() * 1000)), "--max-items", "100")
                for event in data.get("events", []):
                    match = re.search(pattern, event.get("message", ""))
                    if match and type(event.get("timestamp")) is int:
                        stamp = datetime.fromtimestamp(event["timestamp"] / 1000, timezone.utc)
                        if start <= stamp <= end:
                            observed_logs.append({"component": component, "observed_utc": stamp.isoformat(),
                                                  "log_event_id": event.get("eventId"), "observation": match.group(0)})
            except EvidenceError as exc:
                read_errors.append(f"{component}: {exc}")
            reason = "Aggregate Lambda logs cannot establish a relationship to the selected WAF request."
            run.save("lambda-events.json", observed_logs, " ".join([reason, *read_errors]))
    else:
        run.save("lambda-events.json", [], "Select an incident time window to review Lambda logs.")
    try:
        data = aws("events", "list-targets-by-rule", "--event-bus-name", f"{PREFIX}-security", "--rule", f"{PREFIX}-sqli")
        targets = [{"target_arn": entry["Arn"]} for entry in data.get("Targets", [])
                   if entry.get("Arn") == f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{PREFIX}-block-ip"]
        run.save("eventbridge-evidence.json", targets, "Rule configuration only. No correlated event delivery evidence.")
    except EvidenceError as exc:
        run.save("eventbridge-evidence.json", [], str(exc))
    if not record:
        return
    try:
        ip = str(ipaddress.IPv4Address(record["client_ip"]))
    except ValueError:
        return
    try:
        snapshot = sample_ipset(run, aws, acl, ip)
        run.save("ipset-transitions.json", [snapshot], "A single snapshot does not prove a block or unblock transition.")
    except EvidenceError as exc:
        run.save("ipset-transitions.json", [], str(exc))
    clock = time.monotonic()
    try:
        schedule = aws("scheduler", "get-schedule", "--group-name", f"{PREFIX}-a1", "--name", "ip-" + ip.replace(".", "-"))
        target = schedule.get("Target", {})
        try:
            payload = json.loads(target.get("Input", "{}"))
            expires = datetime.fromtimestamp(payload["expires_at"], timezone.utc)
            created = utc(record["observed_utc"])
            expected_time = expires.strftime("at(%Y-%m-%dT%H:%M:%S)")
            matches = (bool(record["sqli_rules"]) and payload.get("operation") == "expire" and payload.get("ip") == ip
                       and target.get("Arn") == f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{PREFIX}-unblock-ip"
                       and schedule.get("State") == "ENABLED" and schedule.get("ScheduleExpression") == expected_time
                       and schedule.get("ScheduleExpressionTimezone", "UTC") == "UTC"
                       and 299 <= (expires - created).total_seconds() <= 420)
        except (ValueError, KeyError, TypeError, OverflowError):
            expires, matches = None, False
        run.save("scheduler-evidence.json", [{"observed_utc": now().isoformat(), "client_ip": ip,
                 "scheduled_for_utc": expires.isoformat() if expires else None, "matches_expected": matches}],
                 "A configured lease does not prove Scheduler invoked Lambda.")
        run.result(8, "NOT VERIFIED",
                   "A lease matched the IP, time window and callback. It carries no originating event ID." if matches
                   else "The selected event could not be tied to the expected one-shot lease.", clock)
    except EvidenceError as exc:
        run.save("scheduler-evidence.json", [], str(exc))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observe", action="store_true", help="Observe external detection when the example is blank.")
    parser.add_argument("--health-only", action="store_true", help="Run only the original benign health check.")
    parser.add_argument("--detection-timeout", type=int, default=120, choices=range(5, 601), metavar="5..600",
                        help="Maximum seconds to wait for the test request WAF log (default: 120).")
    parser.add_argument("--state", type=Path, help="Optional Terraform State for live API cross-check.")
    parser.add_argument("--request-id", help="An existing API Gateway request ID to review.")
    parser.add_argument("--start", help="Start of the incident review window.")
    parser.add_argument("--end", help="End of the incident review window.")
    args = parser.parse_args(argv)
    run = Run()
    try:
        if args.start:
            args.start = utc(args.start)
        if args.end:
            args.end = utc(args.end)
        if args.health_only and (args.observe or args.request_id or args.start or args.end):
            raise EvidenceError("Health-only mode cannot be combined with observation or historical review.")
        if args.observe and any((args.request_id, args.start, args.end)):
            raise EvidenceError("Live observation and historical review are separate modes.")
        if any((args.request_id, args.start, args.end)) and (
            not args.request_id or not re.fullmatch(r"[A-Za-z0-9_+=/.-]{1,128}", args.request_id)
            or not args.start or not args.end or not 0 < (args.end - args.start).total_seconds() <= 900
        ):
            raise EvidenceError("Review requires a request ID and a positive time window of at most 15 minutes.")
        aws = authenticate()
        run.log(f"STS verified CS2 Sandbox account {ACCOUNT}. AWS requests use region {REGION}.")
        try:
            result = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                                    text=True, timeout=5, check=False,
                                    env={key: value for key, value in os.environ.items() if not key.upper().startswith("AWS_")})
            run.context["git_commit"] = result.stdout.strip() if result.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            run.context["git_commit"] = None
        run.log(f"Innovatech Solutions / CS2 Security Validation | {ACCOUNT} | {REGION} | "
                f"Run {run.run_id} | Commit {run.context['git_commit'] or 'unavailable'}")
        collect(run, args, aws)
    except KeyboardInterrupt:
        run.error = "Run interrupted; saved collected evidence."
    except (EvidenceError, argparse.ArgumentTypeError) as exc:
        run.error = str(exc)
    except Exception as exc:
        run.error = f"Unexpected evidence collection error ({type(exc).__name__})."
    return run.finish()


if __name__ == "__main__":
    sys.exit(main())
