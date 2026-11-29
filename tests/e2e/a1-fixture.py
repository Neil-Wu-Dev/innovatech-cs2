"""Run the deployed A1 response chain with a synthetic WAF Count log record."""
import argparse
import base64
import gzip
import json
from pathlib import Path
import subprocess
import tempfile
import time
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
PROFILE = "innovatech-cs2-sandbox"


def aws(region, *args):
    result = subprocess.run(
        ["aws", "--profile", PROFILE, "--region", region, "--no-cli-pager", "--output", "json", *args],
        check=True, text=True, capture_output=True,
    )
    return json.loads(result.stdout) if result.stdout.strip() else None


def wait_for(check, timeout, description):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if check():
            print(description, flush=True)
            return
        time.sleep(5)
    raise SystemExit(f"Timed out: {description}")


def publish_fixture(region, config, row, direct):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "result.json"
        request = Path(directory) / "event.json"
        group = config["log_group"]
        if direct:
            row["timestamp"] = int(time.time() * 1000)
            envelope = {"messageType": "DATA_MESSAGE", "logGroup": group,
                        "logEvents": [{"id": str(uuid4()), "message": json.dumps(row)}]}
            event = {"awslogs": {"data": base64.b64encode(gzip.compress(json.dumps(envelope).encode())).decode()}}
            request.write_text(json.dumps(event), encoding="utf-8")
            outcome = aws(region, "lambda", "invoke", "--function-name", config["processor"],
                          "--payload", "fileb://" + str(request), str(path))
            if "FunctionError" in outcome or json.loads(path.read_text()) != {"published": 1}:
                raise SystemExit("Processor did not publish the expected synthetic detection.")
            return

        stream = "cs2-validation-fixtures"
        result = aws(region, "logs", "describe-log-streams", "--log-group-name", group,
                     "--log-stream-name-prefix", stream)
        if not any(item["logStreamName"] == stream for item in result["logStreams"]):
            aws(region, "logs", "create-log-stream", "--log-group-name", group, "--log-stream-name", stream)
        row["timestamp"] = int(time.time() * 1000)
        request.write_text(json.dumps([{"timestamp": row["timestamp"], "message": json.dumps(row)}]),
                           encoding="utf-8")
        result = aws(region, "logs", "put-log-events", "--log-group-name", group,
                     "--log-stream-name", stream, "--log-events", "file://" + str(request))
        if result.get("rejectedLogEventsInfo"):
            raise SystemExit("CloudWatch rejected the fixture.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", required=True)
    parser.add_argument("--account", required=True)
    parser.add_argument("--identifiers", type=Path, required=True)
    parser.add_argument("--direct", action="store_true",
                        help="Invoke the processor directly if Sandbox denies fixture log writes")
    args = parser.parse_args()
    region = args.region
    config = json.loads(args.identifiers.read_text(encoding="utf-8-sig"))
    account = aws(region, "sts", "get-caller-identity")["Account"]
    if account != args.account or config["web_acl_arn"].split(":")[4] != account:
        raise SystemExit("Sandbox account does not match CS2 outputs.")
    expected = {"processor": "innovatech-cs2-event-processor",
                "ip_set_name": "innovatech-cs2-blocked-ipv4",
                "log_group": "aws-waf-logs-innovatech-cs2", "schedules": "innovatech-cs2-a1"}
    if any(config.get(key) != value for key, value in expected.items()):
        raise SystemExit("Inputs must come from the CS2 Terraform environment.")

    row = json.loads((ROOT / "tests/integration/waf-count.json").read_text())
    row["webaclId"] = config["web_acl_arn"]
    address = row["httpRequest"]["clientIp"] + "/32"
    schedule = "ip-" + row["httpRequest"]["clientIp"].replace(".", "-")

    def in_set():
        result = aws(region, "wafv2", "get-ip-set", "--scope", "REGIONAL", "--id",
                     config["ip_set_id"], "--name", config["ip_set_name"])
        return address in result["IPSet"]["Addresses"]

    def scheduled():
        result = aws(region, "scheduler", "list-schedules", "--group-name",
                     config["schedules"], "--name-prefix", schedule)
        return any(item["Name"] == schedule for item in result["Schedules"])

    if in_set() or scheduled():
        raise SystemExit("The reserved example address already has a lease. Retry after expiry.")
    publish_fixture(region, config, row, args.direct)
    wait_for(lambda: in_set() and scheduled(), 120, "Found the IPv4 /32 and Scheduler lease")
    wait_for(lambda: not in_set() and not scheduled(), 510, "Verified unblocking and schedule deletion")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        raise SystemExit(exc.stderr.strip() or str(exc)) from exc
