"""Store accepted Shuffle alerts and publish administrator notifications to SNS."""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import threading
from urllib.request import Request, urlopen
from uuid import UUID

LOG = logging.getLogger("cs2.responder")
MAX_ATTEMPTS = 4
ROUTES = {
    ("windows_failed_login", "windows_security", "high"): "Windows security log",
    ("ssh_failed_login", "linux_ssh", "high"): "SSH authentication",
}


class NotificationError(RuntimeError):
    pass


def normalized(alert):
    labels = alert["labels"]
    event_type, source, severity = (labels.get(key) for key in ("event_type", "source", "severity"))
    route = ROUTES.get((event_type, source, severity))
    if alert.get("status") != "firing" or route is None:
        return None
    host = labels.get("host", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", host):
        raise ValueError("Invalid host label")
    started = datetime.fromisoformat(alert["startsAt"].replace("Z", "+00:00"))
    if started.tzinfo is None:
        raise ValueError("Missing event timezone")
    started = started.astimezone(timezone.utc).isoformat()
    key = sha256(f"{event_type}|{source}|{host}|{started}".encode()).hexdigest()
    return {"id": key, "host": host, "event_type": event_type, "source": source,
            "severity": severity, "starts_at": started, "route": route}


def save(path, incident):
    stage = path.with_suffix(".tmp")
    with stage.open("w", encoding="utf-8") as file:
        json.dump(incident, file, ensure_ascii=False, indent=2)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    stage.replace(path)
    if hasattr(os, "O_DIRECTORY"):
        descriptor = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def now():
    return datetime.now(timezone.utc).isoformat()


class Actions:
    def __init__(self, directory, deliver):
        self.directory = directory
        self.deliver = deliver
        self.lock = threading.Lock()
        self.directory.mkdir(parents=True, exist_ok=True)

    def records(self):
        for path in self.directory.glob("*.json"):
            yield path, json.loads(path.read_text(encoding="utf-8"))

    def attempt(self, path, incident):
        if incident["status"] == "sent" or len(incident["attempts"]) >= MAX_ATTEMPTS:
            return
        attempt = {"at": now()}
        try:
            message_id = self.deliver(incident)
            if not isinstance(message_id, str) or not re.fullmatch(r"[a-fA-F0-9-]{36}", message_id):
                raise NotificationError("SNS returned no message ID")
        except (NotificationError, OSError) as exc:
            attempt.update(result="failed", error=type(exc).__name__)
            incident["status"] = "failed"
            LOG.warning("SNS publish failed incident=%s error=%s", incident["id"], type(exc).__name__)
        else:
            attempt.update(result="success", sns_message_id=message_id)
            incident["status"] = "sent"
            LOG.info("SNS accepted incident=%s message_id=%s", incident["id"], message_id)
        incident["attempts"].append(attempt)
        save(path, incident)

    def receive(self, payload):
        alerts = payload["alerts"]
        if not isinstance(alerts, list) or len(alerts) > 20:
            raise ValueError("Expected no more than 20 alerts")
        incidents = [incident for alert in alerts if (incident := normalized(alert))]
        outcomes = {}
        with self.lock:
            for incident in incidents:
                path = self.directory / (incident["id"] + ".json")
                if path.is_file():
                    incident = json.loads(path.read_text(encoding="utf-8"))
                else:
                    incident.update(status="pending", recorded_at=now(), attempts=[])
                    save(path, incident)
                if incident["status"] == "pending":
                    self.attempt(path, incident)
                outcomes[incident["id"]] = incident["status"]
        return outcomes

    def retry_pending(self):
        # Release the lock between records so a backlog cannot block new webhooks.
        for path, record in self.records():
            if record["status"] != "sent":
                with self.lock:
                    self.attempt(path, json.loads(path.read_text(encoding="utf-8")))

    def message_ids(self, outcomes):
        accepted = {}
        for incident_id, status in outcomes.items():
            if status == "sent":
                record = json.loads((self.directory / (incident_id + ".json")).read_text(encoding="utf-8"))
                for attempt in reversed(record["attempts"]):
                    if attempt.get("sns_message_id"):
                        accepted[incident_id] = attempt["sns_message_id"]
                        break
        return accepted


def sns_delivery(settings):
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError

    topic = settings["SNS_TOPIC_ARN"]
    if not re.fullmatch(r"arn:aws:sns:eu-west-1:228755392058:innovatech-cs2-soar-notifications", topic):
        raise ValueError("Unexpected CS2 notification topic")
    client = None

    def deliver(record):
        nonlocal client
        subject = f"[CS2 {record['severity']}] {record['route']} on {record['host']}"[:99]
        message = "\n".join(f"{key}: {record[key]}" for key in
                            ("id", "host", "event_type", "source", "severity", "starts_at"))
        try:
            if client is None:
                session = boto3.Session(region_name="eu-west-1")
                credentials = session.get_credentials()
                if credentials is None or credentials.method != "iam-role":
                    raise NotificationError("Expected the EC2 instance profile credentials")
                client = session.client("sns", config=Config(
                    connect_timeout=3, read_timeout=8, retries={"total_max_attempts": 1}))
            result = client.publish(TopicArn=topic, Subject=subject, Message=message)
            return str(UUID(result["MessageId"]))
        except (BotoCoreError, ClientError, KeyError, ValueError) as error:
            raise NotificationError("SNS did not confirm the publish") from error
    return deliver


def shuffle_status(settings):
    workflow = settings.get("SHUFFLE_WORKFLOW_ID", "")
    token = settings.get("SHUFFLE_API_KEY", "")
    if not workflow or not token:
        return None
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", workflow):
        raise ValueError("Invalid workflow ID")
    url = f"{settings['SHUFFLE_API_BASE']}/api/v1/workflows/{workflow}/executions?top=100"
    request = Request(url, headers={"Authorization": f"Bearer {token}"})
    with urlopen(request, timeout=5) as response:
        payload = json.load(response)
    rows = payload if isinstance(payload, list) else payload["executions"]
    statuses = {"FINISHED", "SUCCESS", "FAILURE", "ABORTED", "EXECUTING", "WAITING"}
    counts = Counter(row["status"] if row["status"] in statuses else "OTHER" for row in rows[:100])
    return {status: counts[status] for status in sorted(statuses | {"OTHER"})}


def metrics(actions, settings):
    statuses, attempts = Counter(), Counter()
    for _, record in actions.records():
        statuses[record["status"]] += 1
        attempts.update(entry["result"] for entry in record["attempts"])
    lines = ["# TYPE cs2_soar_incidents gauge"]
    for status in ("pending", "sent", "failed"):
        lines.append(f'cs2_soar_incidents{{status="{status}"}} {statuses[status]}')
    lines.append("# TYPE cs2_soar_delivery_attempts_total counter")
    for result in ("success", "failed"):
        lines.append(f'cs2_soar_delivery_attempts_total{{result="{result}"}} {attempts[result]}')
    try:
        counts = shuffle_status(settings)
    except (OSError, KeyError, ValueError, TypeError) as exc:
        LOG.warning("Shuffle execution API unavailable error=%s", type(exc).__name__)
        counts = None
    lines.append(f"cs2_shuffle_execution_api_up {int(counts is not None)}")
    for status, count in (counts or {}).items():
        lines.append(f'cs2_shuffle_recent_executions{{status="{status}"}} {count}')
    return ("\n".join(lines) + "\n").encode()


def make_handler(actions, settings):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, code, body, content_type="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != "/v1/alerts":
                return self.reply(404, b'{"error":"not found"}')
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(),
                                       f"Bearer {settings['RESPONDER_TOKEN']}".encode()):
                return self.reply(401, b'{"error":"unauthorized"}')
            try:
                self.connection.settimeout(15)
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 262144:
                    return self.reply(413, b'{"error":"invalid body size"}')
                result = actions.receive(json.loads(self.rfile.read(size)))
            except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
                return self.reply(400, b'{"error":"invalid alert payload"}')
            except OSError:
                LOG.exception("Could not persist incident")
                return self.reply(500, b'{"error":"incident write failed"}')
            code = 502 if "failed" in result.values() else 200
            self.reply(code, json.dumps({"incidents": result, "sns_message_ids": actions.message_ids(result)}).encode())

        def do_GET(self):
            if self.path == "/metrics":
                return self.reply(200, metrics(actions, settings), "text/plain; version=0.0.4")
            self.reply(404, b'{"error":"not found"}')
    return Handler


def retry_loop(actions, interval):
    while not interval.wait(60):
        try:
            actions.retry_pending()
        except (OSError, ValueError, KeyError):
            LOG.exception("Unable to replay pending responses")


def main():
    logging.basicConfig(level=logging.INFO)
    settings = os.environ
    if len(settings["RESPONDER_TOKEN"]) < 32:
        raise ValueError("RESPONDER_TOKEN must contain at least 32 characters")
    actions = Actions(Path("/data"), sns_delivery(settings))
    stopped = threading.Event()
    threading.Thread(target=retry_loop, args=(actions, stopped), daemon=True).start()
    try:
        ThreadingHTTPServer((settings["SOAR_BIND_IP"], 9080), make_handler(actions, settings)).serve_forever()
    finally:
        stopped.set()


if __name__ == "__main__":
    main()
