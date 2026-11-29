import json
from pathlib import Path
import smtplib
import tempfile
import unittest
from unittest.mock import Mock

from unit.test_a1 import load

soar = load("shuffle/storage/responder.py")
builder = load("shuffle/workflows/build_import.py")
FIXTURE = Path(__file__).resolve().parents[1] / "integration/grafana-firing.json"


class SoarTests(unittest.TestCase):
    def setUp(self):
        self.payload = json.loads(FIXTURE.read_text())
        self.send = Mock()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.actions = soar.Actions(self.directory, self.send)

    def test_record_then_send_and_deduplicate_after_restart(self):
        def confirm_persisted_before_email(record):
            stored = json.loads((self.directory / (record["id"] + ".json")).read_text())
            self.assertEqual(stored["status"], "pending")
        self.send.side_effect = confirm_persisted_before_email
        result = self.actions.receive(self.payload)
        self.assertEqual(list(result.values()), ["sent"])
        reopened = soar.Actions(self.directory, self.send)
        self.assertEqual(reopened.receive(self.payload), result)
        self.send.assert_called_once()

    def test_failed_email_retry_keeps_incident_and_metrics(self):
        self.send.side_effect = [smtplib.SMTPException(), None]
        result = self.actions.receive(self.payload)
        self.assertEqual(list(result.values()), ["failed"])
        self.actions.retry_pending()
        record = next(self.actions.records())[1]
        self.assertEqual(record["status"], "sent")
        self.assertEqual(len(record["attempts"]), 2)
        body = soar.metrics(self.actions, {}).decode()
        self.assertIn('cs2_soar_delivery_attempts_total{result="failed"} 1', body)
        self.assertIn('cs2_soar_incidents{status="sent"} 1', body)

    def test_routing_rejects_wrong_severity_and_resolved(self):
        alert = self.payload["alerts"][0]
        alert["labels"]["severity"] = "low"
        self.assertEqual(self.actions.receive(self.payload), {})
        alert["labels"]["severity"] = "high"
        alert["status"] = "resolved"
        self.assertEqual(self.actions.receive(self.payload), {})
        self.send.assert_not_called()

    def test_import_preserves_instance_app_id_and_uses_execution_payload(self):
        node = {"app_name": "HTTP", "app_id": "instance-id", "name": "POST", "parameters": [
            {"name": "url", "value": "https://example.invalid"}, {"name": "body"},
            {"name": "headers"}, {"name": "timeout"},
        ]}
        workflow = builder.build({"actions": [node]})
        self.assertEqual(workflow["start"], workflow["actions"][0]["id"])
        self.assertEqual(workflow["actions"][0]["app_id"], "instance-id")
        self.assertEqual(workflow["actions"][0]["parameters"][1]["value"], "$exec")
        self.assertEqual(workflow["actions"][0]["parameters"][3]["value"], "30")
