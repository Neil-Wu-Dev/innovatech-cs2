import base64
from copy import deepcopy
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from uuid import uuid4

from unit.test_a1 import load

soar = load("shuffle/storage/responder.py")
builder = load("shuffle/workflows/build_import.py")
FIXTURE = Path(__file__).resolve().parents[1] / "integration/grafana-firing.json"
SNS_MESSAGE_ID = "27e2452e-f468-4457-a16a-9653dad0c550"


class SoarTests(unittest.TestCase):
    def setUp(self):
        self.payload = json.loads(FIXTURE.read_text())
        self.send = Mock(return_value=SNS_MESSAGE_ID)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.actions = soar.Actions(self.directory, self.send)

    def test_record_then_send_and_deduplicate_after_restart(self):
        def confirm_persisted_before_email(record):
            stored = json.loads((self.directory / (record["id"] + ".json")).read_text())
            self.assertEqual(stored["status"], "pending")
            return SNS_MESSAGE_ID
        self.send.side_effect = confirm_persisted_before_email
        result = self.actions.receive(self.payload)
        self.assertEqual(list(result.values()), ["sent"])
        reopened = soar.Actions(self.directory, self.send)
        self.assertEqual(reopened.receive(self.payload), result)
        self.send.assert_called_once()

    def test_failed_email_retry_keeps_incident_and_metrics(self):
        self.send.side_effect = [soar.NotificationError(), SNS_MESSAGE_ID]
        result = self.actions.receive(self.payload)
        self.assertEqual(list(result.values()), ["failed"])
        self.actions.retry_pending()
        record = next(self.actions.records())[1]
        self.assertEqual(record["status"], "sent")
        self.assertEqual(len(record["attempts"]), 2)
        self.assertEqual(record["attempts"][-1]["sns_message_id"], SNS_MESSAGE_ID)
        body = soar.metrics(self.actions, {}).decode()
        self.assertIn('cs2_soar_delivery_attempts_total{result="failed"} 1', body)
        self.assertIn('cs2_soar_incidents{status="sent"} 1', body)

    def test_missing_provider_confirmation_is_not_delivered(self):
        self.send.return_value = None
        result = self.actions.receive(self.payload)
        self.assertEqual(list(result.values()), ["failed"])
        self.assertEqual(self.actions.message_ids(result), {})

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


class FirstDeploymentTests(unittest.TestCase):
    topic = "arn:aws:sns:eu-west-1:228755392058:innovatech-cs2-soar-notifications"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.config = Path(temporary.name) / "config"
        if os.name == "nt":
            # Windows cannot represent POSIX owner and permission bits.
            lstat = Path.lstat

            def posix_lstat(path):
                result = list(lstat(path))
                file_type = stat.S_IFMT(result[0])
                result[0] = file_type | (0o700 if file_type == stat.S_IFDIR else 0o600)
                return os.stat_result(result)

            self.enterContext(patch.object(Path, "lstat", posix_lstat))
            self.enterContext(patch.object(os, "getuid", return_value=0, create=True))

    def test_create_and_reuse_secrets(self):
        builder.initialize(self.config, self.topic)
        first = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.config.iterdir()}
        shuffle = builder.read_settings(self.config / "shuffle.env")
        monitoring = builder.read_settings(self.config / "monitoring.env")
        self.assertRegex(shuffle["RESPONDER_TOKEN"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(shuffle["RESPONDER_TOKEN"], monitoring["SHUFFLE_WEBHOOK_PASSWORD"])
        self.assertTrue(monitoring["SHUFFLE_WEBHOOK_URL"].startswith(builder.WEBHOOK))
        builder.initialize(self.config, self.topic)
        self.assertEqual(first, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.config.iterdir()})

    def test_invalid_or_unowned_input_is_not_overwritten(self):
        with self.assertRaisesRegex(ValueError, "notification resources"):
            builder.initialize(self.config, self.topic + "-other")
        self.assertFalse(self.config.exists())
        builder.initialize(self.config, self.topic)
        path = self.config / "shuffle.env"
        original = path.read_bytes()
        with patch.object(os, "getuid", return_value=9999):
            with self.assertRaisesRegex(ValueError, "user-owned"):
                builder.read_settings(path)
        path.write_text("RESPONDER_TOKEN=bad\nRESPONDER_TOKEN=duplicate\n")
        invalid = path.read_bytes()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            builder.initialize(self.config, self.topic)
        self.assertNotEqual(original, invalid)
        self.assertEqual(path.read_bytes(), invalid)

    def test_workflow_resume_and_webhook_protection(self):
        builder.initialize(self.config, self.topic)
        workflow = {}
        hook = {}
        app_id = "4f4d24b0831f4dd8a756682f4a1f5318"
        app = {"name": "HTTP", "id": app_id, "app_version": "1.4.0", "actions": [
            {"name": "post", "parameters": [{"name": name} for name in ("url", "body", "headers")]}
        ]}
        changes = []

        def request(method, path, data=None, authenticated=True):
            if path == "/checkusers":
                return {"success": True, "reason": "redirect"}
            if (method, path) == ("GET", "/workflows"):
                return [deepcopy(workflow)] if workflow else []
            if path == "/apps/actions":
                return [{"app_name": "HTTP", "app_id": app_id}]
            if path == f"/apps/{app_id}/config":
                return {"app": base64.b64encode(json.dumps(app).encode()).decode()}
            if (method, path) == ("POST", "/workflows"):
                changes.append("workflow")
                workflow.update(deepcopy(data), id=str(uuid4()))
                return deepcopy(workflow)
            if path.startswith("/workflows/"):
                if method == "PUT":
                    changes.append("action")
                    workflow.update(deepcopy(data))
                    return {"success": True}
                return deepcopy(workflow)
            if path == "/hooks":
                changes.append("webhook")
                self.assertTrue(data["auth"].startswith("Authorization: Basic "))
                if len(changes) == 3:
                    return {"success": False}
                hook.update(data)
                workflow["triggers"][0]["status"] = "running"
                return {"success": True}
            if path.startswith("/hooks/webhook_") and not authenticated:
                body = BytesIO(b'{"reason":"Bad authentication headers"}')
                raise HTTPError(path, 401 if hook else 400, "", None, body)
            self.fail(f"Unexpected Shuffle API call {method} {path}")

        with self.assertRaisesRegex(RuntimeError, "did not start"):
            builder.reconcile(self.config, request)
        builder.initialize(self.config, self.topic)
        builder.reconcile(self.config, request)
        builder.reconcile(self.config, request)
        self.assertEqual(changes, ["workflow", "action", "webhook", "webhook"])
