"""Exercise the responder over loopback with an isolated incident store."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from unit.test_soar import soar, FIXTURE, SNS_MESSAGE_ID


class ResponderHttpTests(unittest.TestCase):
    def test_authenticated_webhook_and_metrics(self):
        token = "local-test-token"
        with tempfile.TemporaryDirectory() as directory:
            send = Mock(return_value=SNS_MESSAGE_ID)
            actions = soar.Actions(Path(directory), send)
            handler = soar.make_handler(actions, {"RESPONDER_TOKEN": token})
            with soar.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    base = f"http://127.0.0.1:{server.server_port}"

                    def post(key):
                        return urlopen(Request(
                            base + "/v1/alerts", data=FIXTURE.read_bytes(), headers={
                                "Authorization": f"Bearer {key}", "Content-Type": "application/json"
                            }), timeout=5)

                    with self.assertRaises(HTTPError) as error:
                        post("wrong")
                    self.assertEqual(error.exception.code, 401)
                    error.exception.close()
                    self.assertEqual(list(Path(directory).glob("*.json")), [])
                    with post(token) as response:
                        body = json.load(response)
                    incident_id, status = next(iter(body["incidents"].items()))
                    self.assertEqual(status, "sent")
                    self.assertEqual(body["sns_message_ids"], {incident_id: SNS_MESSAGE_ID})
                    self.assertTrue((Path(directory) / (incident_id + ".json")).is_file())
                    with urlopen(base + "/metrics", timeout=5) as response:
                        self.assertIn(b'cs2_soar_incidents{status="sent"} 1', response.read())
                    send.assert_called_once()
                finally:
                    server.shutdown()
                    worker.join()
