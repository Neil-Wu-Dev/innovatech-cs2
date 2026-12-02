"""Exercise the responder over loopback with an isolated incident store."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from unit.test_soar import soar, FIXTURE


class ResponderHttpTests(unittest.TestCase):
    def test_authenticated_webhook_and_metrics(self):
        token = "local-test-token"
        with tempfile.TemporaryDirectory() as directory:
            actions = soar.Actions(Path(directory))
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
                    self.assertEqual(status, "recorded")
                    self.assertEqual(body["incidents"], {incident_id: "recorded"})
                    self.assertTrue((Path(directory) / (incident_id + ".json")).is_file())
                    with urlopen(base + "/metrics", timeout=5) as response:
                        self.assertIn(b'cs2_soar_incidents{status="recorded"} 1', response.read())
                    self.assertEqual(len(list(actions.records())), 1)
                finally:
                    server.shutdown()
                    worker.join()
