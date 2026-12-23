"""Exercise the actual collector HTTP server without Docker."""
import contextlib
from datetime import datetime, timezone
import importlib.util
import io
import json
import socket
from pathlib import Path
import threading
import unittest
import urllib.error
import urllib.request


SPEC = importlib.util.spec_from_file_location(
    "collector_http", Path(__file__).resolve().parents[1] / "collector/server.py"
)
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


class CollectorHTTP(unittest.TestCase):
    def test_auth_validation_and_minimized_output(self):
        token = "fixture-not-a-production-credential" * 2
        collector.TOKEN = token
        with collector.Server(("127.0.0.1", 0), collector.Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            origin = f"http://127.0.0.1:{server.server_port}"
            finding = {
                "ecosystem": "npm", "package_name": "synthetic", "version": "0.0.1",
                "catalog_id": "fixture", "severity": "critical", "confidence": "high",
            }
            envelope = {"device_id": "0" * 32, "findings": [finding]}

            def post(payload, credential=None):
                headers = {"Content-Type": "application/json"}
                if credential:
                    headers["Authorization"] = f"Bearer {credential}"
                req = urllib.request.Request(origin + "/v1/findings", json.dumps(payload).encode(), headers)
                try:
                    with urllib.request.urlopen(req, timeout=3) as response:
                        return response.status
                except urllib.error.HTTPError as error:
                    return error.code

            try:
                with urllib.request.urlopen(origin + "/healthz", timeout=3) as response:
                    self.assertEqual(response.status, 200)
                log = io.StringIO()
                with contextlib.redirect_stdout(log):
                    self.assertEqual(post(envelope), 401)
                    self.assertEqual(post({"unexpected": "secret"}, token), 400)
                    self.assertEqual(post(envelope, token), 204)
                    # Even a valid zero-finding JSON prefix is incomplete if the
                    # sender declared a larger body and disconnected.
                    short = json.dumps({"device_id": envelope["device_id"], "findings": []}).encode()
                    with socket.create_connection(("127.0.0.1", server.server_port), timeout=3) as sock:
                        sock.sendall(("POST /v1/findings HTTP/1.1\r\nHost: localhost\r\n"
                                      f"Authorization: Bearer {token}\r\nContent-Length: {len(short) + 1}\r\n"
                                      "Connection: close\r\n\r\n").encode() + short)
                        sock.shutdown(socket.SHUT_WR)
                        with sock.makefile("rb") as response:
                            self.assertIn(b" 400 ", response.readline(256))
                record = json.loads(log.getvalue())
                timestamp = datetime.fromisoformat(record.pop("received_at"))
                self.assertLess(abs((datetime.now(timezone.utc) - timestamp).total_seconds()), 10)
                self.assertEqual(record, {"event": "bumblebee_scan", **envelope})
                self.assertNotIn(token, log.getvalue())
                self.assertNotIn("unexpected", log.getvalue())
            finally:
                server.shutdown()
                thread.join(timeout=3)
                self.assertFalse(thread.is_alive())
