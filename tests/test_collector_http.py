"""Exercise the actual collector HTTP server without Docker."""
import concurrent.futures
import contextlib
import io
import json
import socket
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from unittest.mock import patch

from collector import server as collector

TOKEN = "fixture-not-a-production-credential" * 2
FINDING = {
    "ecosystem": "npm", "package_name": "synthetic", "version": "0.0.1",
    "catalog_id": "fixture", "severity": "critical", "confidence": "high",
}
ENVELOPE = {"device_id": "0" * 32, "findings": [FINDING]}


class CollectorHTTP(unittest.TestCase):
    def setUp(self):
        token = patch.object(collector, "TOKEN", TOKEN)
        token.start()
        self.addCleanup(token.stop)
        self.log = io.StringIO()
        redirect = contextlib.redirect_stdout(self.log)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        self.server = collector.Server(("127.0.0.1", 0), collector.Handler)
        self.addCleanup(self.server.server_close)
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.assertFalse(self.thread.is_alive())
        self.assertNotIn(TOKEN, self.log.getvalue())

    def post(self, payload, credential=TOKEN):
        headers = {"Content-Type": "application/json"}
        if credential:
            headers["Authorization"] = f"Bearer {credential}"
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        req = urllib.request.Request(self.origin + "/v1/findings", body, headers)
        try:
            with urllib.request.urlopen(req, timeout=3) as response:
                return response.status
        except urllib.error.HTTPError as error:
            error.close()
            return error.code

    def raw(self, headers, body):
        with socket.create_connection(self.server.server_address, timeout=3) as sock:
            sock.sendall(("POST /v1/findings HTTP/1.1\r\nHost: localhost\r\n"
                          f"Authorization: Bearer {TOKEN}\r\n{headers}"
                          "Connection: close\r\n\r\n").encode() + body)
            sock.shutdown(socket.SHUT_WR)
            with sock.makefile("rb") as response:
                return int(response.readline(256).split()[1])

    def test_auth_validation_and_minimized_output(self):
        with urllib.request.urlopen(self.origin + "/healthz", timeout=3) as response:
            self.assertEqual(response.status, 200)
        self.assertEqual(self.post(ENVELOPE, None), 401)
        self.assertEqual(self.post(ENVELOPE, "wrong-token"), 401)
        self.assertEqual(self.post({"unexpected": "secret"}), 400)
        self.assertEqual(self.post(ENVELOPE), 204)
        record = json.loads(self.log.getvalue())
        timestamp = datetime.fromisoformat(record.pop("received_at"))
        self.assertLess(abs((datetime.now(timezone.utc) - timestamp).total_seconds()), 10)
        self.assertEqual(record, {"event": "bumblebee_scan", **ENVELOPE})

    def test_truncated_ambiguous_and_empty_uploads(self):
        body = json.dumps(ENVELOPE).encode()
        length = f"Content-Length: {len(body)}\r\n"
        self.assertEqual(self.raw("", body), 411)
        self.assertEqual(self.raw("Content-Length: 0\r\n", b""), 413)
        self.assertEqual(self.raw(f"Content-Length: {len(body) + 1}\r\n", body), 400)
        self.assertEqual(self.raw(length + length, body), 400)
        self.assertEqual(self.raw(length + "Transfer-Encoding: chunked\r\n", body), 400)
        self.assertEqual(self.raw(length + "Authorization: Bearer other\r\n", body), 401)
        self.assertEqual(self.post(body[:-1] + b', "findings": []}'), 400)
        self.assertEqual(self.log.getvalue(), "")

    def test_length_and_field_limits(self):
        exact = json.dumps(ENVELOPE).encode().ljust(collector.MAX_BYTES)
        self.assertEqual(self.post(exact), 204)
        self.assertEqual(self.post(exact + b" "), 413)
        for size, expected in ((256, 204), (257, 400)):
            finding = {**FINDING, "package_name": "a" * size}
            self.assertEqual(self.post({**ENVELOPE, "findings": [finding]}), expected)
        for size, expected in ((512, 204), (513, 400)):
            self.assertEqual(self.post({**ENVELOPE, "findings": [FINDING] * size}), expected)
        self.assertEqual(len(self.log.getvalue().splitlines()), 3)

    def test_sensitive_or_invalid_values_never_reach_logs(self):
        for value in (TOKEN, "https://sentinel@example.invalid", "line\nbreak", "", 0, None):
            finding = {**FINDING, "version": value}
            self.assertEqual(self.post({**ENVELOPE, "findings": [finding]}), 400)
        self.assertEqual(self.log.getvalue(), "")

    def test_deadline_closes_an_unfinished_upload(self):
        self.server.request_timeout = 0.1
        with socket.create_connection(self.server.server_address, timeout=3) as sock:
            sock.sendall(("POST /v1/findings HTTP/1.1\r\nHost: localhost\r\n"
                          f"Authorization: Bearer {TOKEN}\r\nContent-Length: 80\r\n\r\n").encode())
            self.assertEqual(sock.recv(1), b"")
        self.assertEqual(self.log.getvalue(), "")

    def test_concurrent_events_keep_one_json_line_per_request(self):
        devices = [f"{i:032x}" for i in range(16)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(self.post, ({**ENVELOPE, "device_id": d} for d in devices)))
        self.assertEqual(statuses, [204] * len(devices))
        events = [json.loads(line) for line in self.log.getvalue().splitlines()]
        self.assertCountEqual([event["device_id"] for event in events], devices)
