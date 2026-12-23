"""Exercise the actual collector HTTP server without Docker."""
import concurrent.futures
import contextlib
import hashlib
import io
import json
import os
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.message import Message
from pathlib import Path
from unittest.mock import patch

from collector import journal
from collector import server as collector

DEVICE = "0" * 32
TOKEN = f"ep1.{DEVICE}." + "a" * 64
FINDING = {
    "ecosystem": "npm", "package_name": "synthetic", "version": "0.0.1",
    "catalog_id": "fixture", "severity": "critical", "confidence": "high",
}
ENVELOPE = {"device_id": DEVICE, "findings": [FINDING],
            "sent_at": int(time.time()), "catalog_sha256": "c" * 64}


class CollectorHTTP(unittest.TestCase):
    def setUp(self):
        store = tempfile.TemporaryDirectory()
        self.addCleanup(store.cleanup)
        registry = patch.object(collector, "VERIFIERS", Path(store.name) / "verifiers")
        registry.start()
        self.addCleanup(registry.stop)
        collector.VERIFIERS.mkdir()
        self.register(TOKEN)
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
        self.assertFalse(TOKEN in self.log.getvalue())

    def register(self, token):
        digest = hashlib.sha256(token.encode()).hexdigest()
        (collector.VERIFIERS / token.split(".")[1]).write_text(digest + "\n")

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

    def test_device_binding_rotation_and_revocation(self):
        peer = "1" * 32
        other = f"ep1.{peer}." + "b" * 64
        self.register(other)
        report = {**ENVELOPE, "device_id": peer}
        self.assertEqual(self.post(report), 403)
        self.assertEqual(self.post(ENVELOPE, other), 403)
        with patch.dict("os.environ", {"INGEST_TOKEN": "c" * 64}):
            for key in ("c" * 64, TOKEN.replace(DEVICE, peer), TOKEN.replace(DEVICE, "f" * 32),
                        TOKEN + "a", TOKEN[:-1], TOKEN.replace(DEVICE, "../invalid")):
                self.assertEqual(self.post(report, key), 401)
        updated = f"ep1.{DEVICE}." + "d" * 64
        self.register(updated)
        self.assertEqual(self.post(ENVELOPE), 401)
        self.assertEqual(self.post(ENVELOPE, updated), 204)
        (collector.VERIFIERS / DEVICE).unlink()
        self.assertEqual(self.post(ENVELOPE, updated), 401)
        self.assertEqual(self.post(report, other), 204)
        events = [json.loads(line) for line in self.log.getvalue().splitlines()]
        self.assertEqual([event["device_id"] for event in events], [DEVICE, peer])

    def test_malformed_or_unreadable_verifiers_fail_closed(self):
        path = collector.VERIFIERS / DEVICE
        valid = path.read_bytes()
        for data in (b"", valid[:-2], valid + b"x", valid * 2, TOKEN.encode()):
            path.write_bytes(data)
            self.assertEqual(self.post(ENVELOPE), 401)
        path.unlink()
        path.mkdir()
        self.assertEqual(self.post(ENVELOPE), 503)
        path.rmdir()
        os.mkfifo(path)
        self.assertEqual(self.post(ENVELOPE), 503)
        self.assertEqual(self.log.getvalue(), "")

    def test_revocation_during_upload(self):
        checked = threading.Event()
        authenticate = collector.authenticate

        def verify(headers):
            result = authenticate(headers)
            checked.set()
            return result

        body = json.dumps(ENVELOPE).encode()
        with patch.object(collector, "authenticate", verify), socket.create_connection(
                self.server.server_address, timeout=3) as sock:
            sock.sendall(("POST /v1/findings HTTP/1.1\r\nHost: localhost\r\n"
                          f"Authorization: Bearer {TOKEN}\r\nContent-Length: {len(body)}\r\n\r\n").encode())
            self.assertTrue(checked.wait(2))
            (collector.VERIFIERS / DEVICE).unlink()
            sock.sendall(body)
            with sock.makefile("rb") as response:
                self.assertEqual(response.readline(256).split()[1], b"401")
        self.assertEqual(self.log.getvalue(), "")

    def test_bad_verifier_cannot_exhaust_file_descriptors(self):
        path = collector.VERIFIERS / DEVICE
        path.unlink()
        path.mkdir()
        headers = Message()
        headers["Authorization"] = "Bearer " + TOKEN
        fd = os.open(path, os.O_RDONLY)
        with patch.object(collector.os, "open", return_value=fd), self.assertRaises(OSError):
            collector.authenticate(headers)
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_timestamp_and_catalog_constraints(self):
        now = int(time.time())
        with patch.object(collector.time, "time", return_value=now):
            for gap in (-300, 300):
                self.assertEqual(self.post({**ENVELOPE, "sent_at": now + gap}), 204)
            for value in (now + 301, now - 301, True, 0, str(now)):
                self.assertEqual(self.post({**ENVELOPE, "sent_at": value}), 400)
            for digest in ("d" * 63, "d" * 65, "g" * 64, None, TOKEN.split(".")[-1]):
                self.assertEqual(self.post({**ENVELOPE, "catalog_sha256": digest}), 400)

    def test_durable_acceptance_and_replay_after_restart(self):
        database = collector.VERIFIERS.parent / "reports.db"
        journal.initialize(database)
        self.server.database = database
        self.assertEqual(self.post(ENVELOPE), 204)
        journal.initialize(database)
        with patch.object(collector.os, "write") as errors:
            self.assertEqual(self.post(ENVELOPE), 409)
            self.assertEqual(self.post({**ENVELOPE, "sent_at": ENVELOPE["sent_at"] + 1}), 429)
            with contextlib.closing(sqlite3.connect(database)) as db:
                row, = db.execute("SELECT event, exported FROM reports").fetchall()
                self.assertEqual(json.loads(row[0])["device_id"], DEVICE)
                self.assertEqual(row[1], 0)
            database.unlink()
            self.assertEqual(self.post(ENVELOPE), 503)
            self.assertFalse(database.exists())
        self.assertFalse(TOKEN in str(errors.call_args_list))
        self.assertEqual(self.log.getvalue(), "")

    def test_concurrent_replays_retention_and_rate_boundary(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "reports.db"
            journal.initialize(db)
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                responses = list(pool.map(lambda _: journal.store(db, DEVICE, 10, 10, "{}"), range(8)))
            self.assertCountEqual(responses, [204] + [409] * 7)
            self.assertEqual(journal.store(db, DEVICE, 69, 69, "{}"), 429)
            self.assertEqual(journal.store(db, DEVICE, 70, 70, "{}"), 204)
            self.assertEqual(journal.store(db, DEVICE, 71, 11 + journal.RETENTION, "{}"), 204)
            with patch.object(journal, "write_line", side_effect=OSError), self.assertRaises(OSError):
                journal.flush(db)
            self.assertEqual(journal.purge(db, 11 + journal.RETENTION), 0)
            with patch.object(journal, "write_line") as write:
                journal.flush(db)
                journal.flush(db)
                self.assertEqual(write.call_count, 3)
            self.assertEqual(journal.purge(db, 10 + journal.RETENTION), 0)
            self.assertEqual(journal.purge(db, 11 + journal.RETENTION), 1)
            with contextlib.closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT sent FROM reports ORDER BY sent").fetchall(), [(70,), (71,)])

    def test_readiness_alerts_on_delayed_delivery_and_unavailable_storage(self):
        db = collector.VERIFIERS.parent / "reports.db"
        self.server.database = db
        now = int(time.time())
        self.assertFalse(journal.ready(db, now))
        journal.initialize(db)
        self.assertTrue(journal.ready(db, now))
        self.assertEqual(journal.store(db, DEVICE, now, now - journal.MAX_EXPORT_DELAY, "{}"), 204)
        self.assertTrue(journal.ready(db, now))
        with patch.object(collector.time, "time", return_value=now + 1), patch.object(collector.os, "write"):
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(self.origin + "/healthz", timeout=3)
            self.assertEqual(error.exception.code, 503)
            error.exception.close()
        with patch.object(journal, "write_line"):
            journal.flush(db)
        self.assertTrue(journal.ready(db, now + 1))
        with patch.object(journal, "MAX_BYTES", journal.HEADROOM):
            self.assertFalse(journal.ready(db, now))
        db.write_bytes(b"corrupt")
        self.assertFalse(journal.ready(db, now))

    def test_readiness_rejects_read_only_restores(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "reports.db"
            journal.initialize(db)
            for path, mode in ((db, 0o400), (db.parent, 0o500)):
                original = path.stat().st_mode
                try:
                    path.chmod(mode)
                    self.assertFalse(journal.ready(db, 100))
                    with self.assertRaises(sqlite3.Error):
                        journal.store(db, DEVICE, 100, 100, "{}")
                finally:
                    path.chmod(original)
                self.assertTrue(journal.ready(db, 100))
            self.assertEqual(journal.store(db, DEVICE, 100, 100, "{}"), 204)

    def test_purge_batches_preserve_undelivered_events_when_logging_fails(self):
        db = collector.VERIFIERS.parent / "reports.db"
        journal.initialize(db)
        for i in range(journal.BATCH + 1):
            self.assertEqual(journal.store(db, f"{i:032x}", 1, 1, "{}"), 204)
        with patch.object(journal, "write_line"):
            self.assertTrue(journal.flush(db))
            self.assertFalse(journal.flush(db))
        self.assertEqual(journal.store(db, "f" * 32, 1, 1, "{}"), 204)
        with patch.object(journal, "write_line", side_effect=OSError), self.assertRaises(OSError):
            journal.flush(db)
        self.assertEqual(journal.purge(db, journal.RETENTION + 2), journal.BATCH)
        self.assertEqual(journal.purge(db, journal.RETENTION + 2), 1)
        with contextlib.closing(sqlite3.connect(db)) as conn:
            self.assertEqual(conn.execute("SELECT exported FROM reports").fetchall(), [(0,)])

    def test_slow_log_driver_does_not_block_or_drop_receipts(self):
        db = collector.VERIFIERS.parent / "reports.db"
        journal.initialize(db)
        self.server.database = db
        entered, release = threading.Event(), threading.Event()

        def blocked(line):
            entered.set()
            release.wait(5)

        large = {**FINDING, "package_name": "🐝" * 80}
        body = json.dumps({**ENVELOPE, "findings": [large] * 512}, ensure_ascii=False,
                          separators=(",", ":")).encode()
        self.assertLess(len(body), collector.MAX_BYTES)
        self.assertEqual(journal.store(db, "f" * 32, 1, 1, "{}"), 204)
        with patch.object(journal, "write_line"):
            journal.flush(db)
        self.assertEqual(self.post(body), 204)
        with patch.object(journal, "write_line", blocked), concurrent.futures.ThreadPoolExecutor(1) as pool:
            batch = pool.submit(journal.flush, db)
            try:
                self.assertTrue(entered.wait(2))
                self.assertEqual(journal.store(db, "1" * 32, 10, 10, "{}"), 204)
                self.assertEqual(journal.purge(db, int(time.time())), 1)
                self.assertFalse(batch.done())
            finally:
                release.set()
            batch.result(timeout=3)
        with contextlib.closing(sqlite3.connect(db)) as conn:
            rows = conn.execute("SELECT exported, length(cast(event as blob)) FROM reports ORDER BY rowid").fetchall()
            self.assertEqual([x[0] for x in rows], [1, 0])
            self.assertLessEqual(rows[0][1], collector.MAX_BYTES + 256)

    def test_length_and_field_limits(self):
        exact = json.dumps(ENVELOPE).encode().ljust(collector.MAX_BYTES)
        self.assertEqual(self.post(exact), 204)
        self.assertEqual(self.post(exact + b" "), 413)
        for size, expected in ((256, 204), (257, 400)):
            finding = {**FINDING, "package_name": "z" * size}
            self.assertEqual(self.post({**ENVELOPE, "findings": [finding]}), expected)
        for size, expected in ((512, 204), (513, 400)):
            self.assertEqual(self.post({**ENVELOPE, "findings": [FINDING] * size}), expected)
        self.assertEqual(len(self.log.getvalue().splitlines()), 3)

    def test_sensitive_or_invalid_values_never_reach_logs(self):
        peer = "ep1." + "1" * 32 + "." + "b" * 64
        for value in (TOKEN, "prefix-" + peer, TOKEN.split(".")[-1],
                      "https://sentinel@example.invalid", "line\nbreak", "", 0, None):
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
        tokens = [f"ep1.{device}.{i:064x}" for i, device in enumerate(devices)]
        for token in tokens:
            self.register(token)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(self.post, ({**ENVELOPE, "device_id": d} for d in devices), tokens))
        self.assertEqual(statuses, [204] * len(devices))
        events = [json.loads(line) for line in self.log.getvalue().splitlines()]
        self.assertCountEqual([event["device_id"] for event in events], devices)
